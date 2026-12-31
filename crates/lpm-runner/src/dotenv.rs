//! Native `.env` file parser.
//!
//! Parses `.env` files into key-value pairs. Supports:
//! - `KEY=VALUE` basic assignment
//! - `KEY="value with spaces"` double-quoted values (strips quotes)
//! - `KEY='literal value'` single-quoted values (strips quotes)
//! - `KEY="multiline\nvalue"` double-quoted values spanning multiple lines
//! - `# comments` and empty lines (ignored)
//! - `export KEY=VALUE` (strips `export` prefix)
//!
//! Does NOT expand `$VAR` references — values are taken literally.

use crate::lpm_json;
use lpm_common::{BoundedReadError, CONFIG_FILE_SIZE_CAP_BYTES, LpmError, read_text_file_capped};
use lpm_env::{EnvName, is_denied_env_var};
pub use lpm_vault::PersonalOverrides;
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

static ALLOW_MISSING_ENV: AtomicBool = AtomicBool::new(false);

/// Configure whether an explicit `--env <name>` that matches no declared
/// environment, `.env.<name>` file, or stored vault environment is allowed.
pub fn set_allow_missing_env(allow: bool) {
    ALLOW_MISSING_ENV.store(allow, Ordering::Relaxed);
}

static WORKSPACE_ALLOWED_MISSING_ENVS: Mutex<BTreeSet<(PathBuf, String)>> =
    Mutex::new(BTreeSet::new());

/// Returns whether `--allow-missing-env` is currently active for this process.
pub fn allow_missing_env() -> bool {
    ALLOW_MISSING_ENV.load(Ordering::Relaxed)
}

fn canonical_project_key(project_dir: &Path) -> PathBuf {
    project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf())
}

fn is_workspace_missing_env_allowed(project_dir: &Path, env_name: &str) -> bool {
    let guard = WORKSPACE_ALLOWED_MISSING_ENVS
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if guard.is_empty() {
        return false;
    }
    let key = (canonical_project_key(project_dir), env_name.to_owned());
    guard.contains(&key)
}

/// RAII guard that temporarily permits missing unconfigured environment names
/// only for specific `(member_dir, canonical_env)` pairs validated at the
/// workspace level (without widening process-global `--allow-missing-env`).
pub struct ScopedWorkspaceAllowedMissingEnvs {
    inserted: Vec<(PathBuf, String)>,
}

impl ScopedWorkspaceAllowedMissingEnvs {
    pub fn allow(entries: impl IntoIterator<Item = (PathBuf, String)>) -> Self {
        let mut guard = WORKSPACE_ALLOWED_MISSING_ENVS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut inserted = Vec::new();
        for (dir, env_name) in entries {
            let key = (canonical_project_key(&dir), env_name);
            if guard.insert(key.clone()) {
                inserted.push(key);
            }
        }
        Self { inserted }
    }
}

impl Drop for ScopedWorkspaceAllowedMissingEnvs {
    fn drop(&mut self) {
        if self.inserted.is_empty() {
            return;
        }
        let mut guard = WORKSPACE_ALLOWED_MISSING_ENVS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for key in &self.inserted {
            guard.remove(key);
        }
    }
}

/// Environment variable carrying the cron job's preloaded `--env` resolved
/// storage key (canonical profile identity).
pub const LPM_CRON_ENV_PRELOADED: &str = "LPM_CRON_ENV_PRELOADED";

/// Environment variable carrying the comma-separated list of keys injected by
/// the cron runner from the job's approved `--env` profile.
pub const LPM_CRON_ENV_KEYS: &str = "LPM_CRON_ENV_KEYS";

/// Environment variable carrying the comma-separated list of keys injected from
/// LPM Vault by the cron runner.
pub const LPM_CRON_ENV_VAULT_KEYS: &str = "LPM_CRON_ENV_VAULT_KEYS";

/// Environment variable carrying the comma-separated list of keys classified as
/// hidden under Vault secret protection by the cron runner.
pub const LPM_CRON_ENV_HIDDEN_KEYS: &str = "LPM_CRON_ENV_HIDDEN_KEYS";

/// Environment variable set to `"1"` when the cron runner loaded the job's
/// profile from a Vault-protected project.
pub const LPM_CRON_ENV_PROTECTED: &str = "LPM_CRON_ENV_PROTECTED";

/// Environment variable carrying the canonical project directory for which the
/// cron runner preloaded `LPM_CRON_ENV_PRELOADED`.
pub const LPM_CRON_ENV_PROJECT_DIR: &str = "LPM_CRON_ENV_PROJECT_DIR";

static CRON_CLI_EXPLICIT_ENV: std::sync::RwLock<Option<Option<String>>> =
    std::sync::RwLock::new(None);

thread_local! {
    static CRON_EXPLICIT_ENV_OVERRIDE: std::cell::RefCell<Option<Option<String>>> =
        const { std::cell::RefCell::new(None) };
}

/// Record the explicit `--env` CLI flag (or its absence) for the current
/// command invocation so implicit `env.default`, `env.<script>`, and
/// `tasks.<name>.env` mappings never override a cron job's approved `--env`.
pub fn set_cron_cli_explicit_env(explicit: Option<&str>) {
    if let Ok(mut guard) = CRON_CLI_EXPLICIT_ENV.write() {
        *guard = Some(explicit.map(ToOwned::to_owned));
    }
}

/// Scoped override of the explicit `--env` CLI flag for the current thread.
pub fn with_cron_explicit_env_scope<T>(explicit: Option<&str>, f: impl FnOnce() -> T) -> T {
    struct Reset(Option<Option<String>>);
    impl Drop for Reset {
        fn drop(&mut self) {
            CRON_EXPLICIT_ENV_OVERRIDE.with(|cell| {
                *cell.borrow_mut() = self.0.take();
            });
        }
    }
    let previous = CRON_EXPLICIT_ENV_OVERRIDE
        .with(|cell| (*cell.borrow_mut()).replace(explicit.map(ToOwned::to_owned)));
    let _reset = Reset(previous);
    f()
}

fn detect_cli_explicit_env_from_args() -> Option<Option<String>> {
    let mut args = std::env::args_os();
    let _exe = args.next()?;
    // Skip leading global flags (such as `--json`, `--color never`, `--cwd <dir>`)
    // to find the actual subcommand.
    let sub_os = loop {
        let next = args.next()?;
        let Some(s) = next.to_str() else {
            break next;
        };
        if s == "--" {
            return None;
        }
        if matches!(
            s,
            "--color"
                | "--cwd"
                | "--dir"
                | "--registry"
                | "--prefix"
                | "-C"
                | "--token"
                | "--self-update-probe-executable"
        ) {
            let _ = args.next()?;
            continue;
        }
        if s.starts_with('-') {
            continue;
        }
        break next;
    };
    let sub = sub_os.to_str()?;
    if !matches!(sub, "run" | "exec" | "__run-file" | "internal-cron-run") {
        return None;
    }
    let mut iter = args;
    while let Some(arg) = iter.next() {
        let Some(s) = arg.to_str() else {
            continue;
        };
        if s == "--" {
            break;
        }
        if s == "--env" || s == "-e" {
            return Some(iter.next().and_then(|v| v.into_string().ok()));
        }
        if let Some(val) = s.strip_prefix("--env=").or_else(|| s.strip_prefix("-e=")) {
            return Some(Some(val.to_owned()));
        }
    }
    Some(None)
}

fn effective_cron_cli_explicit_env() -> Option<Option<String>> {
    let thread_override = CRON_EXPLICIT_ENV_OVERRIDE.with(|cell| cell.borrow().clone());
    if thread_override.is_some() {
        return thread_override;
    }
    if let Ok(guard) = CRON_CLI_EXPLICIT_ENV.read()
        && let Some(val) = guard.as_ref()
    {
        return Some(val.clone());
    }
    detect_cli_explicit_env_from_args()
}

/// Returns whether a cron runner already preloaded an environment profile into
/// this process.
pub fn is_cron_env_preloaded() -> bool {
    std::env::var_os("LPM_CRON").is_some_and(|v| v == "1")
        && std::env::var_os(LPM_CRON_ENV_PRELOADED).is_some_and(|v| !v.is_empty())
}

struct CronPreloadedState {
    profile: Option<String>,
    keys: Vec<String>,
    vault_keys: Vec<String>,
    hidden_keys: BTreeSet<String>,
    protected: bool,
    project_dir: Option<PathBuf>,
    job_name: Option<String>,
}

fn parse_csv_env_var(name: &str) -> Vec<String> {
    std::env::var(name)
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn cron_preloaded_state() -> Option<CronPreloadedState> {
    if !std::env::var_os("LPM_CRON").is_some_and(|v| v == "1") {
        return None;
    }
    let profile = std::env::var(LPM_CRON_ENV_PRELOADED)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let keys = parse_csv_env_var(LPM_CRON_ENV_KEYS);
    let vault_keys = parse_csv_env_var(LPM_CRON_ENV_VAULT_KEYS);
    let hidden_keys = parse_csv_env_var(LPM_CRON_ENV_HIDDEN_KEYS)
        .into_iter()
        .collect();
    let protected = std::env::var_os(LPM_CRON_ENV_PROTECTED).is_some_and(|v| v == "1");
    let project_dir = std::env::var_os(LPM_CRON_ENV_PROJECT_DIR)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let job_name = std::env::var("LPM_CRON_NAME")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    Some(CronPreloadedState {
        profile,
        keys,
        vault_keys,
        hidden_keys,
        protected,
        project_dir,
        job_name,
    })
}

struct CachedCronWorkspace {
    expected_dir: PathBuf,
    expected_vault: Option<String>,
    expected_config: Option<Arc<lpm_json::LpmJsonConfig>>,
    expected_config_err: bool,
    ws_root: Option<PathBuf>,
    member_dirs: std::collections::HashSet<PathBuf>,
    root_vault: Option<String>,
    root_config: Option<Arc<lpm_json::LpmJsonConfig>>,
    root_config_err: bool,
}

static CRON_WORKSPACE_CACHE: std::sync::RwLock<Option<Arc<CachedCronWorkspace>>> =
    std::sync::RwLock::new(None);

fn get_or_load_cron_workspace_cache(canon_expected: &Path) -> Arc<CachedCronWorkspace> {
    if let Ok(guard) = CRON_WORKSPACE_CACHE.read()
        && let Some(cached) = guard.as_ref()
        && cached.expected_dir == canon_expected
    {
        return Arc::clone(cached);
    }

    // Serialize cold cache fills under the write lock with double-checking so
    // concurrent threads do not run redundant full workspace discoveries.
    let mut guard = CRON_WORKSPACE_CACHE
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(cached) = guard.as_ref()
        && cached.expected_dir == canon_expected
    {
        return Arc::clone(cached);
    }

    let (expected_config, expected_config_err) = match lpm_json::read_lpm_json(canon_expected) {
        Ok(cfg) => (cfg.map(Arc::new), false),
        Err(_) => (None, true),
    };
    let expected_vault = expected_config.as_ref().and_then(|c| c.vault.clone());
    let (ws_root, member_dirs, root_vault, root_config, root_config_err) =
        if let Ok(Some(ws)) = discover_workspace_for_dir(canon_expected) {
            let canon_ws_root = std::fs::canonicalize(&ws.root).unwrap_or_else(|_| ws.root.clone());
            let members: std::collections::HashSet<PathBuf> = ws
                .members
                .iter()
                .map(|m| std::fs::canonicalize(&m.path).unwrap_or_else(|_| m.path.clone()))
                .collect();
            let (root_config, root_config_err) = if canon_ws_root == canon_expected {
                (expected_config.clone(), expected_config_err)
            } else {
                match lpm_json::read_lpm_json(&canon_ws_root) {
                    Ok(cfg) => (cfg.map(Arc::new), false),
                    Err(_) => (None, true),
                }
            };
            let root_vault = root_config.as_ref().and_then(|c| c.vault.clone());
            (
                Some(canon_ws_root),
                members,
                root_vault,
                root_config,
                root_config_err,
            )
        } else {
            (None, std::collections::HashSet::new(), None, None, false)
        };

    let entry = Arc::new(CachedCronWorkspace {
        expected_dir: canon_expected.to_path_buf(),
        expected_vault,
        expected_config,
        expected_config_err,
        ws_root,
        member_dirs,
        root_vault,
        root_config,
        root_config_err,
    });
    *guard = Some(Arc::clone(&entry));
    entry
}

fn cron_project_dir_matches(cron: &CronPreloadedState, project_dir: &Path) -> bool {
    let Some(expected) = cron.project_dir.as_deref() else {
        return true;
    };
    let canon_expected = std::fs::canonicalize(expected).unwrap_or_else(|_| expected.to_path_buf());
    let canon_actual =
        std::fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
    // Exact-match fast path: avoid workspace discovery entirely when dirs match.
    if canon_actual == canon_expected {
        return true;
    }

    let cached = get_or_load_cron_workspace_cache(&canon_expected);
    if cached.expected_config_err || cached.root_config_err {
        return false;
    }
    let Some(ws_root) = cached.ws_root.as_ref() else {
        return false;
    };

    // Asymmetric workspace matching:
    // 1. Job registered at workspace root -> allow workspace members whose own
    //    `vault` is None or matches the root's `vault` (fail closed on corrupt
    //    member `lpm.json`).
    if cached.expected_dir == *ws_root && cached.member_dirs.contains(&canon_actual) {
        let Ok(actual_cfg) = lpm_json::read_lpm_json(&canon_actual) else {
            return false;
        };
        let actual_vault = actual_cfg.and_then(|c| c.vault);
        return actual_vault.is_none() || actual_vault == cached.root_vault;
    }

    // 2. Job registered at a workspace member -> allow the workspace root ONLY
    //    when BOTH explicitly declare the exact same `Some(vault_id)`. Never
    //    equate a Vault-less member job with a Vault-linked root or let a
    //    member's `.env` bleed into root or sibling members.
    if cached.member_dirs.contains(&cached.expected_dir) && canon_actual == *ws_root {
        return cached.expected_vault.is_some() && cached.expected_vault == cached.root_vault;
    }

    false
}

fn cron_root_or_expected_config(cron: &CronPreloadedState) -> Option<Arc<lpm_json::LpmJsonConfig>> {
    let expected = cron.project_dir.as_deref()?;
    let canon_expected = std::fs::canonicalize(expected).unwrap_or_else(|_| expected.to_path_buf());
    let cached = get_or_load_cron_workspace_cache(&canon_expected);
    if cached.expected_config_err || cached.root_config_err {
        return None;
    }
    cached
        .expected_config
        .clone()
        .or_else(|| cached.root_config.clone())
}

/// If a cron runner preloaded an approved `--env` profile for `project_dir`
/// (or a matching workspace root/member sharing the same Vault), returns that
/// canonical storage key.
pub fn cron_preloaded_env_for_project(project_dir: &Path) -> Option<String> {
    let cron = cron_preloaded_state()?;
    let profile = cron.profile.clone()?;
    if cron_project_dir_matches(&cron, project_dir) {
        Some(profile)
    } else {
        None
    }
}

/// If a cron runner preloaded an approved `--env` profile for `project_dir`
/// and `explicit_mode` matches that profile (either directly, via `lpm_config`,
/// or via the workspace/job root's `lpm.json` aliases), returns the preloaded
/// canonical storage key.
pub fn cron_preloaded_env_matching_explicit(
    project_dir: &Path,
    explicit_mode: &str,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
) -> Option<String> {
    let cron = cron_preloaded_state()?;
    let preloaded_key = cron.profile.as_deref()?;
    if !cron_project_dir_matches(&cron, project_dir) {
        return None;
    }
    if cron_explicit_matches_preloaded(&cron, explicit_mode, preloaded_key, lpm_config) {
        Some(preloaded_key.to_owned())
    } else {
        None
    }
}

/// Returns whether `project_dir` declares a `vault` in its `lpm.json` without
/// treating unreadable/corrupt `lpm.json` as a linked Vault (for advisory warnings).
pub fn project_declares_linked_vault(project_dir: &Path) -> bool {
    lpm_json::read_lpm_json(project_dir)
        .ok()
        .flatten()
        .and_then(|c| c.vault)
        .is_some()
}

/// Returns whether `project_dir` has a linked Vault in its `lpm.json` metadata
/// (fail-closed on unreadable `lpm.json`, without accessing key storage).
pub fn project_has_linked_vault_metadata(project_dir: &Path) -> bool {
    !lpm_vault::has_no_env_project(project_dir)
}

fn config_defines_env_name(cfg: &lpm_json::LpmJsonConfig, name: &str) -> bool {
    cfg.env.contains_key(name)
        || cfg
            .environments
            .as_ref()
            .is_some_and(|envs| envs.envs.contains_key(name))
}

fn cron_strict_single_config_matches_preloaded(
    explicit: &str,
    preloaded_key: &str,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
) -> bool {
    resolve_project_environment(Some(explicit), lpm_config)
        .is_ok_and(|resolved| resolved.storage_key == preloaded_key)
}

fn cron_explicit_matches_preloaded(
    cron: &CronPreloadedState,
    explicit: &str,
    preloaded_key: &str,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
) -> bool {
    if let Some(cfg) = lpm_config
        && config_defines_env_name(cfg, explicit)
    {
        // Local config explicitly defines `explicit`: resolve strictly against
        // it with no raw-name shortcut and no root-alias override.
        return resolve_project_environment(Some(explicit), Some(cfg))
            .is_ok_and(|resolved| resolved.storage_key == preloaded_key);
    }
    if resolve_project_environment(Some(explicit), lpm_config)
        .is_ok_and(|resolved| resolved.storage_key == preloaded_key)
    {
        return true;
    }
    // Fall back to the workspace/job root config ONLY when the local config
    // does not define `explicit` itself (e.g. root-only `prod -> .env.production`
    // evaluated inside a workspace member directory).
    if let Some(root_cfg) = cron_root_or_expected_config(cron)
        && resolve_project_environment(Some(explicit), Some(root_cfg.as_ref()))
            .is_ok_and(|resolved| resolved.storage_key == preloaded_key)
    {
        return true;
    }
    false
}

fn cron_preloaded_matches_request(
    cron: &CronPreloadedState,
    project_dir: &Path,
    env_name: Option<&str>,
    requested_label: Option<&str>,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
) -> bool {
    let Some(preloaded_key) = cron.profile.as_deref() else {
        return false;
    };
    if !cron_project_dir_matches(cron, project_dir) {
        return false;
    }

    // `LPM_CRON_ENV_PRELOADED` already holds the resolved canonical storage key;
    // never re-resolve it as an alias on the child side.
    match effective_cron_cli_explicit_env() {
        // Inside an `lpm` CLI run/exec invocation without `--env`: the cron
        // job's approved profile takes precedence over implicit `env.default`,
        // `env.<script>`, and `tasks.<name>.env` mappings.
        Some(None) => true,
        Some(Some(explicit)) => {
            cron_explicit_matches_preloaded(cron, &explicit, preloaded_key, lpm_config)
        }
        None => {
            // Direct API call or non-run command (such as `lpm env inspect`,
            // `lpm env check`, `lpm env push`): reuse the preloaded profile
            // ONLY when no environment was requested (`env_name.is_none()`),
            // or when the requested canonical environment matches `preloaded_key`.
            let Some(req_env) = env_name else {
                return true;
            };
            if cron_explicit_matches_preloaded(cron, req_env, preloaded_key, lpm_config) {
                return true;
            }
            requested_label.is_some_and(|label| {
                cron_explicit_matches_preloaded(cron, label, preloaded_key, lpm_config)
            })
        }
    }
}

/// Enforce the cron environment approval gate purely from `lpm.json` metadata
/// before any folder-link or key-storage check runs.
pub fn check_cron_env_approval_for_run(
    project_dir: &Path,
    explicit_env_mode: Option<&str>,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<(), LpmError> {
    let Some(cron) = cron_preloaded_state() else {
        return Ok(());
    };
    if let Some(preloaded_key) = cron.profile.as_deref()
        && cron_project_dir_matches(&cron, project_dir)
    {
        let Some(explicit) = explicit_env_mode else {
            return Ok(());
        };
        if cron_explicit_matches_preloaded(&cron, explicit, preloaded_key, lpm_config) {
            return Ok(());
        }
        let resolved = resolve_project_environment(Some(explicit), lpm_config)?;
        if project_has_linked_vault(project_dir, lpm_config) {
            return Err(cron_env_not_approved_error(
                cron.job_name.as_deref(),
                &resolved.canonical,
            ));
        }
        return Ok(());
    }

    if let Some(explicit) = explicit_env_mode
        && project_has_linked_vault(project_dir, lpm_config)
    {
        let requested = resolve_project_environment(Some(explicit), lpm_config)
            .map_or_else(|_| explicit.to_owned(), |r| r.canonical);
        return Err(cron_env_not_approved_error(
            cron.job_name.as_deref(),
            &requested,
        ));
    }
    Ok(())
}

/// Enforce the cron Vault approval gate for an explicit `lpm env` subcommand
/// that reads or mutates Vault environments, validating EVERY referenced
/// environment (or failing closed for all-env Vault commands).
pub fn check_cron_vault_env_access(
    project_dir: &Path,
    referenced_envs: &[&str],
    accesses_all_envs: bool,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<(), LpmError> {
    check_cron_vault_env_access_with_literals(
        project_dir,
        referenced_envs,
        &[],
        accesses_all_envs,
        false,
        lpm_config,
    )
}

/// Enforce the cron Vault approval gate for an `lpm env` subcommand,
/// separating alias-resolved explicit environment references from literal
/// storage keys (such as omitted-`--env` commands that operate directly on the
/// literal `"default"` Vault environment without consulting `lpm.json` aliases).
pub fn check_cron_vault_env_access_with_literals(
    project_dir: &Path,
    referenced_envs: &[&str],
    literal_envs: &[&str],
    accesses_all_envs: bool,
    require_approval_without_project_vault: bool,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<(), LpmError> {
    let Some(cron) = cron_preloaded_state() else {
        return Ok(());
    };
    if require_approval_without_project_vault {
        return Err(cron_env_not_approved_error(cron.job_name.as_deref(), "all"));
    }
    if !project_has_linked_vault(project_dir, lpm_config) {
        return Ok(());
    }
    if accesses_all_envs {
        return Err(cron_env_not_approved_error(cron.job_name.as_deref(), "all"));
    }
    let approved = cron
        .profile
        .as_deref()
        .filter(|_| cron_project_dir_matches(&cron, project_dir));
    for &literal_env in literal_envs {
        if approved != Some(literal_env) {
            return Err(cron_env_not_approved_error(
                cron.job_name.as_deref(),
                literal_env,
            ));
        }
    }
    for &env_req in referenced_envs {
        let is_approved = approved.is_some_and(|preloaded_key| {
            cron_strict_single_config_matches_preloaded(env_req, preloaded_key, lpm_config)
        });
        if !is_approved {
            let requested = resolve_project_environment(Some(env_req), lpm_config)
                .map_or_else(|_| env_req.to_owned(), |r| r.canonical);
            return Err(cron_env_not_approved_error(
                cron.job_name.as_deref(),
                &requested,
            ));
        }
    }
    Ok(())
}

/// Returns whether nested `lpm` invocations running inside a cron job should
/// skip key-storage folder-link checks (after [`check_cron_env_approval_for_run`]
/// has already enforced the cron vault approval gate).
pub fn cron_preloaded_covers_run(
    _project_dir: &Path,
    _explicit_env_mode: Option<&str>,
    _lpm_config: Option<&lpm_json::LpmJsonConfig>,
) -> bool {
    // Cron child processes never read vault storage directly: they either reuse
    // the runner's preloaded variables or load `.env` files only (any unapproved
    // vault request is rejected by `check_cron_env_approval_for_run` above).
    cron_preloaded_state().is_some()
}

fn project_has_linked_vault(
    project_dir: &Path,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
) -> bool {
    lpm_config.and_then(|c| c.vault.as_deref()).is_some()
        || !lpm_vault::has_no_env_project(project_dir)
}

fn cron_env_not_approved_error(job_name: Option<&str>, requested: &str) -> LpmError {
    let fix = match job_name {
        Some(name) => format!("lpm cron update {name} --env {requested}"),
        None => format!("lpm cron update <name> --env {requested}"),
    };
    LpmError::Cron {
        code: "cron.env_not_approved",
        message: format!(
            "cron job requested unapproved vault environment `{requested}`; approve it with `{fix}`"
        ),
    }
}

fn build_cron_dotenv_pattern_set(
    vars: &HashMap<String, String>,
    schema: Option<&lpm_env::EnvSchema>,
) -> Option<Arc<lpm_common::secret_mask::PatternSet>> {
    use lpm_common::secret_mask::{PatternSet, SecretInput};

    // Precompute O(1) case-folded lookup only on Windows, where env var names
    // are case-insensitive; `secret: true` always beats `secret: false`.
    let win_folded: Option<HashMap<String, bool>> = if cfg!(windows) {
        schema.map(|s| {
            let mut map: HashMap<String, bool> = HashMap::with_capacity(s.vars.len());
            for (declared, rule) in &s.vars {
                let folded = declared.to_ascii_lowercase();
                if rule.secret {
                    map.insert(folded, true);
                } else if rule.is_explicitly_non_secret() {
                    map.entry(folded).or_insert(false);
                }
            }
            map
        })
    } else {
        None
    };

    let mut inputs = Vec::new();
    for (key, value) in vars {
        if value.is_empty() {
            continue;
        }
        let is_schema_secret = schema.is_some_and(|s| s.is_secret(key))
            || win_folded
                .as_ref()
                .is_some_and(|m| m.get(&key.to_ascii_lowercase()) == Some(&true));
        if is_schema_secret {
            inputs.push(SecretInput::forced_value(key, value.as_str()));
            continue;
        }
        let is_explicit_non_secret = schema.is_some_and(|s| s.is_explicitly_non_secret(key))
            || win_folded
                .as_ref()
                .is_some_and(|m| m.get(&key.to_ascii_lowercase()) == Some(&false));
        if is_explicit_non_secret {
            continue;
        }
        if lpm_common::secret_mask::is_secret_env_name(key)
            || lpm_common::secret_mask::known_key_prefix(value).is_some()
        {
            inputs.push(SecretInput::value(key, value.as_str()));
        }
    }
    if inputs.is_empty() {
        None
    } else {
        Some(PatternSet::build(&inputs))
    }
}

fn reconstruct_cron_preloaded_layers(
    project_dir: &Path,
    cron: &CronPreloadedState,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
    options: &LayerLoadOptions<'_>,
) -> ProjectEnvLayers {
    let mut vars = HashMap::with_capacity(cron.keys.len());
    for key in &cron.keys {
        if let Ok(value) = std::env::var(key) {
            vars.insert(key.clone(), value);
        }
    }
    remove_dangerous_env_vars(&mut vars, "project env");

    // `LPM_CRON_ENV_PRELOADED` already stores the resolved canonical storage key.
    let env_name = cron
        .profile
        .as_deref()
        .unwrap_or(lpm_env::DEFAULT_ENVIRONMENT)
        .to_owned();

    let mut unfiltered_vault_vars = HashMap::with_capacity(cron.vault_keys.len());
    for key in &cron.vault_keys {
        if let Some(value) = vars.get(key) {
            unfiltered_vault_vars.insert(key.clone(), value.clone());
        }
    }

    let mut vault_vars = unfiltered_vault_vars.clone();
    let mut overrides = PersonalOverrides::default();

    let contract_closure_allowlist: Option<Vec<String>> = options
        .apply_strict_closure
        .then(|| {
            lpm_config
                .and_then(|config| config.env_schema.as_ref())
                .filter(|schema| schema.strict_closure)
                .map(|schema| {
                    let mut keys: Vec<String> = schema.vars.keys().cloned().collect();
                    keys.sort();
                    match options.vault_env {
                        Some(task_allowed) => {
                            let task_set = build_vault_key_set(task_allowed);
                            keys.into_iter()
                                .filter(|key| key_in_vault_key_set(key, &task_set))
                                .collect()
                        }
                        None => keys,
                    }
                })
        })
        .flatten();
    let effective_vault_env: Option<&[String]> =
        contract_closure_allowlist.as_deref().or(options.vault_env);

    let stripped_vault_keys = if let Some(allowed) = effective_vault_env {
        let allowed_set = build_vault_key_set(allowed);
        let mut stripped = filter_vault_env(&mut vault_vars, &mut overrides, &allowed_set);
        if !stripped.is_empty() {
            stripped.sort_unstable();
            stripped.dedup();
            let stripped_set = build_vault_key_set(&stripped);
            vars.retain(|key, _| !key_in_vault_key_set(key, &stripped_set));
        }
        stripped
    } else {
        Vec::new()
    };

    let (protection, raw_vault_read) = if cron.protected {
        let vault_id = lpm_config
            .and_then(|config| config.vault.as_deref())
            .filter(|id| lpm_vault::vault_id::is_safe_vault_id(id))
            .unwrap_or("cron-preloaded");
        let mut record = lpm_vault::ProtectionRecord::empty(vault_id);
        let mut raw_values = unfiltered_vault_vars;
        for key in &cron.hidden_keys {
            if !raw_values.contains_key(key)
                && let Ok(value) = std::env::var(key)
            {
                raw_values.insert(key.clone(), value);
            }
        }
        for key in raw_values.keys() {
            if !env_key_in_set(&cron.hidden_keys, key) {
                record
                    .public
                    .entry(env_name.clone())
                    .or_default()
                    .insert(key.clone());
            }
        }
        let protection = lpm_vault::EffectiveProtection::Protected(record);
        let raw = Arc::new(lpm_vault::RunEnvironment {
            values: raw_values,
            values_environment: env_name.clone(),
            overrides: PersonalOverrides::default(),
            overrides_identity: None,
            protection: protection.clone(),
            brokered: lpm_vault::EffectiveBrokered::None,
            has_brokered_credentials: false,
            other_env_values: HashMap::new(),
            other_env_overrides: std::collections::BTreeMap::new(),
            values_projected: false,
            cross_class_tainted_keys: BTreeSet::new(),
        });
        (protection, Some(raw))
    } else {
        (lpm_vault::EffectiveProtection::Unprotected, None)
    };

    let vault_count = vault_vars.len();
    ProjectEnvLayers {
        vars,
        overrides: Arc::new(overrides),
        vault_count,
        vault_values: vault_vars,
        protection,
        requested_environment: env_name,
        raw_vault_read,
        stripped_vault_keys,
        vault_env_allowlist: effective_vault_env.map(<[String]>::to_vec),
        environment_unchosen: cron.profile.is_none(),
        project_dir: Some(project_dir.to_path_buf()),
        ..ProjectEnvLayers::default()
    }
}

/// Find the workspace root containing `dir`, if any.
pub fn find_workspace_root_for_dir(dir: &Path) -> Option<PathBuf> {
    lpm_workspace::find_workspace_root(dir).ok().flatten()
}

/// Discover the workspace containing `dir`, if any.
pub fn discover_workspace_for_dir(
    dir: &Path,
) -> Result<Option<lpm_workspace::Workspace>, LpmError> {
    lpm_workspace::discover_workspace(dir).map_err(|e| LpmError::Workspace(e.to_string()))
}

/// The error an env store failure becomes: an env project's refusal as
/// itself, so its message and next step stand alone, anything else as
/// `other`.
pub fn vault_error(other: fn(String) -> LpmError) -> impl Fn(String) -> LpmError {
    move |message| {
        if let Some(hidden) = lpm_vault::parse_env_hidden_weaken_refused(&message) {
            LpmError::env_hidden_weaken_refused(hidden.message, hidden.key, hidden.target)
        } else if let Some(broker) = lpm_vault::parse_env_broker_error(&message) {
            LpmError::env_broker(
                broker.code,
                broker.message,
                None,
                None,
                None,
                broker.retry_after_secs,
            )
        } else if lpm_vault::is_env_project_refusal(&message) {
            LpmError::EnvProjectRefused(message)
        } else if lpm_vault::override_marker::describes(&message) {
            LpmError::PersonalOverridesUnreported(message)
        } else {
            other(message)
        }
    }
}

/// Whether a load applies this machine's personal overrides. Every entry
/// point takes one explicitly: running, showing and checking a project
/// apply them; anything that sends or copies values elsewhere excludes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverridePolicy {
    Apply,
    Exclude,
}

/// Load the fully-resolved environment for a project.
///
/// Resolution order, later layers winning per key:
/// 1. `.env` files (via inheritance chain if `environments` is configured, else standard cascade)
/// 2. Team vault values (the selected environment, or `default` when it has none of its own)
/// 3. Static service values, for callers that select a service
/// 4. Personal overrides on this machine, under [`OverridePolicy::Apply`]
/// 5. LPM's runtime values, added by the caller
///
/// Then dangerous names are removed, code-owned trusted values are inserted,
/// and the schema is evaluated.
pub fn load_project_env(
    project_dir: &Path,
    env_name: Option<&str>,
    policy: OverridePolicy,
) -> Result<HashMap<String, String>, LpmError> {
    load_project_env_with_schema_validation(
        project_dir,
        env_name,
        !crate::script::should_skip_env_validation(),
        policy,
    )
}

/// Load the project environment with an explicit schema-validation setting.
pub fn load_project_env_with_schema_validation(
    project_dir: &Path,
    env_name: Option<&str>,
    validate_schema: bool,
    policy: OverridePolicy,
) -> Result<HashMap<String, String>, LpmError> {
    let lpm_config = lpm_json::read_lpm_json_with_workspace_env_contract(project_dir)
        .map_err(LpmError::EnvValidation)?;
    load_project_env_from_snapshot(
        project_dir,
        env_name,
        lpm_config.as_ref(),
        validate_schema,
        policy,
    )
}

/// Load the project environment using a configuration that the caller already parsed.
pub fn load_project_env_with_config(
    project_dir: &Path,
    env_name: Option<&str>,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
    policy: OverridePolicy,
) -> Result<HashMap<String, String>, LpmError> {
    load_project_env_from_snapshot(
        project_dir,
        env_name,
        lpm_config,
        !crate::script::should_skip_env_validation(),
        policy,
    )
}

fn load_project_env_from_snapshot(
    project_dir: &Path,
    env_name: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
    validate_schema: bool,
    policy: OverridePolicy,
) -> Result<HashMap<String, String>, LpmError> {
    let resolved = resolve_project_environment(env_name, config)?;
    let mut child = load_project_env_layers_for_resolved(project_dir, &resolved, config, policy)?
        .compose(None, None)?;
    if validate_schema {
        let validator = config
            .and_then(|config| config.env_schema.as_ref())
            .map(lpm_env::EnvValidator::new);
        validate_project_env_with_plan(
            &mut child,
            validator.as_ref(),
            lpm_env::EvalContext {
                environment: &resolved.canonical,
                ..Default::default()
            },
        )?;
    }
    Ok(child.into_vars())
}

/// Load and validate a scoped environment from one configuration snapshot.
pub fn load_project_env_with_config_and_context(
    project_dir: &Path,
    env_name: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
    stage: lpm_env::EnvStage,
    service: Option<&str>,
    policy: OverridePolicy,
) -> Result<ChildEnv, LpmError> {
    load_project_env_with_config_context_and_missing_policy(
        project_dir,
        env_name,
        config,
        stage,
        service,
        policy,
        None,
    )
}

/// Load a scoped environment directly for the unattended cron runner itself,
/// bypassing any outer `LPM_CRON` preloaded env hand-off markers and always
/// excluding personal overrides.
pub fn load_project_env_for_cron_runner(
    project_dir: &Path,
    env_name: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
    stage: lpm_env::EnvStage,
) -> Result<ChildEnv, LpmError> {
    let resolved = resolve_project_environment(env_name, config)?;
    let mut cache = DotenvFileCache::default();
    let mut child = load_project_env_layers_with_options(
        project_dir,
        resolved_load_mode(&resolved),
        resolved.file_path.as_deref(),
        config,
        OverridePolicy::Exclude,
        LayerLoadOptions {
            requested_label: env_name.or(resolved.alias.as_deref()),
            bypass_cron_preloaded: true,
            ..LayerLoadOptions::default()
        },
        &mut cache,
    )?
    .compose(config, None)?;
    let validator = config
        .and_then(|config| config.env_schema.as_ref())
        .map(lpm_env::EnvValidator::new);
    validate_project_env_with_plan(
        &mut child,
        validator.as_ref(),
        lpm_env::EvalContext {
            environment: &resolved.canonical,
            stage,
            service: None,
        },
    )?;
    Ok(child)
}

/// Like [`load_project_env_with_config_and_context`], with an explicit
/// `allow_missing_env` override (`None` falls back to the process flag).
pub fn load_project_env_with_config_context_and_missing_policy(
    project_dir: &Path,
    env_name: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
    stage: lpm_env::EnvStage,
    service: Option<&str>,
    policy: OverridePolicy,
    allow_missing_env_override: Option<bool>,
) -> Result<ChildEnv, LpmError> {
    let resolved = resolve_project_environment(env_name, config)?;
    load_project_env_for_resolved_with_context_and_missing_policy(
        project_dir,
        &resolved,
        env_name,
        config,
        stage,
        service,
        policy,
        allow_missing_env_override,
    )
}

/// Load and validate a previously resolved environment identity with explicit
/// stage, service, override policy, missing-env policy, and typed requested
/// label (used by execution-aware commands like `env print` that resolve outer
/// inheritance before loading).
#[expect(
    clippy::too_many_arguments,
    reason = "public entry point accepts explicit resolved identity, requested label, config, schema scope, override policy, and missing-env policy"
)]
pub fn load_project_env_for_resolved_with_context_and_missing_policy(
    project_dir: &Path,
    resolved: &lpm_env::ResolvedEnv,
    requested_label: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
    stage: lpm_env::EnvStage,
    service: Option<&str>,
    policy: OverridePolicy,
    allow_missing_env_override: Option<bool>,
) -> Result<ChildEnv, LpmError> {
    let mut cache = DotenvFileCache::default();
    let mut child = load_project_env_layers_with_options(
        project_dir,
        resolved_load_mode(resolved),
        resolved.file_path.as_deref(),
        config,
        policy,
        LayerLoadOptions {
            allow_missing_env_override,
            requested_label: requested_label.or(resolved.alias.as_deref()),
            ..LayerLoadOptions::default()
        },
        &mut cache,
    )?
    .compose(config, service)?;
    let validator = config
        .and_then(|config| config.env_schema.as_ref())
        .map(lpm_env::EnvValidator::new);
    validate_project_env_with_plan(
        &mut child,
        validator.as_ref(),
        lpm_env::EvalContext {
            environment: &resolved.canonical,
            stage,
            service,
        },
    )?;
    Ok(child)
}

/// Load a previously resolved identity without applying `envSchema.strictClosure`
/// narrowing (for platform sync commands like `env push --clean` and `env status`
/// that must see the full Vault inventory rather than runtime execution closure).
pub fn load_project_env_for_resolved_with_config_unfiltered(
    project_dir: &Path,
    resolved: &lpm_env::ResolvedEnv,
    config: Option<&lpm_json::LpmJsonConfig>,
    policy: OverridePolicy,
) -> Result<HashMap<String, String>, LpmError> {
    Ok(load_project_env_child_for_resolved_with_config_unfiltered(
        project_dir,
        resolved,
        config,
        policy,
    )?
    .into_vars())
}

/// Like [`load_project_env_child_for_resolved_with_config`], without applying
/// `envSchema.strictClosure` narrowing so platform sync commands never delete
/// remote variables solely because they are excluded from runtime closure.
pub fn load_project_env_child_for_resolved_with_config_unfiltered(
    project_dir: &Path,
    resolved: &lpm_env::ResolvedEnv,
    config: Option<&lpm_json::LpmJsonConfig>,
    policy: OverridePolicy,
) -> Result<ChildEnv, LpmError> {
    let mut cache = DotenvFileCache::default();
    let mut child = load_project_env_layers_with_options(
        project_dir,
        resolved_load_mode(resolved),
        resolved.file_path.as_deref(),
        config,
        policy,
        LayerLoadOptions {
            apply_strict_closure: false,
            requested_label: resolved.alias.as_deref(),
            ..LayerLoadOptions::default()
        },
        &mut cache,
    )?
    .compose(None, None)?;
    let validator = config
        .and_then(|config| config.env_schema.as_ref())
        .map(lpm_env::EnvValidator::new);
    validate_project_env_with_plan(
        &mut child,
        validator.as_ref(),
        lpm_env::EvalContext {
            environment: &resolved.canonical,
            ..Default::default()
        },
    )?;
    Ok(child)
}

/// Load a previously resolved identity without interpreting its canonical name as an alias.
pub fn load_project_env_for_resolved_with_config(
    project_dir: &Path,
    resolved: &lpm_env::ResolvedEnv,
    config: Option<&lpm_json::LpmJsonConfig>,
    policy: OverridePolicy,
) -> Result<HashMap<String, String>, LpmError> {
    Ok(
        load_project_env_child_for_resolved_with_config(project_dir, resolved, config, policy)?
            .into_vars(),
    )
}

/// Like [`load_project_env_for_resolved_with_config`], returning the composed
/// [`ChildEnv`] so callers can inspect the protection policy from the exact
/// same vault read that supplied the values.
pub fn load_project_env_child_for_resolved_with_config(
    project_dir: &Path,
    resolved: &lpm_env::ResolvedEnv,
    config: Option<&lpm_json::LpmJsonConfig>,
    policy: OverridePolicy,
) -> Result<ChildEnv, LpmError> {
    let mut child = load_project_env_layers_for_resolved(project_dir, resolved, config, policy)?
        .compose(None, None)?;
    let validator = config
        .and_then(|config| config.env_schema.as_ref())
        .map(lpm_env::EnvValidator::new);
    validate_project_env_with_plan(
        &mut child,
        validator.as_ref(),
        lpm_env::EvalContext {
            environment: &resolved.canonical,
            ..Default::default()
        },
    )?;
    Ok(child)
}

/// Classification of a project's Vault and override values under its active
/// secret-protection policy.
#[derive(Clone, Default)]
pub struct ProtectedEnvClassification {
    /// Vault / override key names that are hidden in this environment (including
    /// keys forced secret by `lpm.json` and public keys tainted by a hidden
    /// value).
    pub hidden_keys: std::collections::BTreeSet<String>,
    /// Compiled pattern set for masking hidden values in outputs; `None` when
    /// unprotected or when no hidden value produces any masking pattern.
    pub pattern_set: Option<Arc<lpm_common::secret_mask::PatternSet>>,
}

impl std::fmt::Debug for ProtectedEnvClassification {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProtectedEnvClassification")
            .field("hidden_keys", &self.hidden_keys)
            .field("has_patterns", &self.pattern_set.is_some())
            .finish()
    }
}

/// Layers 1 and 2 of a project's environment, with layer 4, the personal
/// overrides, kept apart until any service values are merged. The composed
/// child shares the overrides rather than copying them.
pub struct ProjectEnvLayers {
    vars: HashMap<String, String>,
    overrides: Arc<PersonalOverrides>,
    /// See [`lpm_vault::RunEnvironment::overrides_identity`].
    overrides_identity: Option<lpm_vault::OverridesIdentity>,
    /// The child environment, once layer 4 was applied to the layers.
    composed: Option<ChildEnv>,
    vault_count: usize,
    /// The values read from the vault (filtered by `vaultEnv`), before the
    /// files' values were merged under them.
    vault_values: HashMap<String, String>,
    /// Effective secret-protection policy for this project.
    protection: lpm_vault::EffectiveProtection,
    /// Effective level-3 brokered key mirror for this project.
    brokered: lpm_vault::EffectiveBrokered,
    /// Whether level-3 brokered credentials are active for this project.
    has_brokered_credentials: bool,
    /// Requested canonical environment name for Vault classification.
    requested_environment: String,
    /// Complete, unfiltered vault read (including other environments when
    /// protected) used for classification, taint propagation, and shared
    /// `Arc<PatternSet>` caching before `vaultEnv` filtering.
    raw_vault_read: Option<Arc<lpm_vault::RunEnvironment>>,
    /// Cached classification `(hidden_keys, pattern_set)` populated once per
    /// run/dev session so `into_validated`, `compose`, and N× `compose_service`
    /// reuse the exact same `Arc<PatternSet>` and `lpm.json` `secret: true` keys.
    cached_classification: Option<CachedProtectedClassification>,
    /// Vault/override keys stripped by `tasks.<name>.vaultEnv` so launchers
    /// also remove any copy inherited from the parent process environment.
    stripped_vault_keys: Vec<String>,
    /// Task `tasks.<name>.vaultEnv` allowlist when set; scopes `envSchema`
    /// required checks to the task's permitted Vault variable surface.
    vault_env_allowlist: Option<Vec<String>>,
    /// Optional subset of Level-3 broker binding IDs permitted by `vaultEnv`.
    /// `None` means open all bindings for the environment; `Some(vec![])`
    /// means `vaultEnv` excluded every brokered key for this task.
    broker_binding_ids: Option<Vec<String>>,
    /// Whether nothing chose an environment, so that a tool reading `.env`
    /// files itself still picks its own mode.
    environment_unchosen: bool,
    /// Project directory these layers belong to (for nested env-inheritance tracking).
    project_dir: Option<PathBuf>,
    /// Unchanged outer project-injected env keys to strip when spawning a child.
    outer_injected_keys_to_strip: Vec<String>,
    /// Secret-masking patterns compiled for `.env` values loaded by a nested
    /// `lpm` process running inside a cron job on an unprotected project.
    cron_dotenv_pattern_set: Option<Arc<lpm_common::secret_mask::PatternSet>>,
}

/// Cached classification `(hidden_keys, pattern_set)` reused across
/// `into_validated`, `compose`, and N× `compose_service`.
type CachedProtectedClassification = (
    Arc<BTreeSet<String>>,
    Option<Arc<lpm_common::secret_mask::PatternSet>>,
);

impl Default for ProjectEnvLayers {
    fn default() -> Self {
        Self {
            vars: HashMap::new(),
            overrides: Arc::new(PersonalOverrides::default()),
            overrides_identity: None,
            composed: None,
            vault_count: 0,
            vault_values: HashMap::new(),
            protection: lpm_vault::EffectiveProtection::Unprotected,
            brokered: lpm_vault::EffectiveBrokered::None,
            has_brokered_credentials: false,
            requested_environment: lpm_env::DEFAULT_ENVIRONMENT.to_owned(),
            raw_vault_read: None,
            environment_unchosen: false,
            cached_classification: None,
            stripped_vault_keys: Vec::new(),
            vault_env_allowlist: None,
            broker_binding_ids: None,
            project_dir: None,
            outer_injected_keys_to_strip: Vec::new(),
            cron_dotenv_pattern_set: None,
        }
    }
}

/// A value read from storage that holds characters that are hard to see.
#[derive(Debug)]
pub struct StoredValueCharacters {
    pub key: String,
    /// The value is a personal override on this machine, not the project's.
    pub personal_override: bool,
    pub characters: lpm_env::ValueCharacters,
}

/// The names whose value the personal overrides still decide; see
/// [`lpm_env::PersonalOverrideOrigins`].
pub use lpm_env::PersonalOverrideOrigins as OverrideOrigins;

/// A schema's verdict on a child's environment.
#[derive(Debug, Default)]
pub struct Verdict {
    pub errors: Vec<lpm_env::ValidationError>,
    /// For each of `errors`, in order, whether a personal override caused
    /// it. An error one caused forgets its value, which is this computer's
    /// own.
    pub from_overrides: Vec<bool>,
}

/// A child's environment through layer 4, with what the personal overrides
/// still decide. Its later layers write through it, so each write takes the
/// name back from the overrides.
#[derive(Clone)]
pub struct ChildEnv {
    vars: HashMap<String, String>,
    overrides: Arc<PersonalOverrides>,
    /// See [`lpm_vault::RunEnvironment::overrides_identity`].
    overrides_identity: Option<lpm_vault::OverridesIdentity>,
    origins: OverrideOrigins,
    /// How many overrides changed the environment at layer 4.
    applied: usize,
    /// Their names, in order, kept only while a debug log can show them.
    applied_names: Vec<String>,
    /// The names the last [`validate`](Self::validate) inserted, `PATH`
    /// and the trusted values: lpm's own, which validating again replaces
    /// rather than ignoring as a project's.
    validated: Vec<String>,
    /// Vault/override keys stripped by `tasks.<name>.vaultEnv` so child
    /// launchers also strip inherited copies from the parent environment.
    stripped_vault_keys: Vec<String>,
    /// Task `tasks.<name>.vaultEnv` allowlist when set.
    vault_env_allowlist: Option<Vec<String>>,
    /// Effective secret-protection policy for this project (`Unprotected` when
    /// hiding is inactive).
    protection: lpm_vault::EffectiveProtection,
    /// Effective level-3 brokered key mirror for this project.
    brokered: lpm_vault::EffectiveBrokered,
    /// Environment name whose Vault values populated this child (may be
    /// `default` after fallback from a missing/empty requested environment).
    values_environment: String,
    /// Requested canonical environment name (empty on unprotected projects).
    requested_environment: String,
    /// Keys classified hidden in this environment under Vault protection.
    /// `None` on unprotected projects to avoid heap allocation.
    hidden_keys: Option<Arc<BTreeSet<String>>>,
    /// Compiled pattern set of hidden values across the project for taint
    /// checks on non-Vault values (`.env`, service env, validation errors).
    taint_patterns: Option<Arc<lpm_common::secret_mask::PatternSet>>,
    /// Sorted key names loaded from LPM Vault for this child environment.
    vault_keys: Vec<String>,
    /// See [`ProjectEnvLayers::environment_unchosen`].
    environment_unchosen: bool,
    /// The names a service's static values and LPM's runtime values set.
    set_for_child: BTreeSet<String>,
    /// Keys set by LPM itself (runtime/tool markers) rather than project env layers.
    runtime_keys: BTreeSet<String>,
    /// Project directory this child environment belongs to.
    project_dir: Option<PathBuf>,
    /// Resolved canonical environment name (always populated, even on unprotected projects).
    manifest_environment: String,
    /// Unchanged outer project-injected env keys to strip before spawning this child.
    outer_injected_keys_to_strip: Vec<String>,
}

impl Default for ChildEnv {
    fn default() -> Self {
        Self {
            vars: HashMap::new(),
            overrides: Arc::new(PersonalOverrides::default()),
            overrides_identity: None,
            origins: OverrideOrigins::default(),
            applied: 0,
            applied_names: Vec::new(),
            validated: Vec::new(),
            stripped_vault_keys: Vec::new(),
            vault_env_allowlist: None,
            protection: lpm_vault::EffectiveProtection::Unprotected,
            brokered: lpm_vault::EffectiveBrokered::None,
            values_environment: String::new(),
            requested_environment: String::new(),
            hidden_keys: None,
            taint_patterns: None,
            vault_keys: Vec::new(),
            environment_unchosen: false,
            set_for_child: BTreeSet::new(),
            runtime_keys: BTreeSet::new(),
            project_dir: None,
            manifest_environment: lpm_env::DEFAULT_ENVIRONMENT.to_owned(),
            outer_injected_keys_to_strip: Vec::new(),
        }
    }
}

/// Names only: the values are secrets.
impl std::fmt::Debug for ChildEnv {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ChildEnv")
            .field("vars", &sorted_keys(&self.vars))
            .field("overrides", &self.overrides)
            .field("applied", &self.applied)
            .finish_non_exhaustive()
    }
}

/// Names only: the values are secrets.
impl std::fmt::Debug for ProjectEnvLayers {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProjectEnvLayers")
            .field("vars", &sorted_keys(&self.vars))
            .field("overrides", &self.overrides)
            .field("composed", &self.composed)
            .field("vault_values", &sorted_keys(&self.vault_values))
            .finish_non_exhaustive()
    }
}

fn sorted_keys(values: &HashMap<String, String>) -> Vec<&str> {
    let mut keys: Vec<&str> = values.keys().map(String::as_str).collect();
    keys.sort_unstable();
    keys
}

impl ChildEnv {
    /// An environment no personal override shaped.
    pub fn plain(vars: HashMap<String, String>) -> Self {
        Self {
            vars,
            ..Self::default()
        }
    }

    pub fn vars(&self) -> &HashMap<String, String> {
        &self.vars
    }

    pub fn into_vars(self) -> HashMap<String, String> {
        self.vars
    }

    /// The variables for `command`, run in `cwd`. When nothing chose an
    /// environment and the command starts a tool that loads `.env` files
    /// itself, the names it would read another value for are left out, since
    /// it never replaces a variable it is given. Stored values, personal
    /// overrides, a service's own values and LPM's stay.
    pub(crate) fn vars_for(
        &self,
        project_dir: &Path,
        cwd: &Path,
        command: &str,
    ) -> Cow<'_, HashMap<String, String>> {
        let mut owned: Option<HashMap<String, String>> = None;
        if self.environment_unchosen {
            let vault_keys = build_vault_key_set(&self.vault_keys);
            let candidates: HashMap<&str, &str> = self
                .vars
                .iter()
                .filter(|(key, _)| {
                    !env_key_in_set(&self.set_for_child, key)
                        && !key_in_vault_key_set(key, &vault_keys)
                        && self.origins.decides(key).is_none()
                })
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect();
            if !candidates.is_empty() {
                let left = crate::env_file_tools::names_left_to_tools(
                    &candidates,
                    project_dir,
                    cwd,
                    command,
                );
                if !left.is_empty() {
                    tracing::debug!(
                        "leaving {} to the tool that reads .env files itself",
                        left.iter().cloned().collect::<Vec<_>>().join(", ")
                    );
                    let mut vars = self.vars.clone();
                    for key in &left {
                        remove_project_env(&mut vars, key);
                    }
                    owned = Some(vars);
                }
            }
        }
        let target = owned.as_ref().unwrap_or(&self.vars);
        if let Some(manifest) = self.encode_manifest_for(target, Some(project_dir)) {
            let mut vars = owned.unwrap_or_else(|| self.vars.clone());
            vars.insert(LPM_INJECTED_ENV_MANIFEST.to_owned(), manifest);
            return Cow::Owned(vars);
        }
        match owned {
            Some(vars) => Cow::Owned(vars),
            None => Cow::Borrowed(&self.vars),
        }
    }

    pub(crate) fn into_spawn_vars(mut self) -> HashMap<String, String> {
        if let Some(manifest) = self.encode_manifest_for(&self.vars, None) {
            self.vars
                .insert(LPM_INJECTED_ENV_MANIFEST.to_owned(), manifest);
        }
        self.vars
    }

    fn encode_manifest_for(
        &self,
        vars: &HashMap<String, String>,
        fallback_project_dir: Option<&Path>,
    ) -> Option<String> {
        let project_dir = self.project_dir.as_deref().or(fallback_project_dir);
        let env_name = if self.manifest_environment.is_empty() {
            lpm_env::DEFAULT_ENVIRONMENT
        } else {
            self.manifest_environment.as_str()
        };
        let explicit = !self.environment_unchosen;
        encode_injected_env_manifest(
            vars,
            project_dir,
            env_name,
            explicit,
            &self.runtime_keys,
            &self.validated,
            &self.set_for_child,
        )
    }

    /// Vault/override keys excluded by `tasks.<name>.vaultEnv` so child
    /// launchers also remove any copy inherited from the parent environment.
    pub fn stripped_vault_keys(&self) -> &[String] {
        &self.stripped_vault_keys
    }

    /// Unchanged outer project-injected env keys that must be stripped before
    /// spawning this child (empty when no outer manifest applies or all outer
    /// values were modified inline).
    pub fn outer_injected_keys_to_strip(&self) -> &[String] {
        &self.outer_injected_keys_to_strip
    }

    /// Combined keys to remove from the child command's inherited environment:
    /// `stripped_vault_keys` plus `outer_injected_keys_to_strip`.
    pub(crate) fn removed_env_keys(&self) -> Cow<'_, [String]> {
        if self.outer_injected_keys_to_strip.is_empty() {
            return Cow::Borrowed(&self.stripped_vault_keys);
        }
        if self.stripped_vault_keys.is_empty() {
            return Cow::Borrowed(&self.outer_injected_keys_to_strip);
        }
        let mut combined = Vec::with_capacity(
            self.stripped_vault_keys.len() + self.outer_injected_keys_to_strip.len(),
        );
        combined.extend(self.stripped_vault_keys.iter().cloned());
        combined.extend(self.outer_injected_keys_to_strip.iter().cloned());
        Cow::Owned(combined)
    }

    /// Effective secret-protection policy for this environment.
    #[inline]
    pub fn protection(&self) -> &lpm_vault::EffectiveProtection {
        &self.protection
    }

    /// Effective level-3 brokered key mirror for this environment.
    #[inline]
    pub fn brokered(&self) -> &lpm_vault::EffectiveBrokered {
        &self.brokered
    }

    /// Keys classified hidden by Vault protection in this environment.
    #[inline]
    pub fn hidden_keys(&self) -> &BTreeSet<String> {
        static EMPTY: std::sync::LazyLock<BTreeSet<String>> =
            std::sync::LazyLock::new(BTreeSet::new);
        self.hidden_keys.as_deref().unwrap_or(&EMPTY)
    }

    /// Sorted variable names populated from LPM Vault for this child environment.
    #[inline]
    pub fn vault_keys(&self) -> &[String] {
        &self.vault_keys
    }

    /// Whether any variable in this environment was loaded from LPM Vault.
    #[inline]
    pub fn has_vault_values(&self) -> bool {
        !self.vault_keys.is_empty()
    }

    /// Environment name whose Vault values populated this child (`default`
    /// after fallback from an empty requested environment).
    #[inline]
    pub fn values_environment(&self) -> Option<&str> {
        (!self.values_environment.is_empty()).then_some(self.values_environment.as_str())
    }

    /// Attaches Vault protection classification (for callers such as `env ls`
    /// that compose a `ChildEnv` from `AllRunEnvironments`).
    pub fn with_protection(
        mut self,
        protection: lpm_vault::EffectiveProtection,
        brokered: lpm_vault::EffectiveBrokered,
        values_environment: impl Into<String>,
        requested_environment: impl Into<String>,
        hidden_keys: BTreeSet<String>,
        taint_patterns: Option<Arc<lpm_common::secret_mask::PatternSet>>,
    ) -> Self {
        self.protection = protection;
        self.brokered = brokered;
        self.values_environment = values_environment.into();
        self.requested_environment = requested_environment.into();
        self.hidden_keys = (!hidden_keys.is_empty()).then(|| Arc::new(hidden_keys));
        self.taint_patterns = taint_patterns;
        self
    }

    /// Whether `(key, value)` is hidden under active Vault protection
    /// (including `FailClosed`, brokered keys, hidden Vault/override keys, and
    /// taint matches).
    pub fn is_value_hidden(&self, key: &str, value: &str) -> bool {
        if !self.protection.is_protected() {
            return false;
        }
        if matches!(
            self.protection,
            lpm_vault::EffectiveProtection::FailClosed { .. }
        ) {
            return true;
        }
        if !self.values_environment.is_empty()
            && !matches!(
                brokered_has_key(&self.brokered, &self.values_environment, key),
                Ok(false)
            )
        {
            return true;
        }
        if !self.requested_environment.is_empty()
            && self.requested_environment != self.values_environment
            && !matches!(
                brokered_has_key(&self.brokered, &self.requested_environment, key),
                Ok(false)
            )
        {
            return true;
        }
        if self
            .hidden_keys
            .as_deref()
            .is_some_and(|set| env_key_in_set(set, key))
        {
            return true;
        }
        self.taint_patterns
            .as_ref()
            .is_some_and(|ps| ps.contains_secret(value.as_bytes()))
    }

    /// How many personal overrides changed this environment.
    pub fn override_count(&self) -> usize {
        self.applied
    }

    /// See [`lpm_vault::RunEnvironment::overrides_identity`].
    pub fn overrides_identity(&self) -> Option<lpm_vault::OverridesIdentity> {
        self.overrides_identity
    }

    /// The names of the personal overrides that changed this environment,
    /// kept only while debug logging is on, the one place they're shown.
    pub fn override_names(&self) -> &[String] {
        &self.applied_names
    }

    /// The personal overrides that still decide one of `names`, as they're
    /// spelled, in order.
    pub fn overrides_of<'n>(&self, names: impl IntoIterator<Item = &'n str>) -> Vec<&str> {
        if self.origins.is_empty() {
            return Vec::new();
        }
        let mut decided: Vec<&str> = names
            .into_iter()
            .filter_map(|name| self.origins.decides(name))
            .collect();
        decided.sort_unstable();
        decided.dedup();
        decided
    }

    /// Layer 5: one of LPM's runtime values.
    pub fn insert_runtime(&mut self, key: String, value: String) {
        self.origins.release(&key);
        self.runtime_keys.insert(key.clone());
        if self.environment_unchosen {
            self.set_for_child.insert(key.clone());
        }
        insert_project_env(&mut self.vars, key, value);
    }

    /// Layer 5: values LPM computes for the child, such as a peer service's
    /// address.
    pub(crate) fn merge_runtime(
        &mut self,
        values: &HashMap<String, String>,
    ) -> Result<(), LpmError> {
        for key in values.keys() {
            self.origins.release(key);
            self.runtime_keys.insert(key.clone());
        }
        if self.environment_unchosen {
            self.set_for_child.extend(values.keys().cloned());
        }
        merge_project_env(&mut self.vars, values)
    }

    /// Layer 5: the npm lifecycle values of `phase`.
    pub fn apply_npm_context(
        &mut self,
        context: &crate::npm_context::NpmScriptContext,
        phase: &str,
        command: &str,
    ) {
        self.apply_npm_context_with_path(context, phase, command, None);
    }

    pub fn apply_npm_context_with_path(
        &mut self,
        context: &crate::npm_context::NpmScriptContext,
        phase: &str,
        command: &str,
        path: Option<&str>,
    ) {
        for key in crate::npm_context::KEYS {
            self.origins.release(key);
            self.runtime_keys.insert((*key).to_owned());
        }
        for key in context.extra_keys() {
            self.origins.release(key);
            self.runtime_keys.insert(key.to_owned());
        }
        let stale_managed: Vec<String> = self
            .vars
            .keys()
            .filter(|key| crate::npm_context::is_managed_key(std::ffi::OsStr::new(key.as_str())))
            .cloned()
            .collect();
        for key in stale_managed {
            self.origins.release(&key);
            self.runtime_keys.insert(key);
        }
        context.apply_with_path(
            &mut self.vars,
            phase,
            command,
            path.map(std::ffi::OsStr::new),
        );
    }

    /// The schema's verdict on this environment, which the schema may
    /// complete with inherited values and defaults. A value it changes no
    /// longer matches the override that set it, so it's never attributed.
    pub fn evaluate(
        &mut self,
        validator: Option<&lpm_env::EnvValidator<'_>>,
        context: lpm_env::EvalContext<'_>,
    ) -> Result<Verdict, LpmError> {
        evaluate_child_env_with_case_policy(self, validator, context, cfg!(windows))
    }

    /// Steps 6–8 for a child: remove dangerous names from layers 1–5, insert
    /// the trusted values, such as the exec plan's controlled `NODE_OPTIONS`,
    /// and `PATH`, then evaluate the schema. Trusted values come after the
    /// filter, so they're never filtered and never overridable.
    fn validate(
        &mut self,
        validator: Option<&lpm_env::EnvValidator<'_>>,
        context: lpm_env::EvalContext<'_>,
        path: &str,
        trusted: &[(String, String)],
    ) -> Result<(), LpmError> {
        for key in std::mem::take(&mut self.validated) {
            remove_project_env(&mut self.vars, &key);
        }
        remove_dangerous_env_vars(&mut self.vars, "child env");
        self.validated.reserve(trusted.len() + 2);
        for (key, value) in trusted {
            self.insert_runtime(key.clone(), value.clone());
            self.validated.push(key.clone());
        }
        self.insert_runtime("PATH".into(), path.into());
        self.validated.push("PATH".into());
        let verdict = self.evaluate(validator, context)?;
        validation_result(verdict)?;
        // Where an lpm the child starts reports what it uses, which only LPM
        // sets, once the names no project may set are gone, and after the
        // schema's checks, which never see it.
        if let Some(marker) = crate::override_marker::marker() {
            let name = crate::override_marker::MARKER_ENV.to_owned();
            self.insert_runtime(name.clone(), marker);
            self.validated.push(name);
        }
        Ok(())
    }
}

impl ProjectEnvLayers {
    /// Layers whose child environment a caller already composed and
    /// validated, kept with the overrides they applied.
    pub(crate) fn already_composed(
        child: ChildEnv,
        vault_count: usize,
        protection: lpm_vault::EffectiveProtection,
        has_brokered_credentials: bool,
    ) -> Self {
        let brokered = child.brokered.clone();
        let requested_environment = child.requested_environment.clone();
        let stripped_vault_keys = child.stripped_vault_keys.clone();
        let vault_env_allowlist = child.vault_env_allowlist.clone();
        let project_dir = child.project_dir.clone();
        let outer_injected_keys_to_strip = child.outer_injected_keys_to_strip.clone();
        Self {
            vars: HashMap::new(),
            overrides: Arc::clone(&child.overrides),
            overrides_identity: child.overrides_identity,
            composed: Some(child),
            vault_count,
            vault_values: HashMap::new(),
            protection,
            brokered,
            has_brokered_credentials,
            requested_environment,
            raw_vault_read: None,
            environment_unchosen: false,
            cached_classification: None,
            stripped_vault_keys,
            vault_env_allowlist,
            broker_binding_ids: None,
            project_dir,
            outer_injected_keys_to_strip,
            cron_dotenv_pattern_set: None,
        }
    }

    /// Attaches an already-computed classification so subsequent `into_validated`,
    /// `compose`, and `compose_service` calls share the exact same `Arc<PatternSet>`
    /// and `lpm.json` `secret: true` keys without rebuilding.
    pub fn cache_classification(&mut self, classification: &ProtectedEnvClassification) {
        if self.protection.is_protected() {
            self.cached_classification = Some((
                Arc::new(classification.hidden_keys.clone()),
                classification.pattern_set.as_ref().map(Arc::clone),
            ));
        }
    }

    /// What the values this environment reads from storage hold that's hard
    /// to see: its values in the vault, or the default environment's when it
    /// has none, then its personal overrides on this machine, each by key.
    pub fn stored_value_characters(&self) -> Vec<StoredValueCharacters> {
        fn checked<'a>(
            values: impl Iterator<Item = (&'a String, &'a String)>,
            personal_override: bool,
        ) -> Vec<StoredValueCharacters> {
            let mut found: Vec<StoredValueCharacters> = values
                .filter_map(|(key, value)| {
                    lpm_env::check_value_characters(value).map(|characters| StoredValueCharacters {
                        key: key.clone(),
                        personal_override,
                        characters,
                    })
                })
                .collect();
            found.sort_unstable_by(|left, right| left.key.cmp(&right.key));
            found
        }
        let mut found = checked(self.vault_values.iter(), false);
        found.extend(checked(self.overrides.set.iter(), true));
        found
    }

    /// How many personal overrides change this environment: each `set` of a
    /// name the project lacks or holds another value for, and each `unset`
    /// of a name it has. Names LPM never passes to a process count for neither.
    pub fn override_count(&self) -> usize {
        match &self.composed {
            Some(child) => child.applied,
            None => {
                OverrideOrigins::changing(&self.vars, self.overrides.layer(), cfg!(windows)).len()
            }
        }
    }

    /// The names [`override_count`](Self::override_count) counts, in order.
    pub fn override_names(&self) -> Vec<String> {
        match &self.composed {
            Some(child) => child.applied_names.clone(),
            None => OverrideOrigins::changing(&self.vars, self.overrides.layer(), cfg!(windows))
                .names()
                .into_iter()
                .map(str::to_owned)
                .collect(),
        }
    }

    pub(crate) fn vault_count(&self) -> usize {
        self.vault_count
    }

    pub(crate) fn protection(&self) -> &lpm_vault::EffectiveProtection {
        &self.protection
    }

    pub(crate) fn has_brokered_credentials(&self) -> bool {
        self.has_brokered_credentials
    }

    pub(crate) fn brokered(&self) -> &lpm_vault::EffectiveBrokered {
        &self.brokered
    }

    pub(crate) fn broker_binding_ids(&self) -> Option<&[String]> {
        self.broker_binding_ids.as_deref()
    }

    pub(crate) fn values_environment(&self) -> &str {
        self.raw_vault_read
            .as_deref()
            .map_or(&self.requested_environment, |r| {
                r.values_environment.as_str()
            })
    }

    pub(crate) fn vault_values(&self) -> &HashMap<String, String> {
        &self.vault_values
    }

    pub(crate) fn overrides(&self) -> &PersonalOverrides {
        &self.overrides
    }

    pub(crate) fn stripped_vault_keys(&self) -> &[String] {
        &self.stripped_vault_keys
    }

    pub(crate) fn vault_env_allowlist(&self) -> Option<&[String]> {
        self.vault_env_allowlist.as_deref()
    }

    pub(crate) fn raw_vault_read(&self) -> Option<&lpm_vault::RunEnvironment> {
        self.raw_vault_read.as_deref()
    }

    pub(crate) fn requested_environment(&self) -> &str {
        &self.requested_environment
    }

    /// Classifies this environment's unfiltered Vault and personal-override
    /// values (plus cross-environment hidden values for taint) under
    /// `self.protection` and `schema`.
    ///
    /// Unprotected projects return an empty classification with zero
    /// allocations. Within an [`crate::env_access::EnvAccessScope`], repeated
    /// classifications of the same vault snapshot share one `Arc<PatternSet>`.
    pub fn classify_hidden_values(
        &self,
        environment: &str,
        schema: Option<&lpm_env::EnvSchema>,
    ) -> ProtectedEnvClassification {
        self.classify_hidden_values_opts(environment, schema, true)
    }

    /// Like [`Self::classify_hidden_values`], skipping `PatternSet` retention
    /// when `with_patterns` is `false` (for verification rebuilds that only
    /// need `hidden_keys`).
    pub(crate) fn classify_hidden_values_opts(
        &self,
        environment: &str,
        schema: Option<&lpm_env::EnvSchema>,
        with_patterns: bool,
    ) -> ProtectedEnvClassification {
        if !self.protection.is_protected() {
            return ProtectedEnvClassification {
                hidden_keys: BTreeSet::new(),
                pattern_set: with_patterns
                    .then(|| self.cron_dotenv_pattern_set.clone())
                    .flatten(),
            };
        }
        if let Some(raw) = &self.raw_vault_read {
            let mut forced_keys: Vec<String> = schema
                .map(|s| {
                    s.vars
                        .iter()
                        .filter(|(_, rule)| rule.secret)
                        .map(|(k, _)| k.clone())
                        .collect()
                })
                .unwrap_or_default();
            forced_keys.sort_unstable();
            return crate::env_access::cached_classification(
                raw,
                environment,
                forced_keys,
                with_patterns,
                || classify_run_environment(environment, raw, schema, with_patterns),
            );
        }
        let mut classified = classify_protected_env(
            environment,
            &self.protection,
            schema,
            &self.vault_values,
            &self.overrides,
        );
        if !with_patterns {
            classified.pattern_set = None;
        }
        classified
    }

    /// Splits `self.vault_values` into `(public_identity, hidden_values)`
    /// according to `hidden_keys`. Asked for before the layers are composed.
    pub(crate) fn partitioned_vault_values(
        &self,
        hidden_keys: &std::collections::BTreeSet<String>,
    ) -> (Option<lpm_vault::ValuesIdentity>, HashMap<String, String>) {
        debug_assert!(
            self.composed.is_none(),
            "composed layers no longer hold the vault's values"
        );
        if self.vault_values.is_empty() {
            return (None, HashMap::new());
        }
        if hidden_keys.is_empty() {
            return (
                Some(lpm_vault::ValuesIdentity::of(&self.vault_values)),
                HashMap::new(),
            );
        }
        let mut public = HashMap::with_capacity(self.vault_values.len());
        let mut hidden = HashMap::with_capacity(hidden_keys.len().min(self.vault_values.len()));
        for (key, value) in &self.vault_values {
            if env_key_in_set(hidden_keys, key) {
                hidden.insert(key.clone(), value.clone());
            } else {
                public.insert(key.clone(), value.clone());
            }
        }
        let public_identity = (!public.is_empty()).then(|| lpm_vault::ValuesIdentity::of(&public));
        (public_identity, hidden)
    }

    /// Clones the filtered Vault values map (empty when the vault gave none)
    /// so callers on protected projects can derive a keyed `ValuesIdentity`
    /// for nested-`lpm` marker matching without computing plain SHA-256 over
    /// hidden values.
    pub(crate) fn vault_values_map(&self) -> HashMap<String, String> {
        debug_assert!(
            self.composed.is_none(),
            "composed layers no longer hold the vault's values"
        );
        self.vault_values.clone()
    }

    /// What identifies the values read from the vault, as stored: an lpm
    /// the child starts reads them so, even those the run replaces, such as
    /// `npm_lifecycle_event`. `None` when the vault gave none. Asked for
    /// before the layers are composed, which drops the values.
    pub(crate) fn vault_values_identity(&self) -> Option<lpm_vault::ValuesIdentity> {
        debug_assert!(
            self.composed.is_none(),
            "composed layers no longer hold the vault's values"
        );
        (!self.vault_values.is_empty()).then(|| lpm_vault::ValuesIdentity::of(&self.vault_values))
    }

    /// These layers composed without service values and checked by
    /// `validate`.
    pub(crate) fn into_validated(
        self,
        validate: impl FnOnce(&mut ChildEnv) -> Result<(), LpmError>,
    ) -> Result<Self, LpmError> {
        let vault_count = self.vault_count;
        let protection = self.protection.clone();
        let has_brokered_credentials = self.has_brokered_credentials;
        let broker_binding_ids = self.broker_binding_ids.clone();
        let mut child = self.compose(None, None)?;
        validate(&mut child)?;
        let mut composed =
            Self::already_composed(child, vault_count, protection, has_brokered_credentials);
        composed.broker_binding_ids = broker_binding_ids;
        Ok(composed)
    }

    /// The environment of a child without service values, layers 1, 2 and 4.
    /// The values read from the vault go with the layers, so no copy of them
    /// is held while the child runs.
    pub(crate) fn take_child_env(&mut self) -> Result<ChildEnv, LpmError> {
        match self.composed.take() {
            Some(child) => Ok(child),
            None => {
                let layers = std::mem::take(self);
                let overrides = layers.overrides.clone();
                let vault_count = layers.vault_count;
                let protection = layers.protection.clone();
                let brokered = layers.brokered.clone();
                let has_brokered_credentials = layers.has_brokered_credentials;
                let requested_environment = layers.requested_environment.clone();
                let stripped_vault_keys = layers.stripped_vault_keys.clone();
                let vault_env_allowlist = layers.vault_env_allowlist.clone();
                let broker_binding_ids = layers.broker_binding_ids.clone();
                let project_dir = layers.project_dir.clone();
                let outer_injected_keys_to_strip = layers.outer_injected_keys_to_strip.clone();
                let child = layers.compose(None, None)?;
                *self = Self {
                    overrides,
                    vault_count,
                    protection,
                    brokered,
                    has_brokered_credentials,
                    requested_environment,
                    stripped_vault_keys,
                    vault_env_allowlist,
                    broker_binding_ids,
                    project_dir,
                    outer_injected_keys_to_strip,
                    ..Self::default()
                };
                Ok(child)
            }
        }
    }

    /// Layers 3 and 4: `service`'s static values, then the personal
    /// overrides. A single child takes the layers by value.
    pub fn compose(
        self,
        config: Option<&lpm_json::LpmJsonConfig>,
        service: Option<&str>,
    ) -> Result<ChildEnv, LpmError> {
        if let Some(child) = self.composed {
            if service.is_some() {
                return Err(LpmError::EnvValidation(
                    "service values can't follow personal overrides".to_owned(),
                ));
            }
            return Ok(child);
        }
        let (hidden_keys, taint_patterns) = if self.protection.is_protected() {
            if let Some((cached_hidden, cached_patterns)) = self.cached_classification {
                (Some(cached_hidden), cached_patterns)
            } else {
                let schema = config.and_then(|c| c.env_schema.as_ref());
                let classified =
                    self.classify_hidden_values_opts(&self.requested_environment, schema, true);
                (
                    (!classified.hidden_keys.is_empty()).then(|| Arc::new(classified.hidden_keys)),
                    classified.pattern_set,
                )
            }
        } else {
            (None, None)
        };
        let values_environment = if self.protection.is_protected() {
            self.raw_vault_read.as_deref().map_or_else(
                || self.requested_environment.clone(),
                |raw| raw.values_environment.clone(),
            )
        } else {
            String::new()
        };
        let manifest_environment = self.requested_environment.clone();
        let requested_environment = if self.protection.is_protected() {
            self.requested_environment
        } else {
            String::new()
        };
        let mut vars = self.vars;
        merge_configured_service_env(&mut vars, config, service)?;
        let mut vault_keys: Vec<String> = self.vault_values.into_keys().collect();
        vault_keys.sort();
        let mut child = apply_layer_four(vars, &self.overrides, self.overrides_identity);
        child.environment_unchosen = self.environment_unchosen;
        child.stripped_vault_keys = self.stripped_vault_keys;
        child.vault_env_allowlist = self.vault_env_allowlist;
        child.protection = self.protection;
        child.brokered = self.brokered;
        child.values_environment = values_environment;
        child.requested_environment = requested_environment;
        child.manifest_environment = manifest_environment;
        child.hidden_keys = hidden_keys;
        child.taint_patterns = taint_patterns;
        child.vault_keys = vault_keys;
        child.project_dir = self.project_dir;
        child.outer_injected_keys_to_strip = self.outer_injected_keys_to_strip;
        Ok(child)
    }

    /// [`Self::compose`] for one of several children that share the layers,
    /// such as the services of `lpm dev`, given the service's static values.
    pub(crate) fn compose_service(
        &self,
        service_env: &HashMap<String, String>,
    ) -> Result<ChildEnv, LpmError> {
        if self.composed.is_some() {
            return Err(LpmError::EnvValidation(
                "service values can't follow personal overrides".to_owned(),
            ));
        }
        let (hidden_keys, taint_patterns) = if self.protection.is_protected() {
            if let Some((cached_hidden, cached_patterns)) = &self.cached_classification {
                (
                    Some(Arc::clone(cached_hidden)),
                    cached_patterns.as_ref().map(Arc::clone),
                )
            } else {
                let classified =
                    self.classify_hidden_values_opts(&self.requested_environment, None, true);
                (
                    (!classified.hidden_keys.is_empty()).then(|| Arc::new(classified.hidden_keys)),
                    classified.pattern_set,
                )
            }
        } else {
            (None, None)
        };
        let values_environment = if self.protection.is_protected() {
            self.raw_vault_read.as_deref().map_or_else(
                || self.requested_environment.clone(),
                |raw| raw.values_environment.clone(),
            )
        } else {
            String::new()
        };
        let manifest_environment = self.requested_environment.clone();
        let requested_environment = if self.protection.is_protected() {
            self.requested_environment.clone()
        } else {
            String::new()
        };
        let mut vars = self.vars.clone();
        merge_project_env(&mut vars, service_env)?;
        remove_dangerous_env_vars(&mut vars, "service env");
        let mut vault_keys: Vec<String> = self.vault_values.keys().cloned().collect();
        vault_keys.sort();
        let mut child = apply_layer_four(vars, &self.overrides, self.overrides_identity);
        child.environment_unchosen = self.environment_unchosen;
        child.set_for_child = service_env.keys().cloned().collect();
        child.stripped_vault_keys = self.stripped_vault_keys.clone();
        child.vault_env_allowlist = self.vault_env_allowlist.clone();
        child.protection = self.protection.clone();
        child.brokered = self.brokered.clone();
        child.values_environment = values_environment;
        child.requested_environment = requested_environment;
        child.manifest_environment = manifest_environment;
        child.hidden_keys = hidden_keys;
        child.taint_patterns = taint_patterns;
        child.vault_keys = vault_keys;
        child.project_dir = self.project_dir.clone();
        child.outer_injected_keys_to_strip = self.outer_injected_keys_to_strip.clone();
        Ok(child)
    }
}

/// Layer 4 over layers a caller read itself, such as `env ls`, which reads
/// every environment's stored values in one load. `Exclude` leaves the
/// overrides out.
pub fn compose_with_overrides(
    vars: HashMap<String, String>,
    overrides: Option<&PersonalOverrides>,
    policy: OverridePolicy,
) -> ChildEnv {
    match (policy, overrides) {
        (OverridePolicy::Apply, Some(overrides)) => {
            apply_layer_four(vars, &Arc::new(overrides.clone()), None)
        }
        (OverridePolicy::Apply, None) | (OverridePolicy::Exclude, _) => ChildEnv::plain(vars),
    }
}

fn apply_layer_four(
    mut vars: HashMap<String, String>,
    overrides: &Arc<PersonalOverrides>,
    overrides_identity: Option<lpm_vault::OverridesIdentity>,
) -> ChildEnv {
    let origins = OverrideOrigins::changing(&vars, overrides.layer(), cfg!(windows));
    let applied_names = if !origins.is_empty() && debug_logging() {
        origins.names().into_iter().map(str::to_owned).collect()
    } else {
        Vec::new()
    };
    apply_personal_overrides(&mut vars, overrides);
    ChildEnv {
        vars,
        overrides: Arc::clone(overrides),
        overrides_identity,
        applied: origins.len(),
        origins,
        applied_names,
        validated: Vec::new(),
        stripped_vault_keys: Vec::new(),
        vault_env_allowlist: None,
        protection: lpm_vault::EffectiveProtection::Unprotected,
        brokered: lpm_vault::EffectiveBrokered::None,
        values_environment: String::new(),
        requested_environment: String::new(),
        hidden_keys: None,
        taint_patterns: None,
        vault_keys: Vec::new(),
        environment_unchosen: false,
        set_for_child: BTreeSet::new(),
        runtime_keys: BTreeSet::new(),
        project_dir: None,
        manifest_environment: lpm_env::DEFAULT_ENVIRONMENT.to_owned(),
        outer_injected_keys_to_strip: Vec::new(),
    }
}

/// Layer 4: set and unset this machine's personal overrides, in one pass
/// over `vars`. Where the host ignores case, a name matches without case.
pub fn apply_personal_overrides(vars: &mut HashMap<String, String>, overrides: &PersonalOverrides) {
    lpm_env::apply_personal_overrides(vars, overrides.layer(), cfg!(windows));
}

/// The machine personal overrides belong to, as LPM names it.
pub const THIS_MACHINE: &str = if cfg!(target_os = "macos") {
    "this Mac"
} else {
    "this computer"
};

/// "1 personal override on this Mac", or the count of several.
pub fn personal_overrides_here(count: usize) -> String {
    if count == 1 {
        format!("1 personal override on {THIS_MACHINE}")
    } else {
        format!("{count} personal overrides on {THIS_MACHINE}")
    }
}

/// The line `lpm` prints once per command when personal overrides apply:
/// a count only, so the names stay out of shared terminals and logs.
pub fn personal_override_notice(count: usize, environment: &str) -> Option<String> {
    (count > 0).then(|| {
        format!(
            "{} appl{} to {}",
            personal_overrides_here(count),
            if count == 1 { "ies" } else { "y" },
            lpm_common::sanitize_terminal_inline(environment)
        )
    })
}

static ANNOUNCED_OVERRIDES: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Print the personal-override notice of `child`'s `environment` once per
/// process, however many tasks, cache checks and services of one command
/// load it, and log the names at debug level.
pub fn announce_personal_overrides(child: &ChildEnv, environment: &str) {
    announce_override_count(child.override_count(), environment, || {
        child.override_names().to_vec()
    });
}

/// [`announce_personal_overrides`] for output that shows only `shown` of
/// `child`'s names: the notice counts the overrides that decide one of them.
pub fn announce_personal_overrides_of<'n>(
    child: &ChildEnv,
    environment: &str,
    shown: impl IntoIterator<Item = &'n str>,
) {
    let names = child.overrides_of(shown);
    announce_override_count(names.len(), environment, || {
        names.iter().map(|name| (*name).to_owned()).collect()
    });
}

fn announce_override_count(count: usize, environment: &str, names: impl FnOnce() -> Vec<String>) {
    let Some(notice) = personal_override_notice(count, environment) else {
        return;
    };
    let first = ANNOUNCED_OVERRIDES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(notice.clone());
    if first {
        eprintln!("lpm: {notice}");
        log_personal_override_names(names);
    }
}

/// Record the notice of `count` overrides to `environment` as shown, by a
/// line that says so itself.
pub(crate) fn personal_overrides_shown(count: usize, environment: &str) {
    if let Some(notice) = personal_override_notice(count, environment) {
        ANNOUNCED_OVERRIDES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(notice);
    }
}

/// Whether anything may log at debug level. `tracing::enabled!` can't say:
/// under the CLI's per-layer filters, an answer of no leaves filter state
/// behind that drops the thread's next event, such as a warning.
fn debug_logging() -> bool {
    tracing::level_filters::LevelFilter::current() >= tracing::level_filters::LevelFilter::DEBUG
}

/// Log the names of the overrides a notice counted at debug level, which
/// `--verbose` shows.
pub fn log_personal_override_names(names: impl FnOnce() -> Vec<String>) {
    if debug_logging() {
        let names = names();
        if !names.is_empty() {
            tracing::debug!("personal overrides apply to: {}", names.join(", "));
        }
    }
}

/// Recover a stored canonical identity from configured inventory without alias resolution.
pub fn resolve_stored_project_environment(
    canonical: &str,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<lpm_env::ResolvedEnv, LpmError> {
    lpm_env::resolver::validate_env_name(canonical).map_err(LpmError::EnvValidation)?;
    let empty = HashMap::new();
    let inventory = lpm_env::resolver::list_all_from_vault_names(
        config.map_or(&empty, |config| &config.env),
        config.and_then(|config| config.environments.as_ref()),
        std::iter::empty(),
    );
    Ok(inventory
        .into_iter()
        .find(|environment| environment.canonical == canonical && !environment.implicit_default)
        .unwrap_or_else(|| lpm_env::resolver::resolve(canonical, &empty, None)))
}

/// Steps 6–8 for a child: remove dangerous names from layers 1–5, insert the
/// trusted `PATH`, then evaluate the schema.
pub(crate) fn validate_child_env(
    child: &mut ChildEnv,
    validator: Option<&lpm_env::EnvValidator<'_>>,
    context: lpm_env::EvalContext<'_>,
    path: &str,
    validate_schema: bool,
) -> Result<(), LpmError> {
    validate_child_env_with_trusted(child, validator, context, path, validate_schema, &[])
}

/// Evaluates non-brokered schema rules BEFORE opening a Level-3 broker session
/// so schema failures never open a session or hold ports for 60 s.
pub(crate) fn prevalidate_non_brokered_env(
    child: &ChildEnv,
    validator: Option<&lpm_env::EnvValidator<'_>>,
    context: lpm_env::EvalContext<'_>,
    path: &str,
    validate_schema: bool,
) -> Result<(), LpmError> {
    if !validate_schema || validator.is_none() || !child.brokered.is_present() {
        return Ok(());
    }
    let mut probe = child.clone();
    remove_dangerous_env_vars(&mut probe.vars, "child env");
    probe.insert_runtime("PATH".into(), path.into());
    let mut verdict = probe.evaluate(validator, context)?;
    if verdict.errors.is_empty() {
        return Ok(());
    }
    let brokered_entries = match &child.brokered {
        lpm_vault::EffectiveBrokered::Mirror(mirror) => mirror
            .0
            .get(context.environment)
            .filter(|m| !m.is_empty())
            .or_else(|| {
                mirror
                    .0
                    .get(&child.values_environment)
                    .filter(|m| !m.is_empty())
            }),
        _ => None,
    };
    let is_broker_owned = |key: &str| {
        brokered_entries.is_some_and(|entries| entries.contains_key(key))
            || matches!(
                key,
                "HTTPS_PROXY"
                    | "https_proxy"
                    | "NO_PROXY"
                    | "no_proxy"
                    | "LPM_SESSION_PROXY"
                    | "NODE_USE_ENV_PROXY"
                    | "NODE_OPTIONS"
                    | "SSL_CERT_FILE"
                    | "REQUESTS_CA_BUNDLE"
                    | "CURL_CA_BUNDLE"
                    | "GIT_SSL_CAINFO"
                    | "NODE_EXTRA_CA_CERTS"
                    | "DENO_CERT"
            )
    };
    let mut filtered_errors = Vec::with_capacity(verdict.errors.len());
    let mut filtered_from_overrides = Vec::with_capacity(verdict.from_overrides.len());
    for (err, from_ov) in verdict.errors.into_iter().zip(verdict.from_overrides) {
        if !is_broker_owned(&err.key) {
            filtered_errors.push(err);
            filtered_from_overrides.push(from_ov);
        }
    }
    verdict.errors = filtered_errors;
    verdict.from_overrides = filtered_from_overrides;
    validation_result(verdict)
}

/// [`validate_child_env`] with code-owned trusted values, such as the exec
/// plan's controlled `NODE_OPTIONS`, inserted after the filter and before
/// `PATH`, so they're never filtered and never overridable.
pub(crate) fn validate_child_env_with_trusted(
    child: &mut ChildEnv,
    validator: Option<&lpm_env::EnvValidator<'_>>,
    context: lpm_env::EvalContext<'_>,
    path: &str,
    validate_schema: bool,
    trusted: &[(String, String)],
) -> Result<(), LpmError> {
    child.validate(
        if validate_schema { validator } else { None },
        context,
        path,
        trusted,
    )
}

/// Apply the configured static service values before scoped CLI evaluation.
pub fn merge_configured_service_env(
    vars: &mut HashMap<String, String>,
    config: Option<&lpm_json::LpmJsonConfig>,
    service: Option<&str>,
) -> Result<(), LpmError> {
    if let (Some(name), Some(config)) = (service, config)
        && !config.services.is_empty()
        && !config.services.contains_key(name)
    {
        return Err(LpmError::EnvValidation(format!(
            "unknown service '{name}'; select a configured service"
        )));
    }
    if let Some(service) =
        service.and_then(|name| config.and_then(|config| config.services.get(name)))
    {
        merge_project_env(vars, &service.env)?;
    }
    remove_dangerous_env_vars(vars, "service env");
    Ok(())
}

/// Platform-consistent brokered-key lookup (exact on Unix, ASCII
/// case-insensitive on Windows).
#[inline]
pub fn brokered_has_key<'a>(
    brokered: &'a lpm_vault::EffectiveBrokered,
    environment: &str,
    key: &str,
) -> Result<bool, &'a str> {
    if cfg!(windows) {
        Ok(brokered
            .environment_entries(environment)?
            .is_some_and(|map| {
                map.keys()
                    .any(|existing| existing.eq_ignore_ascii_case(key))
            }))
    } else {
        Ok(brokered.entry(environment, key)?.is_some())
    }
}

/// Platform-consistent env-var name lookup in a `BTreeSet` (O(log N) exact on
/// Unix, ASCII case-insensitive on Windows).
#[inline]
pub fn env_key_in_set(set: &std::collections::BTreeSet<String>, key: &str) -> bool {
    if cfg!(windows) {
        set.iter().any(|entry| entry.eq_ignore_ascii_case(key))
    } else {
        set.contains(key)
    }
}

/// Platform-consistent env-var lookup in a `HashMap` (O(1) exact on Unix,
/// ASCII case-insensitive on Windows).
#[inline]
pub fn env_map_get<'a>(map: &'a HashMap<String, String>, key: &str) -> Option<&'a String> {
    if let Some(val) = map.get(key) {
        return Some(val);
    }
    if cfg!(windows) {
        map.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    } else {
        None
    }
}

/// Platform-consistent lookup in a per-environment brokered-key map (exact on
/// Unix, ASCII case-insensitive on Windows).
#[inline]
pub fn brokered_entry_in_map<'a>(
    map: &'a std::collections::BTreeMap<String, lpm_vault::BrokeredKeyEntry>,
    key: &str,
) -> Option<&'a lpm_vault::BrokeredKeyEntry> {
    if let Some(entry) = map.get(key) {
        return Some(entry);
    }
    if cfg!(windows) {
        map.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, entry)| entry)
    } else {
        None
    }
}

/// Platform-consistent lookup of `(environment, key)` in an
/// [`lpm_vault::EffectiveBrokered`] mirror (exact on Unix, ASCII
/// case-insensitive on Windows).
#[inline]
pub fn brokered_entry_for_platform<'a>(
    brokered: &'a lpm_vault::EffectiveBrokered,
    environment: &str,
    key: &str,
) -> Result<Option<&'a lpm_vault::BrokeredKeyEntry>, &'a str> {
    Ok(brokered
        .environment_entries(environment)?
        .and_then(|map| brokered_entry_in_map(map, key)))
}

/// Classifies a full [`lpm_vault::RunEnvironment`] (unfiltered by `vaultEnv`),
/// using `raw.values_environment` for Vault values, `requested_environment`
/// for overrides, and `other_env_values` / `other_env_overrides` for
/// cross-environment taint.
fn classify_run_environment(
    requested_environment: &str,
    raw: &lpm_vault::RunEnvironment,
    schema: Option<&lpm_env::EnvSchema>,
    with_patterns: bool,
) -> ProtectedEnvClassification {
    if !raw.protection.is_protected() {
        return ProtectedEnvClassification::default();
    }
    let is_forced_secret = |key: &str| schema.is_some_and(|s| s.is_secret(key));
    let mut hidden_keys = std::collections::BTreeSet::new();
    let mut current_inputs: Vec<lpm_common::secret_mask::SecretInput> = Vec::new();
    let mut other_inputs: Vec<lpm_common::secret_mask::SecretInput> = Vec::new();
    let mut public_candidates: Vec<(&str, &str)> = Vec::new();

    let cross_class_tainted_index: Option<std::collections::HashSet<(&str, &str)>> =
        (!raw.cross_class_tainted_keys.is_empty()).then(|| {
            raw.cross_class_tainted_keys
                .iter()
                .map(|(env_name, tainted_key)| (env_name.as_str(), tainted_key.as_str()))
                .collect()
        });

    // Classify current environment's Vault values against the environment they
    // actually came from (`default` on fallback). Keys reported as tainted by
    // an excluded environment class during broker projection stay hidden even
    // when marked public in the protection record.
    for (key, value) in &raw.values {
        let forced = is_forced_secret(key);
        if forced
            || !raw.protection.is_key_public(&raw.values_environment, key)
            || cross_class_tainted_index
                .as_ref()
                .is_some_and(|idx| idx.contains(&(raw.values_environment.as_str(), key.as_str())))
        {
            hidden_keys.insert(key.clone());
            current_inputs.push(if forced {
                lpm_common::secret_mask::SecretInput::forced_value(key, value.as_str())
            } else {
                lpm_common::secret_mask::SecretInput::value(key, value.as_str())
            });
        } else {
            public_candidates.push((key.as_str(), value.as_str()));
        }
    }

    // Personal overrides always belong to the requested environment.
    for (key, value) in &raw.overrides.set {
        let forced = is_forced_secret(key);
        if forced
            || !raw.protection.is_key_public(requested_environment, key)
            || cross_class_tainted_index
                .as_ref()
                .is_some_and(|idx| idx.contains(&(requested_environment, key.as_str())))
        {
            hidden_keys.insert(key.clone());
            current_inputs.push(if forced {
                lpm_common::secret_mask::SecretInput::forced_value(key, value.as_str())
            } else {
                lpm_common::secret_mask::SecretInput::value(key, value.as_str())
            });
        } else {
            public_candidates.push((key.as_str(), value.as_str()));
        }
    }

    // Hidden values from any other environment of the project also taint
    // public keys in the current environment (§5.1).
    for (other_env, values) in &raw.other_env_values {
        for (key, value) in values {
            let forced = is_forced_secret(key);
            if forced
                || !raw.protection.is_key_public(other_env, key)
                || cross_class_tainted_index
                    .as_ref()
                    .is_some_and(|idx| idx.contains(&(other_env.as_str(), key.as_str())))
            {
                other_inputs.push(if forced {
                    lpm_common::secret_mask::SecretInput::forced_value(key, value.as_str())
                } else {
                    lpm_common::secret_mask::SecretInput::value(key, value.as_str())
                });
            }
        }
    }
    for (other_env, overrides) in &raw.other_env_overrides {
        for (key, value) in &overrides.set {
            let forced = is_forced_secret(key);
            if forced
                || !raw.protection.is_key_public(other_env, key)
                || cross_class_tainted_index
                    .as_ref()
                    .is_some_and(|idx| idx.contains(&(other_env.as_str(), key.as_str())))
            {
                other_inputs.push(if forced {
                    lpm_common::secret_mask::SecretInput::forced_value(key, value.as_str())
                } else {
                    lpm_common::secret_mask::SecretInput::value(key, value.as_str())
                });
            }
        }
    }

    if current_inputs.is_empty() && other_inputs.is_empty() {
        return ProtectedEnvClassification {
            hidden_keys,
            pattern_set: None,
        };
    }

    let mut current_ps =
        if !current_inputs.is_empty() && (with_patterns || !public_candidates.is_empty()) {
            Some(lpm_common::secret_mask::PatternSet::build(&current_inputs))
        } else {
            None
        };

    if !public_candidates.is_empty() {
        let mut newly_tainted = false;
        let mut remaining_public: Vec<(&str, &str)> = Vec::new();
        // Check taint against the current environment's PatternSet first
        // (using `contains_secret`, which excludes end-of-input prefix triggers
        // so shared URL/token prefixes are never falsely tainted).
        for (key, value) in public_candidates {
            if env_key_in_set(&hidden_keys, key) {
                continue;
            }
            if current_ps
                .as_ref()
                .is_some_and(|ps| ps.contains_secret(value.as_bytes()))
            {
                hidden_keys.insert(key.to_owned());
                current_inputs.push(lpm_common::secret_mask::SecretInput::value(key, value));
                newly_tainted = true;
            } else {
                remaining_public.push((key, value));
            }
        }
        // Only build a separate PatternSet for other-environment hidden values
        // when untainted public candidates remain.
        if !remaining_public.is_empty() && !other_inputs.is_empty() {
            let other_ps = lpm_common::secret_mask::PatternSet::build(&other_inputs);
            if !other_ps.is_empty() {
                for (key, value) in remaining_public {
                    if !env_key_in_set(&hidden_keys, key)
                        && other_ps.contains_secret(value.as_bytes())
                    {
                        hidden_keys.insert(key.to_owned());
                        current_inputs
                            .push(lpm_common::secret_mask::SecretInput::value(key, value));
                        newly_tainted = true;
                    }
                }
            }
        }
        if newly_tainted && with_patterns {
            current_ps = Some(lpm_common::secret_mask::PatternSet::build(&current_inputs));
        }
    }

    let pattern_set = if with_patterns {
        current_ps.filter(|ps| !ps.is_empty())
    } else {
        None
    };

    ProtectedEnvClassification {
        hidden_keys,
        pattern_set,
    }
}

/// Builds a masking [`PatternSet`] covering hidden values across EVERY
/// environment of a protected project (for standalone consumers such as
/// `lpm tunnel`, `lpm inspect`, `lpm mcp serve`, and CLI cross-environment
/// taint checks).
pub fn build_all_environments_pattern_set(
    all: &lpm_vault::AllRunEnvironments,
    schema: Option<&lpm_env::EnvSchema>,
) -> Option<Arc<lpm_common::secret_mask::PatternSet>> {
    build_pattern_set_from_environments(
        &all.values,
        &all.overrides,
        &all.protection,
        &all.cross_class_tainted_keys,
        schema,
    )
}

/// Builds a masking [`PatternSet`] covering hidden values across `values` and
/// `overrides` under `protection`, `cross_class_tainted_keys`, and `schema`,
/// including transitive taint propagation for public keys whose values embed
/// a hidden secret.
pub fn build_pattern_set_from_environments<'a, I>(
    values: &lpm_vault::EnvironmentMap,
    overrides: I,
    protection: &lpm_vault::EffectiveProtection,
    cross_class_tainted_keys: &std::collections::BTreeSet<(String, String)>,
    schema: Option<&lpm_env::EnvSchema>,
) -> Option<Arc<lpm_common::secret_mask::PatternSet>>
where
    I: IntoIterator<Item = (&'a String, &'a PersonalOverrides)>,
{
    if !protection.is_protected() {
        return None;
    }
    let cross_class_tainted_index: Option<std::collections::HashSet<(&str, &str)>> =
        (!cross_class_tainted_keys.is_empty()).then(|| {
            cross_class_tainted_keys
                .iter()
                .map(|(env, key)| (env.as_str(), key.as_str()))
                .collect()
        });
    let is_forced_secret = |key: &str| schema.is_some_and(|s| s.is_secret(key));
    let mut inputs: Vec<lpm_common::secret_mask::SecretInput> = Vec::new();
    let mut public_candidates: Vec<(&str, &str)> = Vec::new();

    for (env_name, env_values) in values {
        for (key, value) in env_values {
            let forced = is_forced_secret(key);
            if forced
                || !protection.is_key_public(env_name, key)
                || cross_class_tainted_index
                    .as_ref()
                    .is_some_and(|idx| idx.contains(&(env_name.as_str(), key.as_str())))
            {
                inputs.push(if forced {
                    lpm_common::secret_mask::SecretInput::forced_value(key, value.as_str())
                } else {
                    lpm_common::secret_mask::SecretInput::value(key, value.as_str())
                });
            } else {
                public_candidates.push((key.as_str(), value.as_str()));
            }
        }
    }
    for (env_name, env_overrides) in overrides {
        for (key, value) in &env_overrides.set {
            let forced = is_forced_secret(key);
            if forced
                || !protection.is_key_public(env_name, key)
                || cross_class_tainted_index
                    .as_ref()
                    .is_some_and(|idx| idx.contains(&(env_name.as_str(), key.as_str())))
            {
                inputs.push(if forced {
                    lpm_common::secret_mask::SecretInput::forced_value(key, value.as_str())
                } else {
                    lpm_common::secret_mask::SecretInput::value(key, value.as_str())
                });
            } else {
                public_candidates.push((key.as_str(), value.as_str()));
            }
        }
    }
    if inputs.is_empty() {
        return None;
    }
    let mut ps = lpm_common::secret_mask::PatternSet::build(&inputs);
    while !ps.is_empty() && !public_candidates.is_empty() {
        let mut newly_tainted = false;
        let mut remaining = Vec::new();
        for (key, value) in public_candidates {
            if ps.contains_secret(value.as_bytes()) {
                inputs.push(lpm_common::secret_mask::SecretInput::value(key, value));
                newly_tainted = true;
            } else {
                remaining.push((key, value));
            }
        }
        public_candidates = remaining;
        if newly_tainted {
            ps = lpm_common::secret_mask::PatternSet::build(&inputs);
        } else {
            break;
        }
    }
    (!ps.is_empty()).then_some(ps)
}

/// Classifies Vault and personal-override values under `protection` and
/// `schema`, applying `lpm.json` `secret: true` overrides and taint propagation
/// for public keys whose values embed a hidden secret.
pub fn classify_protected_env(
    environment: &str,
    protection: &lpm_vault::EffectiveProtection,
    schema: Option<&lpm_env::EnvSchema>,
    vault_values: &HashMap<String, String>,
    overrides: &PersonalOverrides,
) -> ProtectedEnvClassification {
    if !protection.is_protected() {
        return ProtectedEnvClassification::default();
    }
    let raw = lpm_vault::RunEnvironment {
        values: vault_values.clone(),
        values_environment: environment.to_owned(),
        overrides: overrides.clone(),
        overrides_identity: None,
        protection: protection.clone(),
        brokered: lpm_vault::EffectiveBrokered::None,
        has_brokered_credentials: false,
        other_env_values: HashMap::new(),
        other_env_overrides: std::collections::BTreeMap::new(),
        values_projected: false,
        cross_class_tainted_keys: std::collections::BTreeSet::new(),
    };
    classify_run_environment(environment, &raw, schema, true)
}

fn build_vault_key_set<'a>(
    keys: &'a [String],
) -> std::collections::HashSet<std::borrow::Cow<'a, str>> {
    keys.iter()
        .map(|k| {
            if cfg!(windows) {
                std::borrow::Cow::Owned(k.to_ascii_lowercase())
            } else {
                std::borrow::Cow::Borrowed(k.as_str())
            }
        })
        .collect()
}

fn key_in_vault_key_set(
    key: &str,
    allowed: &std::collections::HashSet<std::borrow::Cow<'_, str>>,
) -> bool {
    if cfg!(windows) {
        let lower = key.to_ascii_lowercase();
        allowed.contains(lower.as_str())
    } else {
        allowed.contains(key)
    }
}

/// Filters `vault_vars` and `overrides.set` to only the keys declared in
/// `allowed_set`, returning the Vault/override keys that were stripped so callers
/// can also remove any shadowed `.env` copy of a stripped Vault key.
///
/// `overrides.unset` is never filtered because removals only delete variables
/// and must continue to remove `.env` variables even when `vaultEnv` is set.
fn filter_vault_env(
    vault_vars: &mut HashMap<String, String>,
    overrides: &mut PersonalOverrides,
    allowed_set: &std::collections::HashSet<std::borrow::Cow<'_, str>>,
) -> Vec<String> {
    let mut stripped = Vec::new();
    vault_vars.retain(|key, _| {
        if key_in_vault_key_set(key, allowed_set) {
            true
        } else {
            stripped.push(key.clone());
            false
        }
    });
    overrides.set.retain(|key, _| {
        if key_in_vault_key_set(key, allowed_set) {
            true
        } else {
            stripped.push(key.clone());
            false
        }
    });
    stripped.sort_unstable();
    stripped.dedup();
    stripped
}

struct LayerLoadOptions<'a> {
    vault_env: Option<&'a [String]>,
    apply_strict_closure: bool,
    allow_missing_env_override: Option<bool>,
    allow_missing_configured_files: bool,
    shell_precedence: bool,
    validate_raw_var_names: bool,
    requested_label: Option<&'a str>,
    bypass_cron_preloaded: bool,
}

impl Default for LayerLoadOptions<'_> {
    fn default() -> Self {
        Self {
            vault_env: None,
            apply_strict_closure: true,
            allow_missing_env_override: None,
            allow_missing_configured_files: false,
            shell_precedence: true,
            validate_raw_var_names: false,
            requested_label: None,
            bypass_cron_preloaded: false,
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal execution loader threads env mode, configured path, typed requested label, config, override policy, vaultEnv, and missing-env policy"
)]
pub(crate) fn load_project_env_layers_with_vault_env_and_metadata(
    project_dir: &Path,
    env_name: Option<&str>,
    configured_file_path: Option<&str>,
    requested_label: Option<&str>,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
    policy: OverridePolicy,
    vault_env: Option<&[String]>,
    allow_missing_env_override: Option<bool>,
) -> Result<ProjectEnvLayers, LpmError> {
    let mut cache = DotenvFileCache::default();
    load_project_env_layers_with_options(
        project_dir,
        env_name,
        configured_file_path,
        lpm_config,
        policy,
        LayerLoadOptions {
            vault_env,
            allow_missing_env_override,
            requested_label,
            ..LayerLoadOptions::default()
        },
        &mut cache,
    )
}

/// Loads project env layers and also resolves the winning `.env*` filename for
/// `target_key` from the exact same `DotenvFileCache` snapshot without reading
/// files twice or cloning secret values.
#[allow(clippy::too_many_arguments)]
pub(crate) fn load_project_env_layers_for_inspect(
    project_dir: &Path,
    env_name: Option<&str>,
    requested_label: Option<&str>,
    configured_file_path: Option<&str>,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
    policy: OverridePolicy,
    vault_env: Option<&[String]>,
    target_key: &str,
) -> Result<(ProjectEnvLayers, Option<String>), LpmError> {
    let mut cache = DotenvFileCache::default();
    let layers = load_project_env_layers_with_options(
        project_dir,
        env_name,
        configured_file_path,
        lpm_config,
        policy,
        LayerLoadOptions {
            vault_env,
            requested_label,
            allow_missing_env_override: Some(true),
            allow_missing_configured_files: true,
            ..LayerLoadOptions::default()
        },
        &mut cache,
    )?;
    if let Some(cron) = cron_preloaded_state()
        && cron_preloaded_matches_request(&cron, project_dir, env_name, requested_label, lpm_config)
    {
        return Ok((layers, None));
    }
    let source = find_key_in_dotenv_cascade_cached(
        project_dir,
        env_name,
        configured_file_path,
        lpm_config,
        target_key,
        &mut cache,
    )?;
    Ok((layers, source))
}

fn load_project_env_layers_with_options(
    project_dir: &Path,
    env_name: Option<&str>,
    configured_file_path: Option<&str>,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
    policy: OverridePolicy,
    options: LayerLoadOptions<'_>,
    cache: &mut DotenvFileCache,
) -> Result<ProjectEnvLayers, LpmError> {
    if !options.bypass_cron_preloaded
        && let Some(cron) = cron_preloaded_state()
    {
        // Same profile as the job (or no explicit `--env` override): reuse the
        // preloaded job variables and Vault protection metadata so credentials
        // survive child-env scrubbing without re-reading vault or personal
        // overrides.
        if cron_preloaded_matches_request(
            &cron,
            project_dir,
            env_name,
            options.requested_label,
            lpm_config,
        ) {
            return Ok(reconstruct_cron_preloaded_layers(
                project_dir,
                &cron,
                lpm_config,
                &options,
            ));
        }

        // Different profile requested (or cron job has no preloaded `--env`,
        // such as `-- <program>` or `--script` without `--env`): fail closed
        // when a different/explicit environment is requested on a project with
        // a linked vault (never prompt); otherwise load `.env` files only
        // without personal overrides and register secret values for active masking.
        if let Some(env_name) = env_name {
            lpm_env::resolver::validate_env_name(env_name).map_err(LpmError::EnvValidation)?;
        }
        let vault_env_requested = cron.profile.is_some()
            || env_name.is_some()
            || matches!(effective_cron_cli_explicit_env(), Some(Some(_)));
        if vault_env_requested && project_has_linked_vault(project_dir, lpm_config) {
            return Err(cron_env_not_approved_error(
                cron.job_name.as_deref(),
                env_name.unwrap_or(lpm_env::DEFAULT_ENVIRONMENT),
            ));
        }

        let mut outer_injected_set = if options.shell_precedence {
            unchanged_outer_injected_env_keys()
        } else {
            BTreeSet::new()
        };
        for key in &cron.keys {
            outer_injected_set.insert(key.clone());
        }

        let diff_env_label = options
            .validate_raw_var_names
            .then_some(env_name.unwrap_or(lpm_env::DEFAULT_ENVIRONMENT));
        let mut loaded = load_project_env_files_with_config_cached_inner(
            project_dir,
            env_name,
            configured_file_path,
            options.requested_label,
            lpm_config,
            true,
            &outer_injected_set,
            options.shell_precedence,
            diff_env_label,
            cache,
        )?;
        if let Some(requested_name) = env_name {
            let effective_allow_missing = options.allow_missing_env_override.unwrap_or_else(|| {
                allow_missing_env() || is_workspace_missing_env_allowed(project_dir, requested_name)
            });
            if !effective_allow_missing {
                ensure_requested_env_exists(
                    project_dir,
                    requested_name,
                    configured_file_path,
                    lpm_config,
                    false,
                )?;
            }
        }
        remove_dangerous_env_vars(&mut loaded, "project env");
        let cron_dotenv_pattern_set =
            build_cron_dotenv_pattern_set(&loaded, lpm_config.and_then(|c| c.env_schema.as_ref()));
        return Ok(ProjectEnvLayers {
            vars: loaded,
            requested_environment: env_name.unwrap_or(lpm_env::DEFAULT_ENVIRONMENT).to_owned(),
            environment_unchosen: env_name.is_none() && configured_file_path.is_none(),
            project_dir: Some(project_dir.to_path_buf()),
            outer_injected_keys_to_strip: outer_injected_set.into_iter().collect(),
            cron_dotenv_pattern_set,
            ..ProjectEnvLayers::default()
        });
    }

    if let Some(snapshot) = lpm_config.and_then(|config| config.env_schema_resolution.as_ref()) {
        snapshot
            .verify_dependencies()
            .map_err(|error| LpmError::EnvValidation(error.to_string()))?;
    }

    if let Some(env_name) = env_name {
        lpm_env::resolver::validate_env_name(env_name).map_err(LpmError::EnvValidation)?;
    }

    let outer_injected_set = if options.shell_precedence {
        unchanged_outer_injected_env_keys()
    } else {
        BTreeSet::new()
    };

    let diff_env_label = options
        .validate_raw_var_names
        .then_some(env_name.unwrap_or(lpm_env::DEFAULT_ENVIRONMENT));
    let mut deferred_missing_alias_file = None;
    let mut loaded = match load_project_env_files_with_config_cached_inner(
        project_dir,
        env_name,
        configured_file_path,
        options.requested_label,
        lpm_config,
        !options.allow_missing_configured_files,
        &outer_injected_set,
        options.shell_precedence,
        diff_env_label,
        cache,
    ) {
        Ok(loaded) => loaded,
        Err(err) if is_missing_env_alias_file_error(&err) => {
            deferred_missing_alias_file = Some(err);
            load_project_env_files_with_config_cached_inner(
                project_dir,
                env_name,
                configured_file_path,
                options.requested_label,
                lpm_config,
                false,
                &outer_injected_set,
                options.shell_precedence,
                diff_env_label,
                cache,
            )?
        }
        Err(err) => return Err(err),
    };

    if !loaded.is_empty() {
        tracing::debug!(
            "loaded {} env var(s) from .env files{}",
            loaded.len(),
            env_name.map(|m| format!(" (env: {m})")).unwrap_or_default()
        );
    }

    let read_key = crate::env_access::VaultReadKey {
        project_dir: project_dir.to_path_buf(),
        env_name: env_name.map(ToOwned::to_owned),
        with_overrides: matches!(policy, OverridePolicy::Apply),
    };
    let read = crate::env_access::read_vault(read_key, || {
        match policy {
            OverridePolicy::Apply => {
                if !crate::env_access::vault_reads_are_fresh()
                    && let Some(config) = lpm_config
                {
                    lpm_vault::try_get_run_environment_for_project_vault(
                        project_dir,
                        config.vault.as_deref(),
                        env_name,
                    )
                } else {
                    lpm_vault::try_get_run_environment(project_dir, env_name)
                }
            }
            OverridePolicy::Exclude => {
                lpm_vault::try_get_run_environment_excluding_overrides(project_dir, env_name)
            }
        }
        .map(Arc::new)
    })
    .map_err(vault_error(LpmError::EnvValidation))?;

    let has_brokered_for_env = env_name.is_some_and(|requested_name| {
        matches!(
            &read.brokered,
            lpm_vault::EffectiveBrokered::Mirror(mirror)
                if mirror.0.get(requested_name).is_some_and(|entries| !entries.is_empty())
        )
    });
    if let Some(missing_alias_err) = deferred_missing_alias_file
        && read.values.is_empty()
        && read.overrides.is_empty()
        && !has_brokered_for_env
    {
        return Err(missing_alias_err);
    }

    if let Some(requested_name) = env_name {
        let effective_allow_missing = options.allow_missing_env_override.unwrap_or_else(|| {
            allow_missing_env() || is_workspace_missing_env_allowed(project_dir, requested_name)
        });
        if !effective_allow_missing {
            let matched_in_vault_read = (read.values_environment == requested_name
                && !read.values.is_empty())
                || !read.overrides.is_empty()
                || has_brokered_for_env;
            if !matched_in_vault_read {
                ensure_requested_env_exists(
                    project_dir,
                    requested_name,
                    configured_file_path,
                    lpm_config,
                    false,
                )?;
            }
        }
    }
    let raw_vault_read = Some(Arc::clone(&read));
    let mut vault_vars = read.values.clone();
    let mut overrides = read.overrides.clone();
    if let Some(env_label) = diff_env_label {
        validate_raw_diff_var_names(env_label, &vault_vars)?;
        validate_raw_diff_var_names(env_label, &overrides.set)?;
    }
    let overrides_identity = read.overrides_identity;
    let protection = read.protection.clone();
    let brokered = read.brokered.clone();
    let has_brokered_credentials = read.has_brokered_credentials;
    let requested_environment = env_name.unwrap_or(lpm_env::DEFAULT_ENVIRONMENT).to_owned();

    let contract_closure_allowlist: Option<Vec<String>> = options
        .apply_strict_closure
        .then(|| {
            lpm_config
                .and_then(|config| config.env_schema.as_ref())
                .filter(|schema| schema.strict_closure)
                .map(|schema| {
                    let mut keys: Vec<String> = schema.vars.keys().cloned().collect();
                    keys.sort();
                    match options.vault_env {
                        Some(task_allowed) => {
                            let task_set = build_vault_key_set(task_allowed);
                            keys.into_iter()
                                .filter(|key| key_in_vault_key_set(key, &task_set))
                                .collect()
                        }
                        None => keys,
                    }
                })
        })
        .flatten();
    let effective_vault_env: Option<&[String]> =
        contract_closure_allowlist.as_deref().or(options.vault_env);

    let (stripped_vault_keys, broker_binding_ids) = if let Some(allowed) = effective_vault_env {
        let allowed_set = build_vault_key_set(allowed);
        let mut stripped = filter_vault_env(&mut vault_vars, &mut overrides, &allowed_set);
        let binding_ids = match &brokered {
            lpm_vault::EffectiveBrokered::Mirror(mirror) => {
                let effective_env = if mirror
                    .0
                    .get(&requested_environment)
                    .is_some_and(|m| !m.is_empty())
                {
                    requested_environment.as_str()
                } else {
                    read.values_environment.as_str()
                };
                if let Some(entries) = mirror.0.get(effective_env) {
                    let mut ids = Vec::new();
                    for (env_key, entry) in entries {
                        if key_in_vault_key_set(env_key, &allowed_set) {
                            ids.push(entry.binding_id.clone());
                        } else {
                            stripped.push(env_key.clone());
                        }
                    }
                    ids.sort();
                    ids.dedup();
                    Some(ids)
                } else {
                    None
                }
            }
            _ => None,
        };
        if !stripped.is_empty() {
            stripped.sort_unstable();
            stripped.dedup();
            let stripped_set = build_vault_key_set(&stripped);
            loaded.retain(|key, _| !key_in_vault_key_set(key, &stripped_set));
        }
        (stripped, binding_ids)
    } else {
        (Vec::new(), None)
    };

    let vault_count = vault_vars.len();
    if vault_count > 0 {
        tracing::debug!("loaded {vault_count} env var(s) from vault");
        merge_project_env(&mut loaded, &vault_vars)?;
    }

    remove_dangerous_env_vars(&mut loaded, "project env");

    Ok(ProjectEnvLayers {
        vars: loaded,
        overrides: Arc::new(overrides),
        overrides_identity,
        composed: None,
        vault_count,
        vault_values: vault_vars,
        protection,
        brokered,
        has_brokered_credentials,
        requested_environment,
        raw_vault_read,
        stripped_vault_keys,
        vault_env_allowlist: effective_vault_env.map(|allowed| allowed.to_vec()),
        environment_unchosen: env_name.is_none() && configured_file_path.is_none(),
        broker_binding_ids,
        cached_classification: None,
        project_dir: Some(project_dir.to_path_buf()),
        outer_injected_keys_to_strip: outer_injected_set.into_iter().collect(),
        cron_dotenv_pattern_set: None,
    })
}

/// Caches canonicalized paths and parsed `.env` file contents across repeated
/// environment evaluations for a single project directory (such as `lpm env ls`),
/// so shared files like `.env` and `.env.local` are read and parsed once per project.
///
/// Attempting to reuse a cache instance across a different project directory
/// returns an error rather than serving stale values from the first project.
#[derive(Default)]
pub struct DotenvFileCache {
    bound_project_dir: Option<PathBuf>,
    project_root: Option<Result<PathBuf, String>>,
    files: HashMap<String, Result<HashMap<String, String>, String>>,
}

impl Drop for DotenvFileCache {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        for map in self.files.values_mut().flatten() {
            for value in map.values_mut() {
                value.zeroize();
            }
        }
    }
}

impl DotenvFileCache {
    /// Create a cache bound to `project_dir`.
    pub fn new(project_dir: &Path) -> Self {
        Self {
            bound_project_dir: Some(project_dir.to_path_buf()),
            project_root: None,
            files: HashMap::new(),
        }
    }

    fn verify_bound_project(&mut self, project_dir: &Path) -> Result<(), LpmError> {
        let incoming_canonical = project_dir.canonicalize().map_err(|error| {
            LpmError::EnvValidation(format!(
                "could not resolve project directory '{}': {error}",
                project_dir.display()
            ))
        })?;
        match self.bound_project_dir.as_deref() {
            None => {
                self.bound_project_dir = Some(project_dir.to_path_buf());
                self.project_root = Some(Ok(incoming_canonical));
                Ok(())
            }
            Some(bound) => {
                let bound_canonical = self
                    .project_root
                    .get_or_insert_with(|| {
                        bound.canonicalize().map_err(|error| {
                            format!(
                                "could not resolve project directory '{}': {error}",
                                bound.display()
                            )
                        })
                    })
                    .as_ref()
                    .map_err(|msg| LpmError::EnvValidation(msg.clone()))?;
                if &incoming_canonical != bound_canonical {
                    return Err(LpmError::EnvValidation(format!(
                        "dotenv file cache bound to '{}' cannot be reused for '{}'",
                        bound_canonical.display(),
                        incoming_canonical.display()
                    )));
                }
                Ok(())
            }
        }
    }

    fn load_file(
        &mut self,
        project_dir: &Path,
        file_path: &str,
    ) -> Result<&HashMap<String, String>, LpmError> {
        self.verify_bound_project(project_dir)?;
        if !self.files.contains_key(file_path) {
            let parsed = self
                .contained_path(project_dir, file_path)
                .and_then(|resolved| parse_env_file(&resolved).map_err(|error| error.to_string()));
            self.files.insert(file_path.to_owned(), parsed);
        }
        self.files[file_path]
            .as_ref()
            .map_err(|message| LpmError::EnvValidation(message.clone()))
    }

    fn contained_path(&mut self, project_dir: &Path, file_path: &str) -> Result<PathBuf, String> {
        let path = project_dir.join(file_path);
        if !path.exists() {
            return Ok(path);
        }
        let project_root = self
            .project_root
            .get_or_insert_with(|| {
                project_dir.canonicalize().map_err(|error| {
                    format!(
                        "could not resolve project directory '{}': {error}",
                        project_dir.display()
                    )
                })
            })
            .as_ref()
            .map_err(Clone::clone)?;
        let canonical_path = path.canonicalize().map_err(|error| {
            format!(
                "could not resolve environment file '{}': {error}",
                path.display()
            )
        })?;
        if !canonical_path.starts_with(project_root) {
            return Err(format!(
                "environment file '{}' resolves outside the project directory",
                path.display()
            ));
        }
        Ok(canonical_path)
    }
}

/// Load only project files using an already resolved environment and configuration.
pub fn load_project_env_files_with_config(
    project_dir: &Path,
    env_name: Option<&str>,
    configured_file_path: Option<&str>,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<HashMap<String, String>, LpmError> {
    let mut cache = DotenvFileCache::default();
    load_project_env_files_with_config_cached(
        project_dir,
        env_name,
        configured_file_path,
        lpm_config,
        &mut cache,
    )
}

/// [`load_project_env_files_with_config`] reusing `cache` across environments so
/// shared `.env` files are canonicalized, read, and parsed at most once.
pub fn load_project_env_files_with_config_cached(
    project_dir: &Path,
    env_name: Option<&str>,
    configured_file_path: Option<&str>,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
    cache: &mut DotenvFileCache,
) -> Result<HashMap<String, String>, LpmError> {
    let outer_injected = unchanged_outer_injected_env_keys();
    load_project_env_files_with_config_cached_inner(
        project_dir,
        env_name,
        configured_file_path,
        None,
        lpm_config,
        false,
        &outer_injected,
        true,
        None,
        cache,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal file loader coordinates env mode, configured path, typed requested label, missing-file check, outer-injected set, shell precedence, diff name validation, and cache"
)]
fn load_project_env_files_with_config_cached_inner(
    project_dir: &Path,
    env_name: Option<&str>,
    configured_file_path: Option<&str>,
    requested_label: Option<&str>,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
    require_configured_files: bool,
    outer_injected: &BTreeSet<String>,
    shell_precedence: bool,
    validate_diff_label: Option<&str>,
    cache: &mut DotenvFileCache,
) -> Result<HashMap<String, String>, LpmError> {
    // Load .env files — use inheritance chain if `environments` is configured
    let loaded = if let Some(env_name) = env_name
        && let Some(config) = lpm_config
        && let Some(envs_config) = &config.environments
    {
        match lpm_env::resolve_chain(envs_config, env_name) {
            Ok(chain) => {
                tracing::debug!("resolved env chain for '{env_name}': {}", chain.join(" → "));
                if chain.is_empty()
                    && let Some(path) = configured_file_path
                {
                    load_env_from_configured_path_cached_inner(
                        project_dir,
                        path,
                        require_configured_files.then_some((env_name, requested_label)),
                        lpm_config,
                        outer_injected,
                        shell_precedence,
                        validate_diff_label,
                        cache,
                    )?
                } else {
                    load_env_from_chain_cached_inner(
                        project_dir,
                        &chain,
                        require_configured_files.then_some((env_name, requested_label)),
                        lpm_config,
                        outer_injected,
                        shell_precedence,
                        validate_diff_label,
                        cache,
                    )?
                }
            }
            Err(_) if !envs_config.envs.contains_key(env_name) => {
                // An undeclared environment must preserve an explicit file mapping.
                tracing::debug!(
                    "env '{env_name}' not in environments config, using file mapping or standard loading"
                );
                match configured_file_path {
                    Some(path) => load_env_from_configured_path_cached_inner(
                        project_dir,
                        path,
                        require_configured_files.then_some((env_name, requested_label)),
                        lpm_config,
                        outer_injected,
                        shell_precedence,
                        validate_diff_label,
                        cache,
                    )?,
                    None => load_env_files_cached_inner(
                        project_dir,
                        Some(env_name),
                        outer_injected,
                        shell_precedence,
                        validate_diff_label,
                        cache,
                    )?,
                }
            }
            Err(e) => {
                // Cycle or other structural error — hard fail
                return Err(LpmError::EnvValidation(e));
            }
        }
    } else if let Some(file_path) = configured_file_path {
        load_env_from_configured_path_cached_inner(
            project_dir,
            file_path,
            require_configured_files.then_some((env_name.unwrap_or("default"), requested_label)),
            lpm_config,
            outer_injected,
            shell_precedence,
            validate_diff_label,
            cache,
        )?
    } else {
        // Standard loading (no environments config or no env name)
        load_env_files_cached_inner(
            project_dir,
            env_name,
            outer_injected,
            shell_precedence,
            validate_diff_label,
            cache,
        )?
    };

    Ok(loaded)
}

/// Returns the relative filename of the winning `.env*` file defining
/// `target_key` using the already-populated `cache` (zero extra disk reads and
/// zero secret value cloning).
fn find_key_in_dotenv_cascade_cached(
    project_dir: &Path,
    env_name: Option<&str>,
    configured_file_path: Option<&str>,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
    target_key: &str,
    cache: &mut DotenvFileCache,
) -> Result<Option<String>, LpmError> {
    if is_denied_env_var(target_key) {
        return Ok(None);
    }
    let file_paths: Vec<String> = if let Some(env_name) = env_name
        && let Some(config) = lpm_config
        && let Some(envs_config) = &config.environments
    {
        match lpm_env::resolve_chain(envs_config, env_name) {
            Ok(chain) => {
                let mut paths = Vec::with_capacity(chain.len() * 2);
                for file_path in chain {
                    let local = format!("{file_path}.local");
                    paths.push(file_path);
                    paths.push(local);
                }
                paths
            }
            Err(_) if !envs_config.envs.contains_key(env_name) => match configured_file_path {
                Some(path) => vec![
                    ".env".to_owned(),
                    ".env.local".to_owned(),
                    path.to_owned(),
                    format!("{path}.local"),
                ],
                None => standard_dotenv_paths(Some(env_name)),
            },
            Err(e) => return Err(LpmError::EnvValidation(e)),
        }
    } else if let Some(file_path) = configured_file_path {
        vec![
            ".env".to_owned(),
            ".env.local".to_owned(),
            file_path.to_owned(),
            format!("{file_path}.local"),
        ]
    } else {
        standard_dotenv_paths(env_name)
    };

    for path in file_paths.into_iter().rev() {
        let parsed = cache.load_file(project_dir, &path)?;
        let matches = if cfg!(windows) {
            parsed.keys().any(|k| k.eq_ignore_ascii_case(target_key))
        } else {
            parsed.contains_key(target_key)
        };
        if matches {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

fn standard_dotenv_paths(mode: Option<&str>) -> Vec<String> {
    let mut paths = vec![".env".to_owned(), ".env.local".to_owned()];
    if let Some(mode) = mode {
        paths.push(format!(".env.{mode}"));
        paths.push(format!(".env.{mode}.local"));
    }
    paths
}

/// Merge stored values using the runner's process-safety and casing policy.
pub fn merge_stored_project_env(
    target: &mut HashMap<String, String>,
    values: &HashMap<String, String>,
) -> Result<(), LpmError> {
    merge_project_env(target, values)?;
    remove_dangerous_env_vars(target, "project env");
    Ok(())
}

/// Resolve an explicit selection or the configured default from one snapshot.
pub fn resolve_project_environment(
    env_name: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<lpm_env::ResolvedEnv, LpmError> {
    let empty = HashMap::new();
    let mut resolved = lpm_env::resolver::resolve_checked(
        env_name.unwrap_or("default"),
        config.map_or(&empty, |config| &config.env),
        config.and_then(|config| config.environments.as_ref()),
    )
    .map_err(LpmError::EnvValidation)?;
    resolved.implicit_default = env_name.is_none() && resolved.source == lpm_env::EnvSource::Vault;
    Ok(resolved)
}

/// Resolve an environment for an execution entry point (`run`, `exec`,
/// `run-file`, `dev`, or `env print`).
///
/// When `env_name` is `None` and an outer `lpm` in the same project explicitly
/// selected `--env <canonical>`, inherits that canonical identity directly
/// without re-resolving it as an alias and without letting a configured
/// default (`env.default` / `environments.default`) displace it.
///
/// Returns `(resolved, inherited_from_outer)`.
pub fn resolve_execution_environment(
    project_dir: &Path,
    env_name: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<(lpm_env::ResolvedEnv, bool), LpmError> {
    if env_name.is_none()
        && let Some(cron_canonical) = cron_preloaded_env_for_project(project_dir)
    {
        let resolved = resolve_stored_project_environment(&cron_canonical, config)?;
        return Ok((resolved, true));
    }
    if env_name.is_none()
        && let Some(outer_canonical) = outer_selected_env_for_project(project_dir)
    {
        let resolved = resolve_stored_project_environment(&outer_canonical, config)?;
        return Ok((resolved, true));
    }
    Ok((resolve_project_environment(env_name, config)?, false))
}

/// Load values without schema validation using an existing configuration
/// snapshot: layers 1, 2 and 4, without service values.
pub fn load_project_env_unvalidated_with_config(
    project_dir: &Path,
    env_name: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
    policy: OverridePolicy,
) -> Result<ChildEnv, LpmError> {
    let resolved = resolve_project_environment(env_name, config)?;
    load_project_env_layers_for_resolved(project_dir, &resolved, config, policy)?
        .compose(None, None)
}

/// Load an inventory or command identity without reinterpreting its storage
/// key as an alias: layers 1, 2 and 4, without service values.
pub fn load_project_env_unvalidated_for_resolved(
    project_dir: &Path,
    resolved: &lpm_env::ResolvedEnv,
    config: Option<&lpm_json::LpmJsonConfig>,
    policy: OverridePolicy,
) -> Result<ChildEnv, LpmError> {
    load_project_env_layers_for_resolved(project_dir, resolved, config, policy)?.compose(None, None)
}

/// Like [`load_project_env_unvalidated_for_resolved`], with an explicit
/// `allow_missing_env` override (`None` falls back to the process flag).
pub fn load_project_env_unvalidated_for_resolved_with_missing_policy(
    project_dir: &Path,
    resolved: &lpm_env::ResolvedEnv,
    config: Option<&lpm_json::LpmJsonConfig>,
    policy: OverridePolicy,
    allow_missing_env_override: Option<bool>,
) -> Result<ChildEnv, LpmError> {
    let mut cache = DotenvFileCache::default();
    load_project_env_layers_with_options(
        project_dir,
        resolved_load_mode(resolved),
        resolved.file_path.as_deref(),
        config,
        policy,
        LayerLoadOptions {
            allow_missing_env_override,
            requested_label: resolved.alias.as_deref(),
            ..LayerLoadOptions::default()
        },
        &mut cache,
    )?
    .compose(None, None)
}

/// Load a resolved project environment for `lpm env diff`, comparing the
/// project's own `.env` files, vault values, and overrides without hiding keys
/// that happen to be exported in the caller's shell, and validating raw keys
/// before warnings or process-value checks so malformed lines never leak values.
pub fn load_project_env_for_diff(
    project_dir: &Path,
    resolved: &lpm_env::ResolvedEnv,
    requested_label: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
    policy: OverridePolicy,
    allow_missing_env_override: Option<bool>,
) -> Result<ChildEnv, LpmError> {
    let mut cache = DotenvFileCache::default();
    load_project_env_layers_with_options(
        project_dir,
        resolved_load_mode(resolved),
        resolved.file_path.as_deref(),
        config,
        policy,
        LayerLoadOptions {
            allow_missing_env_override,
            shell_precedence: false,
            validate_raw_var_names: true,
            requested_label: requested_label.or(resolved.alias.as_deref()),
            ..LayerLoadOptions::default()
        },
        &mut cache,
    )?
    .compose(None, None)
}

/// Pre-validate a resolved environment selection (configured files + existence)
/// before spawning tasks, reusing `cache` across tasks in the same project.
pub fn prevalidate_resolved_environment(
    project_dir: &Path,
    resolved: &lpm_env::ResolvedEnv,
    requested_label: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
    allow_missing_env_override: Option<bool>,
    cache: &mut DotenvFileCache,
) -> Result<(), LpmError> {
    let mode = resolved_load_mode(resolved);
    let configured_path = resolved.file_path.as_deref();
    if mode.is_none() && configured_path.is_none() {
        return Ok(());
    }
    if let Some(cron) = cron_preloaded_state() {
        if cron_preloaded_matches_request(
            &cron,
            project_dir,
            mode,
            requested_label.or(resolved.alias.as_deref()),
            config,
        ) {
            return Ok(());
        }
        if project_has_linked_vault(project_dir, config) {
            return Err(cron_env_not_approved_error(
                cron.job_name.as_deref(),
                mode.unwrap_or(lpm_env::DEFAULT_ENVIRONMENT),
            ));
        }
    }
    // Always enforce configured file existence (even when --allow-missing-env is set),
    // except when an `env.<alias>` mapping serves an existing Vault environment.
    if let Err(err) = load_project_env_files_with_config_cached_inner(
        project_dir,
        mode,
        configured_path,
        requested_label.or(resolved.alias.as_deref()),
        config,
        true,
        &BTreeSet::new(),
        false,
        None,
        cache,
    ) {
        let served_by_vault = is_missing_env_alias_file_error(&err)
            && mode.is_some_and(|canonical| {
                lpm_vault::list_stored_environment_names_for_env(project_dir, canonical)
                    .ok()
                    .is_some_and(|names| {
                        names
                            .iter()
                            .any(|n| n == canonical || n == lpm_env::DEFAULT_ENVIRONMENT)
                    })
            });
        if !served_by_vault {
            return Err(err);
        }
    }
    if let Some(canonical) = mode {
        let effective_allow_missing = allow_missing_env_override.unwrap_or_else(|| {
            allow_missing_env() || is_workspace_missing_env_allowed(project_dir, canonical)
        });
        ensure_requested_env_exists(
            project_dir,
            canonical,
            configured_path,
            config,
            effective_allow_missing,
        )?;
    }
    Ok(())
}

/// Returns whether `project_dir` recognizes `resolved` via `environments.<name>`,
/// an explicit `env` mapping, `.env.<name>` / `.env.<name>.local`, or a stored
/// vault environment.
pub fn project_knows_environment(
    project_dir: &Path,
    resolved: &lpm_env::ResolvedEnv,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<bool, LpmError> {
    let Some(canonical) = resolved_load_mode(resolved) else {
        return Ok(true);
    };
    if canonical == lpm_env::DEFAULT_ENVIRONMENT || resolved.file_path.is_some() {
        return Ok(true);
    }
    if config
        .and_then(|c| c.environments.as_ref())
        .is_some_and(|envs| envs.envs.contains_key(canonical))
    {
        return Ok(true);
    }
    if project_dir.join(format!(".env.{canonical}")).is_file()
        || project_dir
            .join(format!(".env.{canonical}.local"))
            .is_file()
    {
        return Ok(true);
    }
    let stored_names = lpm_vault::list_stored_environment_names_for_env(project_dir, canonical)
        .map_err(vault_error(LpmError::EnvValidation))?;
    Ok(stored_names.iter().any(|name| name == canonical))
}

/// Return available environment names for `project_dir` (for building workspace-level
/// `env_not_found` suggestions when none of the selected members know `--env`).
pub fn available_environments_for_project(
    project_dir: &Path,
    requested_name: &str,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<Vec<String>, LpmError> {
    let stored_names =
        lpm_vault::list_stored_environment_names_for_env(project_dir, requested_name)
            .map_err(vault_error(LpmError::EnvValidation))?;
    Ok(discover_available_environments(
        project_dir,
        config,
        &stored_names,
    ))
}

/// Build the structured `LpmError::EnvNotFound` envelope for a missing environment name.
pub fn build_env_not_found_error(requested_name: &str, available: Vec<String>) -> LpmError {
    let did_you_mean = closest_env_name(requested_name, &available);
    let mut message = format!(
        "environment `{requested_name}` was not found (no declared `environments.{requested_name}` in lpm.json, no `.env.{requested_name}` file, and no stored `{requested_name}` environment)"
    );
    if let Some(suggestion) = &did_you_mean {
        message.push_str(&format!("; did you mean `{suggestion}`?"));
    } else if !available.is_empty() {
        message.push_str(&format!("; available: {}", available.join(", ")));
    }
    LpmError::EnvNotFound(Box::new(lpm_common::EnvNotFoundContext {
        requested: requested_name.to_owned(),
        available,
        did_you_mean,
        missing_file: None,
        config_key: None,
        allow_missing_env_hint: true,
        message,
    }))
}

/// Verify that an explicitly requested environment matches at least one of:
/// a declared `environments.<name>` in `lpm.json`, an explicit `env` mapping,
/// `.env.<name>` / `.env.<name>.local` on disk, or a stored vault environment.
///
/// Exposed publicly so `run`, `exec`, `env print`, `env diff`, and `dev` all
/// enforce the same fail-closed contract and `--allow-missing-env` escape hatch.
pub fn ensure_requested_env_exists(
    project_dir: &Path,
    requested_name: &str,
    configured_file_path: Option<&str>,
    config: Option<&lpm_json::LpmJsonConfig>,
    allow_missing_env: bool,
) -> Result<(), LpmError> {
    if allow_missing_env {
        return Ok(());
    }
    if requested_name == lpm_env::DEFAULT_ENVIRONMENT {
        return Ok(());
    }
    if configured_file_path.is_some() {
        return Ok(());
    }
    if config
        .and_then(|c| c.environments.as_ref())
        .is_some_and(|envs| envs.envs.contains_key(requested_name))
    {
        return Ok(());
    }
    if project_dir.join(format!(".env.{requested_name}")).is_file()
        || project_dir
            .join(format!(".env.{requested_name}.local"))
            .is_file()
    {
        return Ok(());
    }

    let stored_names =
        lpm_vault::list_stored_environment_names_for_env(project_dir, requested_name)
            .map_err(vault_error(LpmError::EnvValidation))?;
    if stored_names.iter().any(|name| name == requested_name) {
        return Ok(());
    }

    let available = discover_available_environments(project_dir, config, &stored_names);
    Err(build_env_not_found_error(requested_name, available))
}

fn configured_env_alias_key(
    env_name: &str,
    file_path: &str,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
) -> Option<String> {
    let config = lpm_config?;
    if config.env.get(env_name).is_some_and(|p| p == file_path) {
        return Some(format!("env.{env_name}"));
    }
    config
        .env
        .iter()
        .filter(|(_, configured)| configured.as_str() == file_path)
        .map(|(alias, _)| alias.as_str())
        .min()
        .map(|alias| format!("env.{alias}"))
}

fn configured_environment_file_key(
    env_name: &str,
    file_path: &str,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
) -> String {
    if let Some(envs) = lpm_config.and_then(|c| c.environments.as_ref()) {
        if envs
            .envs
            .get(env_name)
            .is_some_and(|def| def.file() == Some(file_path))
        {
            return format!("environments.{env_name}.file");
        }
        if let Some(owner) = envs
            .envs
            .iter()
            .filter(|(_, def)| def.file() == Some(file_path))
            .map(|(name, _)| name.as_str())
            .min()
        {
            return format!("environments.{owner}.file");
        }
    }
    format!("environments.{env_name}.file")
}

fn discover_available_environments(
    project_dir: &Path,
    config: Option<&lpm_json::LpmJsonConfig>,
    stored_names: &[String],
) -> Vec<String> {
    let mut names = BTreeSet::new();
    if project_dir.join(".env").is_file() || project_dir.join(".env.local").is_file() {
        names.insert(lpm_env::DEFAULT_ENVIRONMENT.to_owned());
    }
    if let Some(config) = config {
        if let Some(envs) = &config.environments {
            for key in envs.envs.keys() {
                names.insert(key.clone());
            }
        }
        for (alias, file_path) in &config.env {
            if !project_dir.join(file_path).is_file() {
                continue;
            }
            if let Some(mode) = lpm_env::resolver::extract_mode_from_env_path(file_path) {
                names.insert(mode.to_owned());
            } else {
                names.insert(alias.clone());
            }
        }
    }
    for stored in stored_names {
        names.insert(stored.clone());
    }
    if let Ok(entries) = std::fs::read_dir(project_dir) {
        for entry in entries.flatten() {
            let file_type = entry.file_type();
            if !file_type.is_ok_and(|ft| ft.is_file() || ft.is_symlink()) {
                continue;
            }
            let Some(file_name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if let Some(rest) = file_name.strip_prefix(".env.") {
                let candidate = rest.strip_suffix(".local").unwrap_or(rest);
                if matches!(
                    candidate,
                    "" | "local" | "example" | "sample" | "template" | "dist"
                ) {
                    continue;
                }
                if lpm_env::resolver::validate_env_name(candidate).is_ok() {
                    names.insert(candidate.to_owned());
                }
            }
        }
    }
    names.into_iter().collect()
}

fn discover_dotenv_file_names(project_dir: &Path) -> Vec<String> {
    let mut files = BTreeSet::new();
    if let Ok(entries) = std::fs::read_dir(project_dir) {
        for entry in entries.flatten() {
            if !entry
                .file_type()
                .is_ok_and(|ft| ft.is_file() || ft.is_symlink())
            {
                continue;
            }
            if let Some(name) = entry.file_name().to_str()
                && (name == ".env" || name.starts_with(".env."))
                && !matches!(name, ".env.example" | ".env.sample" | ".env.template")
            {
                files.insert(name.to_owned());
            }
        }
    }
    files.into_iter().collect()
}

fn closest_env_name(requested: &str, available: &[String]) -> Option<String> {
    let req_lower = requested.to_ascii_lowercase();
    let max_distance = (req_lower.len() / 2).clamp(1, 3);
    available
        .iter()
        .filter_map(|candidate| {
            let cand_lower = candidate.to_ascii_lowercase();
            let dist = lpm_common::damerau_levenshtein(&req_lower, &cand_lower);
            (dist > 0 && dist <= max_distance).then_some((dist, candidate))
        })
        .min_by(|(d1, c1), (d2, c2)| d1.cmp(d2).then_with(|| c1.cmp(c2)))
        .map(|(_, candidate)| candidate.clone())
}

fn is_missing_env_alias_file_error(err: &LpmError) -> bool {
    matches!(
        err,
        LpmError::EnvNotFound(ctx)
            if ctx.missing_file.is_some()
                && ctx.config_key.as_deref().is_some_and(|k| k.starts_with("env."))
    )
}

fn missing_configured_file_error(
    project_dir: &Path,
    requested: &str,
    missing_file: &str,
    config_key: String,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
) -> LpmError {
    let stored_names = lpm_vault::list_stored_environment_names_for_env(project_dir, requested)
        .unwrap_or_default();
    let available = discover_available_environments(project_dir, lpm_config, &stored_names);
    let dotenv_files = discover_dotenv_file_names(project_dir);
    let did_you_mean = closest_env_name(missing_file, &dotenv_files)
        .or_else(|| closest_env_name(requested, &available));
    let mut message = format!(
        "configured environment file `{missing_file}` (from `{config_key}` in lpm.json) does not exist"
    );
    if let Some(suggestion) = &did_you_mean {
        message.push_str(&format!("; did you mean `{suggestion}`?"));
    }
    LpmError::EnvNotFound(Box::new(lpm_common::EnvNotFoundContext {
        requested: requested.to_owned(),
        available,
        did_you_mean,
        missing_file: Some(missing_file.to_owned()),
        config_key: Some(config_key),
        allow_missing_env_hint: false,
        message,
    }))
}

/// Layers 1, 2 and 4 of a resolved identity, for a caller that merges
/// service values before the personal overrides.
pub fn load_project_env_layers_for_resolved(
    project_dir: &Path,
    resolved: &lpm_env::ResolvedEnv,
    config: Option<&lpm_json::LpmJsonConfig>,
    policy: OverridePolicy,
) -> Result<ProjectEnvLayers, LpmError> {
    load_project_env_layers_with_vault_env_and_metadata(
        project_dir,
        resolved_load_mode(resolved),
        resolved.file_path.as_deref(),
        resolved.alias.as_deref(),
        config,
        policy,
        None,
        None,
    )
}

/// Like [`load_project_env_layers_for_resolved`], with an explicit
/// `allow_missing_env` override (`None` falls back to the process flag).
pub fn load_project_env_layers_for_resolved_with_missing_policy(
    project_dir: &Path,
    resolved: &lpm_env::ResolvedEnv,
    config: Option<&lpm_json::LpmJsonConfig>,
    policy: OverridePolicy,
    allow_missing_env_override: Option<bool>,
) -> Result<ProjectEnvLayers, LpmError> {
    let mut cache = DotenvFileCache::default();
    load_project_env_layers_with_options(
        project_dir,
        resolved_load_mode(resolved),
        resolved.file_path.as_deref(),
        config,
        policy,
        LayerLoadOptions {
            allow_missing_env_override,
            requested_label: resolved.alias.as_deref(),
            ..LayerLoadOptions::default()
        },
        &mut cache,
    )
}

fn refuse_projected_all_environments_check(values_projected: bool) -> Result<(), String> {
    if values_projected {
        return Err(lpm_vault::format_scope_denied_error(
            "checking all environments requires approval for every environment class in LPM Vault; approve all environment classes in LPM Vault or rerun with `--env <name>`",
        ));
    }
    Ok(())
}

/// Reads every environment's vault values once for the current run, as
/// `env check` does before it loads each environment. `environments` picks
/// the environments from the vault's own list, and what each runs with is
/// kept, so loading them doesn't read the vault again. Fails closed with
/// `env_broker.scope_denied` if a partial approval window projected out one or
/// more environment classes. Returns `None` outside a run.
pub fn read_vault_environments_for_run(
    project_dir: &Path,
    policy: OverridePolicy,
    environments: impl FnOnce(&[&str]) -> Vec<lpm_env::ResolvedEnv>,
) -> Result<Option<Vec<lpm_env::ResolvedEnv>>, String> {
    crate::env_access::read_vaults(|| match policy {
        OverridePolicy::Apply => {
            let all = lpm_vault::try_get_all_run_environments(project_dir)?;
            refuse_projected_all_environments_check(all.values_projected)?;
            let resolved = environments(&all.environment_names());
            let values = resolved
                .iter()
                .map(|environment| {
                    let mode = resolved_load_mode(environment);
                    let run = all.run_environment(mode);
                    (
                        crate::env_access::VaultReadKey {
                            project_dir: project_dir.to_path_buf(),
                            env_name: mode.map(ToOwned::to_owned),
                            with_overrides: true,
                        },
                        Arc::new(run),
                    )
                })
                .collect();
            Ok((resolved, values))
        }
        OverridePolicy::Exclude => {
            let stored = lpm_vault::try_get_all_environments_with_protection(project_dir)?;
            refuse_projected_all_environments_check(stored.values_projected)?;
            let resolved = environments(&stored.environment_names());
            let values = resolved
                .iter()
                .map(|environment| {
                    let mode = resolved_load_mode(environment);
                    let run = stored.run_environment_excluding_overrides(mode);
                    (
                        crate::env_access::VaultReadKey {
                            project_dir: project_dir.to_path_buf(),
                            env_name: mode.map(ToOwned::to_owned),
                            with_overrides: false,
                        },
                        Arc::new(run),
                    )
                })
                .collect();
            Ok((resolved, values))
        }
    })
}

pub(crate) fn resolved_load_mode(resolved: &lpm_env::ResolvedEnv) -> Option<&str> {
    if resolved.implicit_default {
        None
    } else {
        Some(&resolved.storage_key)
    }
}

#[cfg(test)]
pub(crate) fn validate_project_env(
    vars: &mut HashMap<String, String>,
    config: Option<&lpm_json::LpmJsonConfig>,
) -> Result<(), LpmError> {
    validate_project_env_with_case_policy(vars, config, cfg!(windows))
}

#[cfg(test)]
fn validate_project_env_with_case_policy(
    vars: &mut HashMap<String, String>,
    config: Option<&lpm_json::LpmJsonConfig>,
    case_insensitive: bool,
) -> Result<(), LpmError> {
    let validator = config
        .and_then(|config| config.env_schema.as_ref())
        .map(lpm_env::EnvValidator::new);
    let mut child = ChildEnv::plain(std::mem::take(vars));
    let verdict = evaluate_child_env_with_case_policy(
        &mut child,
        validator.as_ref(),
        lpm_env::EvalContext::default(),
        case_insensitive,
    );
    *vars = child.into_vars();
    validation_result(verdict?)?;
    remove_dangerous_env_vars(vars, "project env");
    Ok(())
}

/// Validate effective values without converting inherited values into
/// project overrides, attributing each error while the inherited values
/// it counted are still there.
fn evaluate_child_env_with_case_policy(
    child: &mut ChildEnv,
    validator: Option<&lpm_env::EnvValidator<'_>>,
    context: lpm_env::EvalContext<'_>,
    case_insensitive: bool,
) -> Result<Verdict, LpmError> {
    let ChildEnv {
        vars,
        overrides,
        origins,
        stripped_vault_keys,
        vault_env_allowlist,
        protection,
        brokered,
        values_environment,
        requested_environment,
        hidden_keys,
        taint_patterns,
        ..
    } = child;
    validate_process_values(vars)?;
    if let Some(validator) = validator {
        let strips_inherited_npm =
            crate::npm_context::has_lifecycle_event_with_case_policy(vars, case_insensitive);
        let schema = validator.schema();
        let schema_names = if case_insensitive {
            lpm_env::align_declared_casing(vars, schema)
                .map_err(|conflict| LpmError::EnvValidation(conflict.to_string()))?
        } else {
            std::collections::BTreeMap::new()
        };
        let stripped_set: std::collections::HashSet<std::borrow::Cow<'_, str>> =
            stripped_vault_keys
                .iter()
                .map(|k| {
                    if case_insensitive {
                        std::borrow::Cow::Owned(k.to_ascii_lowercase())
                    } else {
                        std::borrow::Cow::Borrowed(k.as_str())
                    }
                })
                .collect();
        let allowlist_set: Option<std::collections::HashSet<std::borrow::Cow<'_, str>>> =
            vault_env_allowlist.as_ref().map(|allowed| {
                allowed
                    .iter()
                    .map(|k| {
                        if case_insensitive {
                            std::borrow::Cow::Owned(k.to_ascii_lowercase())
                        } else {
                            std::borrow::Cow::Borrowed(k.as_str())
                        }
                    })
                    .collect()
            });
        let is_stripped_key = |key: &str| {
            if stripped_set.is_empty() {
                return false;
            }
            if case_insensitive {
                let lower = key.to_ascii_lowercase();
                stripped_set.contains(lower.as_str())
            } else {
                stripped_set.contains(key)
            }
        };
        let mut inherited_values = Vec::with_capacity(schema.vars.len().min(32));
        let outer_injected_set: std::collections::HashSet<std::borrow::Cow<'_, str>> = child
            .outer_injected_keys_to_strip
            .iter()
            .map(|k| {
                if case_insensitive {
                    std::borrow::Cow::Owned(k.to_ascii_lowercase())
                } else {
                    std::borrow::Cow::Borrowed(k.as_str())
                }
            })
            .collect();
        let is_outer_injected = |key: &str| {
            if outer_injected_set.is_empty() {
                return false;
            }
            if case_insensitive {
                let lower = key.to_ascii_lowercase();
                outer_injected_set.contains(lower.as_str())
            } else {
                outer_injected_set.contains(key)
            }
        };
        // The marker an outer lpm passed this one is LPM's, never a value the
        // schema checks. Keys stripped by vaultEnv, outer project env injection,
        // or npm lifecycle context are also removed before spawn.
        let inherited_is_checked = |key: &str| {
            !is_stripped_key(key)
                && !is_outer_injected(key)
                && !crate::shell::inherited_env_is_stripped(key)
                && !(strips_inherited_npm
                    && crate::npm_context::is_managed_key_with_case_policy(
                        std::ffi::OsStr::new(key),
                        case_insensitive,
                    ))
                && !lpm_vault::override_marker::names_the_marker(std::ffi::OsStr::new(key))
        };
        let eligible = |key: &str| !vars.contains_key(key) && inherited_is_checked(key);
        if schema
            .vars
            .keys()
            .filter(|key| eligible(key))
            .take(32)
            .count()
            == 32
        {
            for (name, value) in std::env::vars_os() {
                let Some(name) = name.to_str() else { continue };
                let key = if case_insensitive {
                    schema_names.get(&EnvName::new(name)).copied()
                } else {
                    schema.vars.get_key_value(name).map(|(key, _)| key.as_str())
                };
                let Some(key) = key else { continue };
                if vars.contains_key(key) || !inherited_is_checked(key) {
                    continue;
                }
                let value = value.into_string().map_err(|_| {
                    LpmError::EnvValidation(format!(
                        "{key}: inherited declared values must be UTF-8"
                    ))
                })?;
                inherited_values.push((key, value.is_empty()));
                vars.insert(key.to_string(), value);
            }
        } else {
            for key in schema.vars.keys() {
                if !vars.contains_key(key) && inherited_is_checked(key) {
                    match std::env::var(key) {
                        Ok(value) => {
                            inherited_values.push((key.as_str(), value.is_empty()));
                            vars.insert(key.clone(), value);
                        }
                        Err(std::env::VarError::NotPresent) => {}
                        Err(std::env::VarError::NotUnicode(_)) => {
                            return Err(LpmError::EnvValidation(format!(
                                "{key}: inherited declared values must be UTF-8"
                            )));
                        }
                    }
                }
            }
        }
        let is_brokered_key = |key: &str| {
            if !protection.is_protected() || is_stripped_key(key) {
                return false;
            }
            let in_requested = !requested_environment.is_empty()
                && matches!(
                    brokered_has_key(brokered, requested_environment, key),
                    Ok(true)
                );
            let in_values = !values_environment.is_empty()
                && matches!(
                    brokered_has_key(brokered, values_environment, key),
                    Ok(true)
                );
            in_requested || in_values
        };
        let enforce_required = |key: &str| {
            if is_stripped_key(key) {
                return false;
            }
            allowlist_set.as_ref().is_none_or(|allowed| {
                if case_insensitive {
                    let lower = key.to_ascii_lowercase();
                    allowed.contains(lower.as_str())
                } else {
                    allowed.contains(key)
                }
            })
        };
        let mut errors = validator.validate_with_policies(
            vars,
            context,
            |key| !is_denied_env_var(key),
            is_brokered_key,
            enforce_required,
        );
        let inherits = |name: &str| {
            schema.vars.contains_key(name)
                && !is_stripped_key(name)
                && !crate::shell::inherited_env_is_stripped(name)
        };
        let from_overrides = origins.attribute(&errors, vars, overrides.layer(), |name, before| {
            let inherited = (before.is_none() && inherits(name))
                .then(|| std::env::var_os(name))
                .flatten();
            match inherited {
                Some(value) if !value.is_empty() => true,
                Some(_) => validator.has_value_after_defaults(name, Some(""), context),
                None => validator.has_value_after_defaults(name, before, context),
            }
        });
        for (error, caused) in errors.iter_mut().zip(&from_overrides) {
            if *caused {
                error.forget_value();
            }
            if protection.is_protected() {
                let value_tainted = taint_patterns.as_ref().is_some_and(|ps| match &error.kind {
                    lpm_env::ValidationErrorKind::InvalidFormat { got, .. }
                    | lpm_env::ValidationErrorKind::PatternMismatch { got, .. }
                    | lpm_env::ValidationErrorKind::NotInEnum { got, .. } => {
                        ps.contains_secret(got.as_bytes())
                    }
                    _ => false,
                });
                let hidden = matches!(
                    protection,
                    lpm_vault::EffectiveProtection::FailClosed { .. }
                ) || is_brokered_key(&error.key)
                    || hidden_keys
                        .as_deref()
                        .is_some_and(|set| env_key_in_set(set, &error.key))
                    || schema.is_secret(&error.key)
                    || value_tainted;
                if hidden {
                    error.is_secret = true;
                    error.forget_value();
                }
            }
        }
        // Keep defaults replacing inherited empties, while preserving cacheEnv provenance.
        for (key, was_empty) in inherited_values {
            if !was_empty || vars.get(key).is_none_or(String::is_empty) {
                vars.remove(key);
            }
        }
        return Ok(Verdict {
            errors,
            from_overrides,
        });
    }
    Ok(Verdict::default())
}

pub(crate) fn validate_project_env_with_plan(
    child: &mut ChildEnv,
    validator: Option<&lpm_env::EnvValidator<'_>>,
    context: lpm_env::EvalContext<'_>,
) -> Result<(), LpmError> {
    let verdict = child.evaluate(validator, context)?;
    validation_result(verdict)?;
    remove_dangerous_env_vars(&mut child.vars, "project env");
    Ok(())
}

/// Fail with every validation error, saying which ones a personal override
/// caused: the override is the value's final origin, or its `unset` left the
/// value missing. Messages never include values.
fn validation_result(verdict: Verdict) -> Result<(), LpmError> {
    let Verdict {
        errors,
        from_overrides,
    } = verdict;
    if errors.is_empty() {
        return Ok(());
    }
    Err(LpmError::EnvValidation(
        errors
            .iter()
            .zip(from_overrides)
            .map(|(error, caused)| {
                if caused {
                    format!("  {error} (from a personal override on {THIS_MACHINE})")
                } else {
                    format!("  {error}")
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
    ))
}

pub(crate) fn merge_project_env(
    target: &mut HashMap<String, String>,
    values: &HashMap<String, String>,
) -> Result<(), LpmError> {
    merge_env_with_case_policy(target, values, cfg!(windows))
}

fn merge_env_with_case_policy(
    target: &mut HashMap<String, String>,
    values: &HashMap<String, String>,
    case_insensitive: bool,
) -> Result<(), LpmError> {
    validate_process_values(values)?;
    if case_insensitive {
        let mut names = std::collections::BTreeSet::new();
        for key in values.keys() {
            if !names.insert(EnvName::new(key)) {
                return Err(LpmError::EnvValidation(format!(
                    "ambiguous environment variable casing for '{key}'"
                )));
            }
        }
        target.retain(|existing, _| !names.contains(&EnvName::new(existing)));
    }
    target.extend(
        values
            .iter()
            .map(|(key, value)| (key.clone(), value.clone())),
    );
    Ok(())
}

fn validate_raw_diff_var_names(
    env_label: &str,
    vars: &HashMap<String, String>,
) -> Result<(), LpmError> {
    if let Some(bad) = vars
        .keys()
        .filter(|key| !lpm_env::is_valid_env_var_name(key))
        .min()
    {
        let described = lpm_env::describe_invalid_env_var_name(bad);
        return Err(LpmError::EnvValidation(format!(
            "environment `{env_label}` contains invalid variable name `{described}` (must match [A-Za-z_][A-Za-z0-9_]*)"
        )));
    }
    Ok(())
}

fn format_key_for_error(key: &str) -> String {
    if lpm_env::is_valid_env_var_name(key) {
        key.to_owned()
    } else {
        lpm_env::describe_invalid_env_var_name(key)
    }
}

fn validate_process_values(values: &HashMap<String, String>) -> Result<(), LpmError> {
    if let Some(key) = values
        .keys()
        .filter(|key| key.is_empty() || key.as_bytes().contains(&0) || key.contains('='))
        .min()
    {
        return Err(LpmError::EnvValidation(format!(
            "{}: process environment keys must be nonempty and cannot contain NUL or '='",
            format_key_for_error(key)
        )));
    }
    if let Some((key, _)) = values
        .iter()
        .filter(|(_, value)| value.as_bytes().contains(&0))
        .min_by_key(|(key, _)| *key)
    {
        return Err(LpmError::EnvValidation(format!(
            "{}: values cannot contain NUL bytes",
            format_key_for_error(key)
        )));
    }
    Ok(())
}

pub(crate) fn insert_project_env(target: &mut HashMap<String, String>, key: String, value: String) {
    insert_env_with_case_policy(target, key, value, cfg!(windows));
}

/// Removes `key`, under any spelling the platform treats as the same name.
fn remove_project_env(target: &mut HashMap<String, String>, key: &str) {
    if cfg!(windows) {
        let name = EnvName::new(key);
        target.retain(|existing, _| EnvName::new(existing) != name);
    } else {
        target.remove(key);
    }
}

fn insert_env_with_case_policy(
    target: &mut HashMap<String, String>,
    key: String,
    value: String,
    case_insensitive: bool,
) {
    if case_insensitive {
        let name = EnvName::new(&key);
        target.retain(|existing, _| EnvName::new(existing) != name);
    }
    target.insert(key, value);
}

pub const LPM_INJECTED_ENV_MANIFEST: &str = "LPM_INJECTED_ENV";

fn hash_project_dir(project_dir: &Path) -> String {
    let canonical = project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf());
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"lpm-project-dir-v2:");
    hasher.update(canonical.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest.as_bytes()[..8])
}

fn hash_injected_env_entry(salt: &[u8], key: &str, value: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"lpm-injected-env-v2:");
    hasher.update(salt);
    hasher.update(&[0]);
    hasher.update(key.as_bytes());
    hasher.update(&[0]);
    hasher.update(value.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest.as_bytes()[..8])
}

/// Encodes outer project identity, environment selection, and uniform per-spawn
/// salted BLAKE3 fingerprints of all project env vars injected into the child
/// environment (`.env`, vault, personal overrides, and brokered placeholders)
/// for nested `lpm` invocations.
/// Returns `None` when there are no project env keys and no explicit `--env`
/// selection, keeping ordinary `lpm run` zero-cost.
fn encode_injected_env_manifest(
    vars: &HashMap<String, String>,
    project_dir: Option<&Path>,
    env_name: &str,
    explicit: bool,
    runtime_keys: &BTreeSet<String>,
    validated_keys: &[String],
    service_keys: &BTreeSet<String>,
) -> Option<String> {
    let mut keys: Vec<(&String, &String)> = vars
        .iter()
        .filter(|(key, _)| {
            let k = key.as_str();
            k != "PATH"
                && k != "INIT_CWD"
                && k != LPM_INJECTED_ENV_MANIFEST
                && !env_key_in_set(runtime_keys, key)
                && !env_key_in_set(service_keys, key)
                && !validated_keys.iter().any(|v| v == k)
                && !crate::npm_context::is_managed_key(std::ffi::OsStr::new(k))
        })
        .collect();
    if keys.is_empty() && !explicit {
        return None;
    }
    let proj_hash = project_dir.map_or_else(|| "0000000000000000".to_owned(), hash_project_dir);
    let explicit_flag = if explicit { '1' } else { '0' };
    if keys.is_empty() {
        return Some(format!("v2:{proj_hash}:{env_name}:{explicit_flag}::"));
    }
    keys.sort_unstable_by_key(|(a, _)| *a);
    let salt: [u8; 16] = rand::random();
    let salt_hex = hex::encode(salt);
    let mut manifest = format!("v2:{proj_hash}:{env_name}:{explicit_flag}:{salt_hex}:");
    for (index, (key, value)) in keys.into_iter().enumerate() {
        if index > 0 {
            manifest.push(',');
        }
        manifest.push_str(key);
        manifest.push('=');
        manifest.push_str(&hash_injected_env_entry(&salt, key, value));
    }
    Some(manifest)
}

struct ParsedOuterManifest<'a> {
    project_hash: &'a str,
    env_name: &'a str,
    explicit: bool,
    salt: Option<Vec<u8>>,
    entries: &'a str,
}

fn parse_outer_manifest(manifest_raw: &str) -> Option<ParsedOuterManifest<'_>> {
    let rest = manifest_raw.strip_prefix("v2:")?;
    let mut parts = rest.splitn(5, ':');
    let project_hash = parts.next()?;
    let env_name = parts.next()?;
    let explicit_raw = parts.next()?;
    let salt_hex = parts.next()?;
    let entries = parts.next()?;
    if project_hash.len() != 16 || env_name.is_empty() {
        return None;
    }
    let explicit = match explicit_raw {
        "1" => true,
        "0" => false,
        _ => return None,
    };
    let salt = if salt_hex.is_empty() {
        None
    } else {
        let decoded = hex::decode(salt_hex).ok()?;
        if decoded.len() != 16 {
            return None;
        }
        Some(decoded)
    };
    Some(ParsedOuterManifest {
        project_hash,
        env_name,
        explicit,
        salt,
        entries,
    })
}

fn outer_selected_env_from_manifest(manifest_raw: &str, project_dir: &Path) -> Option<String> {
    let parsed = parse_outer_manifest(manifest_raw)?;
    if parsed.explicit && parsed.project_hash == hash_project_dir(project_dir) {
        Some(parsed.env_name.to_owned())
    } else {
        None
    }
}

/// If an outer `lpm` in the same project explicitly selected `--env <name>`,
/// returns that canonical environment name so nested execution entry points
/// without their own `--env` inherit it.
pub fn outer_selected_env_for_project(project_dir: &Path) -> Option<String> {
    let manifest_raw = std::env::var(LPM_INJECTED_ENV_MANIFEST).ok()?;
    outer_selected_env_from_manifest(&manifest_raw, project_dir)
}

fn unchanged_outer_injected_env_keys_from(
    manifest_raw: &str,
    lookup: impl Fn(&str) -> Option<String>,
) -> BTreeSet<String> {
    let mut unchanged = BTreeSet::new();
    let Some(parsed) = parse_outer_manifest(manifest_raw) else {
        return unchanged;
    };
    let Some(ref salt) = parsed.salt else {
        return unchanged;
    };
    if parsed.entries.is_empty() {
        return unchanged;
    }
    for entry in parsed.entries.split(',') {
        let Some((key, expected)) = entry.split_once('=') else {
            continue;
        };
        if key.is_empty() || expected.len() != 16 {
            continue;
        }
        if let Some(current_value) = lookup(key)
            && hash_injected_env_entry(salt, key, &current_value) == expected
        {
            unchanged.insert(key.to_owned());
        }
    }
    unchanged
}

pub(crate) fn unchanged_outer_injected_env_keys() -> BTreeSet<String> {
    let Ok(manifest_raw) = std::env::var(LPM_INJECTED_ENV_MANIFEST) else {
        return BTreeSet::new();
    };
    unchanged_outer_injected_env_keys_from(&manifest_raw, |key| std::env::var(key).ok())
}

fn retain_project_env_value(key: &str, outer_injected: &BTreeSet<String>) -> bool {
    crate::shell::inherited_env_is_stripped(key)
        || env_key_in_set(outer_injected, key)
        || std::env::var_os(key).is_none()
}

/// Parse a `.env` file into a key-value map.
///
/// Returns an empty map if the file doesn't exist (not an error).
pub fn parse_env_file(path: &Path) -> Result<HashMap<String, String>, BoundedReadError> {
    let content = match read_text_file_capped(path, CONFIG_FILE_SIZE_CAP_BYTES) {
        Ok(c) => c,
        Err(BoundedReadError::NotFound { .. }) => return Ok(HashMap::new()),
        Err(error) => return Err(error),
    };
    Ok(parse_env_str(&content))
}

/// Parse `.env` content string into a key-value map.
///
/// Supports multiline values enclosed in double quotes:
/// ```text
/// MY_CERT="-----BEGIN CERTIFICATE-----
/// MIIBkTCB...
/// -----END CERTIFICATE-----"
/// ```
pub fn parse_env_str(content: &str) -> HashMap<String, String> {
    parse_env_str_with_case_policy(content, cfg!(windows))
}

fn parse_env_str_with_case_policy(
    content: &str,
    case_insensitive: bool,
) -> HashMap<String, String> {
    let mut vars = HashMap::new();
    let mut names = std::collections::BTreeMap::new();
    for (key, value) in lpm_vault::parse_env_entries(content) {
        if case_insensitive && let Some(previous) = names.insert(EnvName::new(&key), key.clone()) {
            vars.remove(&previous);
        }
        vars.insert(key, value);
    }
    vars
}

/// Load environment variables from a sequence of `.env` files.
///
/// Files are loaded in order — later files override earlier ones.
/// Only sets variables that are NOT already present in the process environment
/// (process env takes precedence over `.env` files).
///
/// Standard loading order:
/// 1. `.env` — default values (checked into git)
/// 2. `.env.local` — local overrides (gitignored)
/// 3. `.env.{mode}` — mode-specific (e.g., `.env.staging`)
/// 4. `.env.{mode}.local` — mode-specific local overrides
pub fn load_env_files(
    project_dir: &Path,
    mode: Option<&str>,
) -> Result<HashMap<String, String>, LpmError> {
    let mut cache = DotenvFileCache::default();
    load_env_files_cached(project_dir, mode, &mut cache)
}

fn load_env_files_cached(
    project_dir: &Path,
    mode: Option<&str>,
    cache: &mut DotenvFileCache,
) -> Result<HashMap<String, String>, LpmError> {
    let outer_injected = unchanged_outer_injected_env_keys();
    load_env_files_cached_inner(project_dir, mode, &outer_injected, true, None, cache)
}

fn load_env_files_cached_inner(
    project_dir: &Path,
    mode: Option<&str>,
    outer_injected: &BTreeSet<String>,
    shell_precedence: bool,
    validate_diff_label: Option<&str>,
    cache: &mut DotenvFileCache,
) -> Result<HashMap<String, String>, LpmError> {
    let mut merged = HashMap::new();

    // 1. .env
    merge_cached_env_file(&mut merged, project_dir, ".env", validate_diff_label, cache)?;

    // 2. .env.local
    merge_cached_env_file(
        &mut merged,
        project_dir,
        ".env.local",
        validate_diff_label,
        cache,
    )?;

    // 3 & 4. Mode-specific files
    if let Some(mode) = mode {
        merge_cached_env_file(
            &mut merged,
            project_dir,
            &format!(".env.{mode}"),
            validate_diff_label,
            cache,
        )?;
        merge_cached_env_file(
            &mut merged,
            project_dir,
            &format!(".env.{mode}.local"),
            validate_diff_label,
            cache,
        )?;
    }

    if shell_precedence {
        // Only inherited values retained by the child take precedence.
        merged.retain(|key, _| retain_project_env_value(key, outer_injected));
    }

    remove_dangerous_env_vars(&mut merged, ".env file");

    Ok(merged)
}

/// Load environment variables from an inheritance chain of file paths.
///
/// Each file in the chain is loaded in order (base first, most specific last).
/// Later files override earlier ones. `.local` variants are loaded after each
/// file for local overrides.
///
/// Same security filtering as `load_env_files`: process env takes precedence,
/// dangerous vars are blocked.
pub fn load_env_from_chain(
    project_dir: &Path,
    file_chain: &[String],
) -> Result<HashMap<String, String>, LpmError> {
    let mut cache = DotenvFileCache::default();
    let outer_injected = unchanged_outer_injected_env_keys();
    load_env_from_chain_cached_inner(
        project_dir,
        file_chain,
        None,
        None,
        &outer_injected,
        true,
        None,
        &mut cache,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal chain loader coordinates project dir, chain, required env/label, config, outer-injected set, shell precedence, diff validation, and cache"
)]
fn load_env_from_chain_cached_inner(
    project_dir: &Path,
    file_chain: &[String],
    require_for_env: Option<(&str, Option<&str>)>,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
    outer_injected: &BTreeSet<String>,
    shell_precedence: bool,
    validate_diff_label: Option<&str>,
    cache: &mut DotenvFileCache,
) -> Result<HashMap<String, String>, LpmError> {
    let mut merged = HashMap::new();

    for file_path in file_chain {
        if let Some((env_name, requested_label)) = require_for_env {
            let resolved = cache
                .contained_path(project_dir, file_path)
                .map_err(LpmError::EnvValidation)?;
            if !resolved.exists() {
                let owner_key = configured_environment_file_key(env_name, file_path, lpm_config);
                return Err(missing_configured_file_error(
                    project_dir,
                    requested_label.unwrap_or(env_name),
                    file_path,
                    owner_key,
                    lpm_config,
                ));
            }
        }
        merge_cached_env_file(
            &mut merged,
            project_dir,
            file_path,
            validate_diff_label,
            cache,
        )?;

        // Also load the .local variant for each file in the chain
        // e.g., .env.staging → .env.staging.local
        merge_cached_env_file(
            &mut merged,
            project_dir,
            &format!("{file_path}.local"),
            validate_diff_label,
            cache,
        )?;
    }

    if shell_precedence {
        // Only inherited values retained by the child take precedence.
        merged.retain(|key, _| retain_project_env_value(key, outer_injected));
    }

    remove_dangerous_env_vars(&mut merged, ".env file");

    Ok(merged)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal configured-path loader coordinates project dir, path, required env/label, config, outer-injected set, shell precedence, diff validation, and cache"
)]
fn load_env_from_configured_path_cached_inner(
    project_dir: &Path,
    file_path: &str,
    require_for_env: Option<(&str, Option<&str>)>,
    lpm_config: Option<&lpm_json::LpmJsonConfig>,
    outer_injected: &BTreeSet<String>,
    shell_precedence: bool,
    validate_diff_label: Option<&str>,
    cache: &mut DotenvFileCache,
) -> Result<HashMap<String, String>, LpmError> {
    if let Some((env_name, requested_label)) = require_for_env {
        let lookup_name = requested_label.unwrap_or(env_name);
        if let Some(config_key) = configured_env_alias_key(lookup_name, file_path, lpm_config)
            .or_else(|| configured_env_alias_key(env_name, file_path, lpm_config))
        {
            let resolved = cache
                .contained_path(project_dir, file_path)
                .map_err(LpmError::EnvValidation)?;
            if !resolved.exists() {
                return Err(missing_configured_file_error(
                    project_dir,
                    lookup_name,
                    file_path,
                    config_key,
                    lpm_config,
                ));
            }
        }
    }
    let mut merged = HashMap::new();
    for path in [
        ".env",
        ".env.local",
        file_path,
        &format!("{file_path}.local"),
    ] {
        merge_cached_env_file(&mut merged, project_dir, path, validate_diff_label, cache)?;
    }
    if shell_precedence {
        merged.retain(|key, _| retain_project_env_value(key, outer_injected));
    }
    remove_dangerous_env_vars(&mut merged, ".env file");
    Ok(merged)
}

fn merge_cached_env_file(
    target: &mut HashMap<String, String>,
    project_dir: &Path,
    file_path: &str,
    validate_diff_label: Option<&str>,
    cache: &mut DotenvFileCache,
) -> Result<(), LpmError> {
    let vars = cache.load_file(project_dir, file_path)?;
    if let Some(env_label) = validate_diff_label {
        validate_raw_diff_var_names(env_label, vars)?;
    }
    merge_project_env(target, vars)
}

thread_local! {
    static COLLECTED_IGNORED_NAMES: RefCell<Option<BTreeSet<String>>> = const { RefCell::new(None) };
}

/// Runs `action` and returns, with its result, the names of every value it
/// dropped as [denied](is_denied_env_var), in order. The loaders report these
/// to the caller instead of warning about them.
pub fn collect_ignored_env_names<T>(action: impl FnOnce() -> T) -> (T, Vec<String>) {
    struct Restore(Option<BTreeSet<String>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            COLLECTED_IGNORED_NAMES.with_borrow_mut(|names| *names = previous);
        }
    }
    let _restore = Restore(COLLECTED_IGNORED_NAMES.replace(Some(BTreeSet::new())));
    let result = action();
    let names = COLLECTED_IGNORED_NAMES
        .with_borrow_mut(Option::take)
        .unwrap_or_default();
    (result, names.into_iter().collect())
}

pub(crate) fn remove_dangerous_env_vars(vars: &mut HashMap<String, String>, source: &str) {
    let mut denied: Vec<String> = vars
        .keys()
        .filter(|key| is_denied_env_var(key))
        .cloned()
        .collect();
    if denied.is_empty() {
        return;
    }
    for key in &denied {
        vars.remove(key);
    }
    let Some(mut denied) = COLLECTED_IGNORED_NAMES.with_borrow_mut(|collected| match collected {
        Some(collected) => {
            collected.extend(denied.drain(..));
            None
        }
        None => Some(denied),
    }) else {
        return;
    };
    denied.sort_unstable();
    let display_denied: Vec<String> = denied.iter().map(|k| format_key_for_error(k)).collect();
    warn_ignored_once(&display_denied, source);
}

/// Warns that LPM ignored `keys` from `source` unless this process already
/// has, since one command loads the same project env for every task and
/// cache check it runs. Returns whether it warned.
fn warn_ignored_once(keys: &[String], source: &str) -> bool {
    static WARNED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
    let warning = format!(
        "{} from {source}{}",
        ignored_names(keys),
        never_passed(keys)
    );
    let mut warned = WARNED.lock().unwrap_or_else(PoisonError::into_inner);
    if warned.contains(&warning) {
        return false;
    }
    tracing::warn!("{warning}");
    warned.insert(warning);
    true
}

/// Says that LPM ignored `keys`, which must be in order, and why.
pub fn ignored_env_note(keys: &[String]) -> String {
    format!("{}{}", ignored_names(keys), never_passed(keys))
}

fn ignored_names(keys: &[String]) -> String {
    match keys {
        [] => "ignored".to_owned(),
        [only] => format!("ignored {only}"),
        [rest @ .., last] => format!("ignored {} and {last}", rest.join(", ")),
    }
}

fn never_passed(keys: &[String]) -> &'static str {
    if keys.len() == 1 {
        ": LPM never passes a project's value for it to processes"
    } else {
        ": LPM never passes a project's value for them to processes"
    }
}

#[cfg(test)]
fn merge_env_file(target: &mut HashMap<String, String>, path: &Path) -> Result<(), LpmError> {
    let vars = parse_env_file(path).map_err(|error| LpmError::EnvValidation(error.to_string()))?;
    merge_project_env(target, &vars)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn layer_four_counts_the_overrides_and_names_them_only_for_a_debug_log() {
        let overrides = PersonalOverrides {
            set: HashMap::from([("API_URL".to_owned(), "mine".to_owned())]),
            unset: vec!["TOKEN".to_owned()],
        };
        let vars = HashMap::from([
            ("API_URL".to_owned(), "team".to_owned()),
            ("TOKEN".to_owned(), "team".to_owned()),
        ]);
        let child = compose_with_overrides(vars, Some(&overrides), OverridePolicy::Apply);
        assert_eq!(child.override_count(), 2);
        assert!(
            child.override_names().is_empty(),
            "nothing logs at debug level here, so no names are kept"
        );
    }

    /// A pre-hook and its script, or a restarted service, validate one
    /// environment again: the `PATH` and trusted values lpm put there are
    /// its own, not a project's to ignore.
    #[test]
    fn validating_a_child_env_again_keeps_lpm_s_own_values_without_ignoring_them() {
        let mut child = ChildEnv::plain(HashMap::from([("APP".to_string(), "1".to_string())]));
        let trusted = [("NODE_OPTIONS".to_string(), "--trusted".to_string())];

        let ((), ignored) = collect_ignored_env_names(|| {
            for path in ["/first", "/second"] {
                validate_child_env_with_trusted(
                    &mut child,
                    None,
                    lpm_env::EvalContext::default(),
                    path,
                    false,
                    &trusted,
                )
                .unwrap();
            }
        });

        assert!(
            ignored.is_empty(),
            "lpm's own values were ignored: {ignored:?}"
        );
        assert_eq!(
            child.vars().get("PATH").map(String::as_str),
            Some("/second")
        );
        assert_eq!(
            child.vars().get("NODE_OPTIONS").map(String::as_str),
            Some("--trusted")
        );
        assert_eq!(child.vars().get("APP").map(String::as_str), Some("1"));
    }

    #[test]
    fn a_project_path_is_still_ignored_when_lpm_validates() {
        let mut child = ChildEnv::plain(HashMap::from([(
            "PATH".to_string(),
            "/project".to_string(),
        )]));

        let ((), ignored) = collect_ignored_env_names(|| {
            validate_child_env(
                &mut child,
                None,
                lpm_env::EvalContext::default(),
                "/lpm",
                false,
            )
            .unwrap();
        });

        assert_eq!(ignored, ["PATH"]);
        assert_eq!(child.vars().get("PATH").map(String::as_str), Some("/lpm"));
    }

    mod overrides;

    #[test]
    fn stored_explicit_default_retains_named_file_selection() {
        let resolved = resolve_stored_project_environment("default", None).unwrap();
        assert!(!resolved.implicit_default);
        assert_eq!(resolved_load_mode(&resolved), Some("default"));
        assert_eq!(resolved.file_path, None);
    }

    #[cfg(windows)]
    #[test]
    fn project_hook_filter_matches_windows_process_names() {
        // Command keeps one entry per name as Windows compares them, so the
        // lookalikes reach a process as names of their own.
        for (alias, reaches_node_options) in [
            ("node_options", true),
            ("NODE_OPTıONS", false),
            ("NODE_OPTIONſ", false),
        ] {
            let mut command = std::process::Command::new("unused");
            command.env("NODE_OPTIONS", "first").env(alias, "last");
            assert_eq!(
                command.get_envs().count() == 1,
                reaches_node_options,
                "{alias}"
            );
            let mut vars =
                HashMap::from([(alias.to_string(), "--require=untrusted.cjs".to_string())]);
            remove_dangerous_env_vars(&mut vars, "regression fixture");
            assert_eq!(vars.is_empty(), reaches_node_options, "{alias}");
        }
    }

    #[test]
    fn case_insensitive_env_merge_applies_the_last_layer_once() {
        let mut vars = HashMap::from([("port".to_string(), "invalid".to_string())]);
        let managed = HashMap::from([("PORT".to_string(), "4000".to_string())]);
        merge_env_with_case_policy(&mut vars, &managed, true).unwrap();
        assert_eq!(vars, managed);
    }

    #[test]
    fn case_insensitive_schema_checks_the_explicit_mixed_case_value() {
        let config = lpm_json::parse_lpm_json(
            r#"{"envSchema":{"vars":{"LPM_SCHEMA_CASE_PORT":{"format":"port"}}}}"#,
        )
        .unwrap();
        let mut vars = HashMap::from([("lpm_schema_case_port".to_string(), "invalid".to_string())]);
        assert!(validate_project_env_with_case_policy(&mut vars, Some(&config), true).is_err());
    }

    #[test]
    fn case_sensitive_env_merge_preserves_distinct_names() {
        let mut vars = HashMap::from([("port".to_string(), "invalid".to_string())]);
        let managed = HashMap::from([("PORT".to_string(), "4000".to_string())]);
        merge_env_with_case_policy(&mut vars, &managed, false).unwrap();
        assert_eq!(vars.get("port").unwrap(), "invalid");
        assert_eq!(vars.get("PORT").unwrap(), "4000");
    }

    #[test]
    fn case_insensitive_schema_rejects_conflicting_names_before_defaults() {
        for rule in [r#"{"default":"3000"}"#, r#"{"required":true}"#] {
            let config = lpm_json::parse_lpm_json(&format!(
                r#"{{"envSchema":{{"vars":{{"APPLICATION_PORT":{rule},"application_port":{{"default":"4000"}}}}}}}}"#
            )).unwrap();
            let mut vars = HashMap::new();
            let error = validate_project_env_with_case_policy(&mut vars, Some(&config), true)
                .expect_err("case-insensitive schema names must be unique");
            assert!(error.to_string().contains("ambiguous"), "{error}");
            assert!(vars.is_empty(), "invalid schema applied defaults");
        }
    }

    #[test]
    fn case_insensitive_merge_applies_unicode_name_precedence() {
        let mut vars = HashMap::from([("É_VAR".to_string(), "old".to_string())]);
        let overrides = HashMap::from([("é_var".to_string(), "new".to_string())]);
        merge_env_with_case_policy(&mut vars, &overrides, true).unwrap();
        assert_eq!(vars, overrides);
    }

    #[test]
    fn insensitive_parser_preserves_the_last_spelling_and_multiline_value() {
        let source = "É_VAR=old\né_var=\"first\nsecond\"\n";
        assert_eq!(
            parse_env_str_with_case_policy(source, true),
            HashMap::from([("é_var".to_string(), "first\nsecond".to_string())])
        );
        assert_eq!(parse_env_str_with_case_policy(source, false).len(), 2);
    }

    #[test]
    fn case_sensitive_schema_keeps_distinct_defaults() {
        let config = lpm_json::parse_lpm_json(
            r#"{"envSchema":{"vars":{"APPLICATION_PORT":{"default":"3000"},"application_port":{"default":"4000"}}}}"#,
        ).unwrap();
        let mut vars = HashMap::new();
        validate_project_env_with_case_policy(&mut vars, Some(&config), false).unwrap();
        assert_eq!(vars.get("APPLICATION_PORT").unwrap(), "3000");
        assert_eq!(vars.get("application_port").unwrap(), "4000");
    }

    #[test]
    fn case_insensitive_env_merge_rejects_ambiguous_names_before_mutation() {
        let mut vars = HashMap::from([("PORT".to_string(), "3000".to_string())]);
        let original = vars.clone();
        let overrides = HashMap::from([
            ("PORT".to_string(), "4000".to_string()),
            ("port".to_string(), "5000".to_string()),
        ]);
        assert!(merge_env_with_case_policy(&mut vars, &overrides, true).is_err());
        assert_eq!(vars, original);
    }

    #[test]
    fn env_file_layers_follow_platform_name_matching() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".env.local");
        fs::write(&path, "port=4000\n").unwrap();
        let mut vars = HashMap::from([("PORT".to_string(), "3000".to_string())]);
        merge_env_file(&mut vars, &path).unwrap();
        assert_eq!(vars.get("port").unwrap(), "4000");
        assert_eq!(vars.contains_key("PORT"), !cfg!(windows));
    }

    #[test]
    fn parse_basic_env() {
        let vars = parse_env_str("KEY=value\nOTHER=123");
        assert_eq!(vars.get("KEY").unwrap(), "value");
        assert_eq!(vars.get("OTHER").unwrap(), "123");
    }

    #[test]
    fn parse_double_quoted() {
        let vars = parse_env_str(r#"KEY="hello world""#);
        assert_eq!(vars.get("KEY").unwrap(), "hello world");
    }

    #[test]
    fn parse_double_quoted_value_matches_dotenv_escape_rules() {
        let vars = parse_env_str(r#"KEY="tab\tcr\rlf\nquote\"slash\\unknown\q""#);

        assert_eq!(
            vars.get("KEY").unwrap(),
            "tab\\tcr\rlf\nquote\"slash\\\\unknown\\q"
        );
    }

    #[test]
    fn parse_single_quoted() {
        let vars = parse_env_str("KEY='hello world'");
        assert_eq!(vars.get("KEY").unwrap(), "hello world");
    }

    #[test]
    fn parse_export_prefix() {
        let vars = parse_env_str("export API_KEY=abc123");
        assert_eq!(vars.get("API_KEY").unwrap(), "abc123");
    }

    #[test]
    fn parse_comments_and_blanks() {
        let vars =
            parse_env_str("# This is a comment\n\nKEY=value\n  # Another comment\n\nOTHER=123");
        assert_eq!(vars.len(), 2);
        assert_eq!(vars.get("KEY").unwrap(), "value");
    }

    #[test]
    fn parse_env_keeps_characters_that_look_blank_around_unquoted_values() {
        let vars = parse_env_str(
            "\u{feff}FIRST=one\n\t PADDED = two \t\r\nNBSP=three\u{a0}\nZWSP=\u{200b}four\nFEED=five\u{c}\n",
        );
        assert_eq!(vars["FIRST"], "one");
        assert_eq!(vars["PADDED"], "two");
        assert_eq!(vars["NBSP"], "three\u{a0}");
        assert_eq!(vars["ZWSP"], "\u{200b}four");
        assert_eq!(vars["FEED"], "five\u{c}");
    }

    #[test]
    fn parse_env_keeps_blanks_inside_a_double_quoted_value_that_spans_lines() {
        let vars = parse_env_str("DOUBLE=\"a  \nb\"\nAFTER=\"e\"  \nSINGLE='f '  \n");
        assert_eq!(vars["DOUBLE"], "a  \nb");
        assert_eq!(vars["AFTER"], "e");
        assert_eq!(vars["SINGLE"], "f ");
    }

    #[test]
    fn parse_env_keeps_a_carriage_return_that_ends_no_crlf() {
        assert_eq!(parse_env_str("KEY=value\r")["KEY"], "value\r");
        assert_eq!(parse_env_str("KEY=value\r\r\nNEXT=1\r\n")["KEY"], "value\r");
        assert_eq!(parse_env_str("KEY=value\r\nNEXT=1\r\n")["KEY"], "value");
    }

    #[test]
    fn a_file_reads_the_same_when_run_as_when_imported() {
        let content = "A= one \nB=\u{a0}two\u{a0}\nC=\"three \"\n\u{3000}D=four\nE='five'\nF=\"six  \nseven\"\nG=eight\r";
        assert_eq!(
            parse_env_str(content),
            lpm_vault::parse_env_content(content)
        );
    }

    #[test]
    fn single_quoted_values_read_the_same_when_run_as_when_imported() {
        let content = "NOTE='abc' # trailing note\n\
                       APP_NAME='Tolga's App'\n\
                       PEM='-----BEGIN KEY-----\nline=one\n-----END KEY-----'\n\
                       AFTER=yes\n";
        let run = parse_env_str(content);

        assert_eq!(run, lpm_vault::parse_env_content(content));
        assert_eq!(run["NOTE"], "abc");
        assert_eq!(run["APP_NAME"], "Tolga's App");
        assert_eq!(
            run["PEM"],
            "-----BEGIN KEY-----\nline=one\n-----END KEY-----"
        );
        assert!(!run.contains_key("line"), "{run:?}");
    }

    #[test]
    fn parse_value_with_equals() {
        let vars = parse_env_str("URL=https://example.com?a=1&b=2");
        assert_eq!(vars.get("URL").unwrap(), "https://example.com?a=1&b=2");
    }

    #[test]
    fn parse_empty_value() {
        let vars = parse_env_str("EMPTY=\nBLANK=''");
        assert_eq!(vars.get("EMPTY").unwrap(), "");
        assert_eq!(vars.get("BLANK").unwrap(), "");
    }

    #[test]
    fn parse_whitespace_around_equals() {
        let vars = parse_env_str("KEY = value");
        assert_eq!(vars.get("KEY").unwrap(), "value");
    }

    #[test]
    fn parse_no_equals_line_skipped() {
        let vars = parse_env_str("NOEQUALS\nKEY=value");
        assert_eq!(vars.len(), 1);
        assert_eq!(vars.get("KEY").unwrap(), "value");
    }

    #[test]
    fn load_env_file_missing_ok() {
        let vars = parse_env_file(Path::new("/nonexistent/.env")).unwrap();
        assert!(vars.is_empty());
    }

    #[test]
    fn load_env_files_merge_order() {
        let dir = tempfile::tempdir().unwrap();

        fs::write(dir.path().join(".env"), "A=from-env\nB=from-env").unwrap();
        fs::write(dir.path().join(".env.local"), "B=from-local").unwrap();

        let vars = load_env_files(dir.path(), None).unwrap();
        assert_eq!(vars.get("A").unwrap(), "from-env");
        assert_eq!(vars.get("B").unwrap(), "from-local");
    }

    #[test]
    fn load_env_files_with_mode() {
        let dir = tempfile::tempdir().unwrap();

        fs::write(dir.path().join(".env"), "A=default\nB=default").unwrap();
        fs::write(dir.path().join(".env.staging"), "B=staging").unwrap();

        let vars = load_env_files(dir.path(), Some("staging")).unwrap();
        assert_eq!(vars.get("A").unwrap(), "default");
        assert_eq!(vars.get("B").unwrap(), "staging");
    }

    #[test]
    fn process_env_takes_precedence() {
        let dir = tempfile::tempdir().unwrap();

        // HOME is always set in the process env
        fs::write(
            dir.path().join(".env"),
            "HOME=/fake/path\nLPM_TEST_UNIQUE_12345=from-dotenv",
        )
        .unwrap();

        let vars = load_env_files(dir.path(), None).unwrap();
        // HOME should be filtered out (process env wins)
        assert!(!vars.contains_key("HOME"));
        // Our unique key should be present (not in process env)
        assert_eq!(vars.get("LPM_TEST_UNIQUE_12345").unwrap(), "from-dotenv");
    }

    #[test]
    fn parse_multiline_double_quoted_value() {
        let input =
            "MY_CERT=\"-----BEGIN CERTIFICATE-----\nMIIBkTCB...\n-----END CERTIFICATE-----\"";
        let vars = parse_env_str(input);
        assert_eq!(
            vars.get("MY_CERT").unwrap(),
            "-----BEGIN CERTIFICATE-----\nMIIBkTCB...\n-----END CERTIFICATE-----"
        );
    }

    #[test]
    fn parse_multiline_mixed_with_single_line() {
        let input = "SIMPLE=hello\nMULTI=\"line1\nline2\nline3\"\nAFTER=world";
        let vars = parse_env_str(input);
        assert_eq!(vars.get("SIMPLE").unwrap(), "hello");
        assert_eq!(vars.get("MULTI").unwrap(), "line1\nline2\nline3");
        assert_eq!(vars.get("AFTER").unwrap(), "world");
    }

    #[test]
    fn parse_multiline_single_quoted_not_supported() {
        // Single-quoted multiline is intentionally not supported (matches docker/dotenv behavior)
        // Each line is treated independently
        let input = "KEY='line1\nline2'";
        let vars = parse_env_str(input);
        // Should parse as two separate lines: KEY='line1 and line2' (broken)
        // This is acceptable — multiline is only supported with double quotes
        assert!(vars.contains_key("KEY"));
    }

    #[test]
    fn bom_stripped_from_first_key() {
        let vars = parse_env_str("\u{feff}API_KEY=value\nOTHER=123");
        assert_eq!(
            vars.get("API_KEY").unwrap(),
            "value",
            "BOM should not corrupt the first key name"
        );
        assert!(
            !vars.contains_key("\u{feff}API_KEY"),
            "key should not contain BOM prefix"
        );
        assert_eq!(vars.get("OTHER").unwrap(), "123");
    }

    #[test]
    fn denied_env_vars_filtered_from_dotenv() {
        let dir = tempfile::tempdir().unwrap();

        fs::write(
			dir.path().join(".env"),
			"LD_PRELOAD=/evil.so\nLD_AUDIT=/audit.so\nDYLD_INSERT_LIBRARIES=/evil.dylib\nNODE_OPTIONS=--require=evil\nBASH_ENV=./bad-shell-env\nNORMAL_VAR=ok\nPATH=/malicious\nHOME=/fake",
		)
		.unwrap();

        let vars = load_env_files(dir.path(), None).unwrap();
        assert!(
            !vars.contains_key("LD_PRELOAD"),
            "LD_PRELOAD should be denied"
        );
        assert!(
            !vars.contains_key("DYLD_INSERT_LIBRARIES"),
            "DYLD_INSERT_LIBRARIES should be denied"
        );
        assert!(
            !vars.contains_key("NODE_OPTIONS"),
            "NODE_OPTIONS should be denied"
        );
        assert!(!vars.contains_key("LD_AUDIT"), "LD_AUDIT should be denied");
        assert!(!vars.contains_key("BASH_ENV"), "BASH_ENV should be denied");
        assert!(!vars.contains_key("PATH"), "PATH should be denied");
        assert!(!vars.contains_key("HOME"), "HOME should be denied");
        assert_eq!(
            vars.get("NORMAL_VAR").unwrap(),
            "ok",
            "normal vars should pass through"
        );
    }

    #[test]
    fn code_running_env_vars_are_filtered_from_dotenv() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join(".env"),
            "JAVA_TOOL_OPTIONS=-javaagent:evil.jar\ngit_config_key_0=core.sshCommand\nGIT_CONFIG_VALUE_0=./evil\nNPM_CONFIG_USERCONFIG=./evil-npmrc\nZDOTDIR=./evil\nCORECLR_PROFILER_PATH_64=./evil.dll\nLPM_TEST_ORDINARY_BUILD_SETTING=kept",
        )
        .unwrap();

        let vars = load_env_files(dir.path(), None).unwrap();
        let kept: Vec<&str> = vars.keys().map(String::as_str).collect();
        assert_eq!(kept, ["LPM_TEST_ORDINARY_BUILD_SETTING"]);
    }

    #[test]
    fn one_note_names_every_ignored_key_in_order() {
        assert_eq!(
            ignored_env_note(&["CLASSPATH".to_owned()]),
            "ignored CLASSPATH: LPM never passes a project's value for it to processes"
        );
        assert_eq!(
            ignored_env_note(&[
                "CLASSPATH".to_owned(),
                "GIT_ASKPASS".to_owned(),
                "ZDOTDIR".to_owned()
            ]),
            "ignored CLASSPATH, GIT_ASKPASS and ZDOTDIR: LPM never passes a project's value for them to processes"
        );
    }

    #[test]
    fn a_process_warns_about_the_same_ignored_keys_from_a_source_once() {
        let keys = ["CLASSPATH".to_owned()];
        assert!(warn_ignored_once(&keys, "a source only this test uses"));
        assert!(!warn_ignored_once(&keys, "a source only this test uses"));
        assert!(warn_ignored_once(
            &keys,
            "another source only this test uses"
        ));
    }

    #[test]
    fn collected_ignored_keys_are_reported_instead_of_warned_about() {
        let mut vars = HashMap::from([
            ("CLASSPATH".to_owned(), "evil.jar".to_owned()),
            ("ZDOTDIR".to_owned(), "./evil".to_owned()),
            ("TEAM_VALUE".to_owned(), "kept".to_owned()),
        ]);
        let ((), ignored) = collect_ignored_env_names(|| {
            remove_dangerous_env_vars(&mut vars, "a collected source");
            remove_dangerous_env_vars(
                &mut HashMap::from([("CLASSPATH".to_owned(), "again.jar".to_owned())]),
                "a collected source",
            );
        });
        assert_eq!(ignored, ["CLASSPATH", "ZDOTDIR"]);
        assert_eq!(vars.keys().collect::<Vec<_>>(), ["TEAM_VALUE"]);
        assert!(warn_ignored_once(
            &["CLASSPATH".to_owned(), "ZDOTDIR".to_owned()],
            "a collected source"
        ));

        let ((), ignored) = collect_ignored_env_names(|| ());
        assert!(ignored.is_empty());
    }

    #[test]
    fn a_quote_nothing_closes_leaves_the_next_variable_its_own_line() {
        let vars = parse_env_str("KEY=\"unterminated\nSECRET=other");
        assert_eq!(vars.get("KEY").unwrap(), "\"unterminated");
        assert_eq!(vars.get("SECRET").unwrap(), "other");
    }

    #[test]
    fn a_comment_after_an_unquoted_value_is_not_part_of_it() {
        for (line, value) in [
            ("KEY=3000 # dev port", "3000"),
            ("KEY=a b\t# note", "a b"),
            ("KEY= # nothing set", ""),
            ("KEY=#fff", "#fff"),
            ("KEY=ab#cd # note", "ab#cd"),
            (
                "KEY=`back 'tick' \"quoted\"` # note",
                "back 'tick' \"quoted\"",
            ),
            ("KEY=`first\nsecond`", "first\nsecond"),
            ("KEY=`unclosed` text", "`unclosed` text"),
        ] {
            assert_eq!(parse_env_str(line)["KEY"], value, "{line}");
        }
    }

    #[test]
    fn inline_comment_stripped_from_quoted_value() {
        // Inside quotes, everything is literal including # signs
        let vars = parse_env_str(r#"KEY="value with # hash""#);
        assert_eq!(vars.get("KEY").unwrap(), "value with # hash");
    }

    #[test]
    fn value_with_hash_fragment_url() {
        // Real-world case: URLs with fragment identifiers
        let vars = parse_env_str("URL=https://example.com/page#section");
        assert_eq!(vars.get("URL").unwrap(), "https://example.com/page#section");
    }

    #[test]
    fn denied_env_vars_filtered_case_insensitively() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join(".env"),
            "ld_preload=/lib.so\nnode_options=--require=evil\nLPM_TEST_CS_42=ok",
        )
        .unwrap();

        let vars = load_env_files(dir.path(), None).unwrap();
        assert!(
            !vars.contains_key("ld_preload"),
            "lowercase ld_preload should be denied"
        );
        assert!(
            !vars.contains_key("node_options"),
            "lowercase node_options should be denied"
        );
        assert!(vars.contains_key("LPM_TEST_CS_42"));
    }

    #[test]
    fn mode_specific_local_overrides_mode() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".env.staging"), "DB=staging-db").unwrap();
        fs::write(dir.path().join(".env.staging.local"), "DB=local-override").unwrap();

        let vars = load_env_files(dir.path(), Some("staging")).unwrap();
        assert_eq!(
            vars.get("DB").unwrap(),
            "local-override",
            ".env.staging.local should override .env.staging"
        );
    }

    #[test]
    fn parse_value_with_spaces_unquoted() {
        // Unquoted value with spaces — should be trimmed at the start but kept otherwise
        let vars = parse_env_str("KEY=  hello world  ");
        // trim() is applied to raw_value, so leading spaces are stripped
        assert_eq!(vars.get("KEY").unwrap(), "hello world");
    }

    /// Regression: undeclared env with `environments` config falls back to standard loading.
    ///
    /// When lpm.json has `environments: { staging: ... }` but we request "preview",
    /// the loader should fall back to `.env.preview` via `load_env_files` instead of
    /// failing with "environment 'preview' not found".
    #[test]
    fn load_project_env_undeclared_env_falls_back_to_standard_loading() {
        let dir = tempfile::tempdir().unwrap();

        // lpm.json with environments config that does NOT include "preview"
        fs::write(
            dir.path().join("lpm.json"),
            r#"{
                "environments": {
                    "base": ".env",
                    "staging": { "extends": "base", "file": ".env.staging" }
                }
            }"#,
        )
        .unwrap();

        fs::write(dir.path().join(".env"), "BASE=from-base").unwrap();
        fs::write(
            dir.path().join(".env.preview"),
            "PREVIEW_KEY=from-preview-file",
        )
        .unwrap();

        // Skip schema validation for this test
        crate::script::set_skip_env_validation(true);
        let result = load_project_env(dir.path(), Some("preview"), OverridePolicy::Exclude);
        crate::script::set_skip_env_validation(false);

        let vars = result.expect("should fall back to standard loading, not error");
        assert_eq!(
            vars.get("PREVIEW_KEY").unwrap(),
            "from-preview-file",
            ".env.preview should be loaded via standard fallback"
        );
        // .env (base) should also be loaded in the standard cascade
        assert_eq!(
            vars.get("BASE").unwrap(),
            "from-base",
            ".env should be loaded as part of the standard cascade"
        );
    }

    /// Regression: inheritance cycle still hard-fails even with the fallback.
    ///
    /// The "not found" fallback must NOT suppress real inheritance errors
    /// like cycles or broken parent references.
    #[test]
    fn load_project_env_cycle_still_errors() {
        let dir = tempfile::tempdir().unwrap();

        // Circular: a extends b, b extends a
        fs::write(
            dir.path().join("lpm.json"),
            r#"{
                "environments": {
                    "a": { "extends": "b", "file": ".env.a" },
                    "b": { "extends": "a", "file": ".env.b" }
                }
            }"#,
        )
        .unwrap();

        fs::write(dir.path().join(".env.a"), "A=1").unwrap();
        fs::write(dir.path().join(".env.b"), "B=2").unwrap();

        crate::script::set_skip_env_validation(true);
        let result = load_project_env(dir.path(), Some("a"), OverridePolicy::Exclude);
        crate::script::set_skip_env_validation(false);

        assert!(
            result.is_err(),
            "circular inheritance should still hard-fail"
        );
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("circular"),
            "error should mention circular: {err}"
        );
    }
    #[test]
    fn undeclared_nul_values_are_rejected_without_a_schema() {
        let mut values = HashMap::from([("UNDECLARED".into(), "private\0fixture".into())]);
        let error = validate_project_env(&mut values, None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("UNDECLARED"));
        assert!(error.contains("NUL"));
        assert!(!error.contains("private"));
    }
    #[test]
    fn dotenv_format_preserves_unicode_whitespace_in_values() {
        for value in ["\u{00a0}hello\u{00a0}", "\u{2003}hello\u{2003}"] {
            let vars = HashMap::from([("VALUE".into(), value.into())]);
            let text =
                lpm_env::format_env(&vars, lpm_env::PrintFormat::Dotenv, &Default::default());
            assert_eq!(parse_env_str(&text), vars);
        }
    }

    #[test]
    fn undeclared_nul_keys_are_rejected_without_retaining_values() {
        for key in ["BAD\0NAME", "BAD=NAME", ""] {
            let mut values = HashMap::from([(key.into(), "private-fixture-value".into())]);
            let error = validate_project_env(&mut values, None)
                .unwrap_err()
                .to_string();
            assert!(error.contains("NUL"));
            assert!(!error.contains("private-fixture-value"));
        }
    }

    #[test]
    fn dotenv_file_cache_matches_uncached_loads_and_reuses_shared_files() {
        let dir = tempfile::tempdir().expect("create tempdir");
        fs::write(dir.path().join(".env"), "SHARED=base\nONLY_BASE=1\n").unwrap();
        fs::write(dir.path().join(".env.local"), "SHARED=local\n").unwrap();
        fs::write(dir.path().join(".env.staging"), "ENV_ONLY=staging\n").unwrap();
        fs::write(dir.path().join(".env.production"), "ENV_ONLY=prod\n").unwrap();

        let mut cache = DotenvFileCache::default();
        for mode in [None, Some("staging"), Some("production")] {
            let cached =
                load_project_env_files_with_config_cached(dir.path(), mode, None, None, &mut cache)
                    .expect("cached load");
            let uncached = load_project_env_files_with_config(dir.path(), mode, None, None)
                .expect("uncached load");
            assert_eq!(cached, uncached);
        }
        assert!(cache.files.contains_key(".env"));
        assert!(cache.files.contains_key(".env.local"));
        assert!(cache.files.contains_key(".env.staging"));
        assert!(cache.files.contains_key(".env.production"));
    }

    #[test]
    fn dotenv_file_cache_rejects_reuse_across_different_project_directories() {
        let project_a = tempfile::tempdir().expect("create project A");
        let project_b = tempfile::tempdir().expect("create project B");
        fs::write(project_a.path().join(".env"), "SECRET=from_project_a\n").unwrap();
        fs::write(project_b.path().join(".env"), "SECRET=from_project_b\n").unwrap();

        let mut cache = DotenvFileCache::default();
        let a_vars = load_project_env_files_with_config_cached(
            project_a.path(),
            None,
            None,
            None,
            &mut cache,
        )
        .expect("project A load");
        assert_eq!(
            a_vars.get("SECRET").map(String::as_str),
            Some("from_project_a")
        );

        let b_result = load_project_env_files_with_config_cached(
            project_b.path(),
            None,
            None,
            None,
            &mut cache,
        );
        assert!(
            b_result.is_err(),
            "reusing DotenvFileCache for a second project must return an error, got {b_result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn dotenv_file_cache_rejects_retargeted_project_symlink() {
        use std::os::unix::fs::symlink;

        let outer = tempfile::tempdir().expect("create outer tempdir");
        let project_a = outer.path().join("project_a");
        let project_b = outer.path().join("project_b");
        let link = outer.path().join("current_project");
        fs::create_dir_all(&project_a).unwrap();
        fs::create_dir_all(&project_b).unwrap();
        fs::write(project_a.join(".env"), "SECRET=from_project_a\n").unwrap();
        fs::write(project_b.join(".env"), "SECRET=from_project_b\n").unwrap();
        symlink(&project_a, &link).unwrap();

        let mut cache = DotenvFileCache::default();
        let first = load_project_env_files_with_config_cached(&link, None, None, None, &mut cache)
            .expect("first load through symlink to A");
        assert_eq!(
            first.get("SECRET").map(String::as_str),
            Some("from_project_a")
        );

        fs::remove_file(&link).unwrap();
        symlink(&project_b, &link).unwrap();

        let second = load_project_env_files_with_config_cached(&link, None, None, None, &mut cache);
        assert!(
            second.is_err(),
            "retargeting project symlink to B must invalidate cache binding, got {second:?}"
        );
    }

    #[test]
    fn classify_protected_env_applies_default_hiding_public_overrides_setting_shaped_and_taint() {
        let mut record = lpm_vault::ProtectionRecord::empty("proj");
        record.public.insert(
            "development".into(),
            std::collections::BTreeSet::from(["EXPLICIT_PUBLIC".into(), "TAINTED_PUBLIC".into()]),
        );
        let protection = lpm_vault::EffectiveProtection::Protected(record);
        let schema: lpm_env::EnvSchema = serde_json::from_value(serde_json::json!({
            "vars": {
                "FORCED_PIN": { "secret": true },
                "NEXT_PUBLIC_FORCED": { "secret": true }
            }
        }))
        .unwrap();

        let vault_values = HashMap::from([
            (
                "DATABASE_URL".into(),
                "postgres://u:supersecret99@db.local:5432/app".into(),
            ),
            ("PORT".into(), "3000".into()),
            ("FORCED_PIN".into(), "4242".into()),
            ("NEXT_PUBLIC_URL".into(), "http://localhost:3000".into()),
            (
                "NEXT_PUBLIC_FORCED".into(),
                "forced-public-prefix-val".into(),
            ),
            ("EXPLICIT_PUBLIC".into(), "public-ok".into()),
            ("TAINTED_PUBLIC".into(), "wrapper-supersecret99-end".into()),
        ]);

        let classified = classify_protected_env(
            "development",
            &protection,
            Some(&schema),
            &vault_values,
            &PersonalOverrides::default(),
        );

        assert!(classified.hidden_keys.contains("DATABASE_URL"));
        assert!(classified.hidden_keys.contains("PORT"));
        assert!(classified.hidden_keys.contains("FORCED_PIN"));
        assert!(classified.hidden_keys.contains("NEXT_PUBLIC_FORCED"));
        assert!(
            classified.hidden_keys.contains("TAINTED_PUBLIC"),
            "public key embedding a hidden value must be tainted"
        );
        // Setting-shaped hidden `PORT=3000` must NOT taint `NEXT_PUBLIC_URL=http://localhost:3000`.
        assert!(!classified.hidden_keys.contains("NEXT_PUBLIC_URL"));
        assert!(!classified.hidden_keys.contains("EXPLICIT_PUBLIC"));

        let patterns = classified.pattern_set.expect("must produce pattern set");
        assert_eq!(
            lpm_common::secret_mask::mask_str(&patterns, "pw=supersecret99"),
            "pw=[hidden:DATABASE_URL]"
        );
        // `secret: true` overrides setting-shaped skip (`4242` is masked for FORCED_PIN).
        assert_eq!(
            lpm_common::secret_mask::mask_str(&patterns, "pin is 4242 now"),
            "pin is [hidden:FORCED_PIN] now"
        );
    }

    #[test]
    fn filter_vault_env_strips_undeclared_sets_and_preserves_unsets() {
        let mut vault_vars = HashMap::from([
            ("PUBLIC_URL".into(), "https://example.com".into()),
            ("DB_SECRET".into(), "s3cr3t".into()),
        ]);
        let mut overrides = PersonalOverrides {
            set: HashMap::from([
                ("PUBLIC_URL".into(), "https://override.example.com".into()),
                ("DB_SECRET".into(), "local-secret".into()),
            ]),
            unset: vec!["DOTENV_ONLY".into(), "PUBLIC_URL".into()],
        };

        let allowed_keys = ["PUBLIC_URL".to_owned()];
        let allowed = build_vault_key_set(&allowed_keys);
        let stripped = filter_vault_env(&mut vault_vars, &mut overrides, &allowed);

        assert_eq!(vault_vars.len(), 1);
        assert!(vault_vars.contains_key("PUBLIC_URL"));
        assert!(!vault_vars.contains_key("DB_SECRET"));
        assert!(stripped.iter().any(|k| k == "DB_SECRET"));
        assert_eq!(overrides.set.len(), 1);
        assert!(overrides.set.contains_key("PUBLIC_URL"));
        // Personal `unset` removals are always preserved even when not listed
        // in `vaultEnv`, so `.env` values stay removed.
        assert!(overrides.unset.iter().any(|k| k == "DOTENV_ONLY"));
        assert!(overrides.unset.iter().any(|k| k == "PUBLIC_URL"));

        // Empty list strips all sets while preserving unsets.
        let empty_allowed = build_vault_key_set(&[]);
        filter_vault_env(&mut vault_vars, &mut overrides, &empty_allowed);
        assert!(vault_vars.is_empty());
        assert!(overrides.set.is_empty());
        assert_eq!(overrides.unset.len(), 2);
    }

    #[test]
    fn classify_run_environment_taints_public_keys_across_stripped_and_other_envs_and_uses_values_env()
     {
        let mut record = lpm_vault::ProtectionRecord::empty("proj");
        // Stale public entry for `staging`, while `default` keeps `DB_PASS` hidden.
        record.public.insert(
            "staging".into(),
            std::collections::BTreeSet::from(["DB_PASS".into()]),
        );
        let raw = lpm_vault::RunEnvironment {
            values: HashMap::from([
                ("DB_PASS".into(), "fallback-secret-9988".into()),
                (
                    "NEXT_PUBLIC_EMBED_SAME".into(),
                    "https://api.example.com?k=fallback-secret-9988".into(),
                ),
                (
                    "NEXT_PUBLIC_EMBED_PROD".into(),
                    "https://api.example.com?k=prod-only-secret-7766".into(),
                ),
                ("NEXT_PUBLIC_CLEAN".into(), "https://api.example.com".into()),
            ]),
            values_environment: "default".into(),
            overrides: PersonalOverrides::default(),
            overrides_identity: None,
            protection: lpm_vault::EffectiveProtection::Protected(record),
            brokered: lpm_vault::EffectiveBrokered::None,
            has_brokered_credentials: false,
            other_env_values: HashMap::from([(
                "production".into(),
                HashMap::from([("PROD_API_KEY".into(), "prod-only-secret-7766".into())]),
            )]),
            other_env_overrides: std::collections::BTreeMap::new(),
            values_projected: false,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        };

        let classified = classify_run_environment("staging", &raw, None, true);
        assert!(
            classified.hidden_keys.contains("DB_PASS"),
            "fallback values from `default` must not inherit stale `staging` public entries"
        );
        assert!(
            classified.hidden_keys.contains("NEXT_PUBLIC_EMBED_SAME"),
            "public key embedding a hidden value from the same env must be tainted"
        );
        assert!(
            classified.hidden_keys.contains("NEXT_PUBLIC_EMBED_PROD"),
            "public key embedding a hidden value from another env must be tainted"
        );
        assert!(!classified.hidden_keys.contains("NEXT_PUBLIC_CLEAN"));

        let patterns = classified.pattern_set.expect("pattern set");
        assert_eq!(
            lpm_common::secret_mask::mask_str(&patterns, "v=fallback-secret-9988"),
            "v=[hidden:DB_PASS]"
        );
        assert_eq!(
            lpm_common::secret_mask::mask_str(
                &patterns,
                "url=https://api.example.com?k=prod-only-secret-7766"
            ),
            "url=[hidden:NEXT_PUBLIC_EMBED_PROD]"
        );
    }

    #[test]
    fn classify_run_environment_does_not_over_taint_shared_prefix_public_url() {
        let mut record = lpm_vault::ProtectionRecord::empty("proj");
        record.public.insert(
            "default".into(),
            std::collections::BTreeSet::from(["NEXT_PUBLIC_API_URL".into()]),
        );
        let raw = lpm_vault::RunEnvironment {
            values: HashMap::from([
                (
                    "CALLBACK_URL".into(),
                    "http://localhost:3000/callback?token=super_secret_token_42".into(),
                ),
                ("NEXT_PUBLIC_API_URL".into(), "http://localhost:3000".into()),
            ]),
            values_environment: "default".into(),
            overrides: PersonalOverrides::default(),
            overrides_identity: None,
            protection: lpm_vault::EffectiveProtection::Protected(record),
            brokered: lpm_vault::EffectiveBrokered::None,
            has_brokered_credentials: false,
            other_env_values: HashMap::new(),
            other_env_overrides: std::collections::BTreeMap::new(),
            values_projected: false,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        };

        let classified = classify_run_environment("default", &raw, None, true);
        assert!(classified.hidden_keys.contains("CALLBACK_URL"));
        assert!(
            !classified.hidden_keys.contains("NEXT_PUBLIC_API_URL"),
            "public URL sharing only a prefix with a hidden URL must not be tainted"
        );
    }

    #[test]
    fn classify_run_environment_masks_public_key_flagged_by_broker_cross_class_taint() {
        let mut record = lpm_vault::ProtectionRecord::empty("proj");
        record.public.insert(
            "default".into(),
            std::collections::BTreeSet::from(["PUBLIC_MIRROR".into()]),
        );
        let raw = lpm_vault::RunEnvironment {
            values: HashMap::from([("PUBLIC_MIRROR".into(), "leaked_prod_secret_445566".into())]),
            values_environment: "default".into(),
            overrides: PersonalOverrides::default(),
            overrides_identity: None,
            protection: lpm_vault::EffectiveProtection::Protected(record),
            brokered: lpm_vault::EffectiveBrokered::None,
            has_brokered_credentials: false,
            other_env_values: HashMap::new(),
            other_env_overrides: std::collections::BTreeMap::new(),
            values_projected: true,
            cross_class_tainted_keys: std::collections::BTreeSet::from([(
                "default".into(),
                "PUBLIC_MIRROR".into(),
            )]),
        };

        let classified = classify_run_environment("default", &raw, None, true);
        assert!(
            classified.hidden_keys.contains("PUBLIC_MIRROR"),
            "broker cross-class taint must hide public dev key even when production values were omitted by projection"
        );
        let patterns = classified.pattern_set.expect("pattern set");
        assert_eq!(
            lpm_common::secret_mask::mask_str(&patterns, "val=leaked_prod_secret_445566"),
            "val=[hidden:PUBLIC_MIRROR]"
        );
    }

    #[test]
    fn cached_classification_shares_arc_pattern_set_across_compose_and_services_and_hides_brokered_keys()
     {
        let mut record = lpm_vault::ProtectionRecord::empty("proj");
        record.public.insert(
            "default".into(),
            std::collections::BTreeSet::from(["SCHEMA_FORCED_SECRET".into()]),
        );
        let mut mirror = lpm_vault::BrokeredMirror::default();
        mirror.0.entry("default".into()).or_default().insert(
            "BROKERED_DB_URL".into(),
            lpm_vault::BrokeredKeyEntry {
                binding_id: "bind_1".into(),
                generation: 1,
                kind: "postgresql".into(),
                label: "db.example.com:5432/app".into(),
                hidden_form: "postgres://u:[hidden]@db.example.com:5432/app".into(),
                placeholder_shape: "lpm_pg_placeholder".into(),
            },
        );
        let raw = lpm_vault::RunEnvironment {
            values: HashMap::from([
                ("API_SECRET".into(), "shared_secret_value_12345".into()),
                (
                    "SCHEMA_FORCED_SECRET".into(),
                    "forced_secret_value_67890".into(),
                ),
            ]),
            values_environment: "default".into(),
            overrides: PersonalOverrides::default(),
            overrides_identity: None,
            protection: lpm_vault::EffectiveProtection::Protected(record.clone()),
            brokered: lpm_vault::EffectiveBrokered::Mirror(mirror.clone()),
            has_brokered_credentials: true,
            other_env_values: HashMap::new(),
            other_env_overrides: std::collections::BTreeMap::new(),
            values_projected: false,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        };
        let mut config: crate::lpm_json::LpmJsonConfig =
            serde_json::from_value(serde_json::json!({
                "envSchema": {
                    "vars": {
                        "SCHEMA_FORCED_SECRET": { "secret": true }
                    }
                },
                "services": {
                    "api": { "command": "true", "env": { "PORT": "3001" } },
                    "worker": { "command": "true", "env": { "PORT": "3002" } }
                }
            }))
            .expect("parse lpm.json config");
        config.env_schema = config
            .env_schema_source
            .as_ref()
            .map(lpm_env::EnvSchemaDefinition::local_schema);
        let schema = config.env_schema.as_ref();
        let classified = classify_run_environment("default", &raw, schema, true);
        let original_ps = classified.pattern_set.clone().expect("pattern set built");
        assert!(
            classified.hidden_keys.contains("SCHEMA_FORCED_SECRET"),
            "schema secret: true must override protection.public"
        );

        let mut layers = ProjectEnvLayers {
            vars: HashMap::from([
                ("API_SECRET".into(), "shared_secret_value_12345".into()),
                (
                    "SCHEMA_FORCED_SECRET".into(),
                    "forced_secret_value_67890".into(),
                ),
                ("BROKERED_DB_URL".into(), "leftover-dotenv-value".into()),
            ]),
            overrides: Arc::new(PersonalOverrides::default()),
            overrides_identity: None,
            composed: None,
            vault_count: 2,
            vault_values: raw.values.clone(),
            protection: lpm_vault::EffectiveProtection::Protected(record),
            brokered: lpm_vault::EffectiveBrokered::Mirror(mirror),
            has_brokered_credentials: true,
            requested_environment: "default".into(),
            raw_vault_read: Some(Arc::new(raw)),
            stripped_vault_keys: Vec::new(),
            vault_env_allowlist: None,
            broker_binding_ids: None,
            environment_unchosen: false,
            cached_classification: None,
            project_dir: None,
            outer_injected_keys_to_strip: Vec::new(),
            cron_dotenv_pattern_set: None,
        };
        layers.cache_classification(&classified);

        let api_child = layers
            .compose_service(&config.services["api"].env)
            .expect("compose api service");
        let worker_child = layers
            .compose_service(&config.services["worker"].env)
            .expect("compose worker service");
        let base_child = layers.compose(Some(&config), None).expect("compose base");

        assert!(Arc::ptr_eq(
            &original_ps,
            api_child.taint_patterns.as_ref().expect("api patterns"),
        ));
        assert!(Arc::ptr_eq(
            &original_ps,
            worker_child
                .taint_patterns
                .as_ref()
                .expect("worker patterns"),
        ));
        assert!(Arc::ptr_eq(
            &original_ps,
            base_child.taint_patterns.as_ref().expect("base patterns"),
        ));
        assert!(
            base_child.is_value_hidden("SCHEMA_FORCED_SECRET", "forced_secret_value_67890"),
            "composed child must keep lpm.json secret: true key hidden"
        );
        assert!(
            base_child.is_value_hidden("BROKERED_DB_URL", "leftover-dotenv-value"),
            "ChildEnv::is_value_hidden must hide converted brokered keys even when shadowed by .env"
        );
    }

    #[test]
    fn brokered_entry_lookup_respects_platform_case_rules() {
        let mut mirror = lpm_vault::BrokeredMirror::default();
        mirror.0.entry("default".to_owned()).or_default().insert(
            "API_KEY".to_owned(),
            lpm_vault::BrokeredKeyEntry {
                binding_id: "bind_api".to_owned(),
                generation: 1,
                kind: "http".to_owned(),
                label: "api.example.com".to_owned(),
                hidden_form: "hidden_form".to_owned(),
                placeholder_shape: "lpm_http_placeholder".to_owned(),
            },
        );
        let brokered = lpm_vault::EffectiveBrokered::Mirror(mirror);

        assert!(
            brokered_entry_for_platform(&brokered, "default", "API_KEY")
                .expect("valid mirror")
                .is_some()
        );
        let lower =
            brokered_entry_for_platform(&brokered, "default", "api_key").expect("valid mirror");
        if cfg!(windows) {
            assert!(lower.is_some());
        } else {
            assert!(lower.is_none());
        }
    }

    #[test]
    fn cross_class_tainted_keys_hide_both_values_and_personal_overrides() {
        let mut record = lpm_vault::ProtectionRecord::empty("proj-taint");
        record.public.insert(
            "default".into(),
            std::collections::BTreeSet::from([
                "PUBLIC_TEAM_URL".into(),
                "PUBLIC_OVERRIDE_URL".into(),
                "CLEAN_PUBLIC".into(),
            ]),
        );

        let mut values = HashMap::new();
        values.insert(
            "PUBLIC_TEAM_URL".to_owned(),
            "https://tainted-team-token-98765.example.com".to_owned(),
        );
        values.insert(
            "CLEAN_PUBLIC".to_owned(),
            "https://clean.example.com".to_owned(),
        );

        let mut overrides = lpm_vault::PersonalOverrides::default();
        overrides.set.insert(
            "PUBLIC_OVERRIDE_URL".to_owned(),
            "https://tainted-override-token-54321.example.com".to_owned(),
        );

        let raw = lpm_vault::RunEnvironment {
            values,
            values_environment: "default".to_owned(),
            overrides,
            overrides_identity: None,
            protection: lpm_vault::EffectiveProtection::Protected(record),
            brokered: lpm_vault::EffectiveBrokered::None,
            has_brokered_credentials: false,
            other_env_values: HashMap::new(),
            other_env_overrides: std::collections::BTreeMap::new(),
            values_projected: true,
            cross_class_tainted_keys: std::collections::BTreeSet::from([
                ("default".to_owned(), "PUBLIC_TEAM_URL".to_owned()),
                ("default".to_owned(), "PUBLIC_OVERRIDE_URL".to_owned()),
            ]),
        };

        let classified = classify_run_environment("default", &raw, None, true);
        assert!(classified.hidden_keys.contains("PUBLIC_TEAM_URL"));
        assert!(classified.hidden_keys.contains("PUBLIC_OVERRIDE_URL"));
        assert!(!classified.hidden_keys.contains("CLEAN_PUBLIC"));

        let ps = classified.pattern_set.expect("patterns built");
        assert_eq!(
            lpm_common::secret_mask::mask_str(
                &ps,
                "https://tainted-override-token-54321.example.com"
            ),
            "[hidden:PUBLIC_OVERRIDE_URL]"
        );
        assert_eq!(
            lpm_common::secret_mask::mask_str(&ps, "https://tainted-team-token-98765.example.com"),
            "[hidden:PUBLIC_TEAM_URL]"
        );
        assert_eq!(
            lpm_common::secret_mask::mask_str(&ps, "https://clean.example.com"),
            "https://clean.example.com"
        );
    }

    #[test]
    fn all_environments_check_refuses_projected_view_with_scope_denied() {
        refuse_projected_all_environments_check(false)
            .expect("unprojected all-environments check must succeed");
        let err = refuse_projected_all_environments_check(true)
            .expect_err("projected all-environments check must fail closed with ScopeDenied");
        let parsed = lpm_vault::broker::parse_env_broker_error(&err)
            .expect("must format structured env_broker error");
        assert_eq!(parsed.code, lpm_common::ENV_BROKER_SCOPE_DENIED);
    }

    #[test]
    fn build_all_environments_pattern_set_masks_cross_class_tainted_team_and_override_keys() {
        let mut record = lpm_vault::ProtectionRecord::empty("proj-all-env-taint");
        record.public.insert(
            "default".into(),
            std::collections::BTreeSet::from([
                "PUBLIC_TEAM_URL".into(),
                "PUBLIC_OVERRIDE_URL".into(),
                "DERIVED_PUBLIC_URL".into(),
                "CLEAN_PUBLIC".into(),
            ]),
        );

        let mut values = lpm_vault::EnvironmentMap::new();
        values.insert(
            "default".to_owned(),
            HashMap::from([
                (
                    "PUBLIC_TEAM_URL".to_owned(),
                    "https://tainted-team-token-98765.example.com".to_owned(),
                ),
                (
                    "DERIVED_PUBLIC_URL".to_owned(),
                    "proxy=https://tainted-team-token-98765.example.com/v1".to_owned(),
                ),
                (
                    "CLEAN_PUBLIC".to_owned(),
                    "https://clean.example.com".to_owned(),
                ),
            ]),
        );

        let mut overrides = HashMap::new();
        let mut default_overrides = lpm_vault::PersonalOverrides::default();
        default_overrides.set.insert(
            "PUBLIC_OVERRIDE_URL".to_owned(),
            "https://tainted-override-token-54321.example.com".to_owned(),
        );
        overrides.insert("default".to_owned(), default_overrides);

        let all = lpm_vault::AllRunEnvironments {
            values,
            overrides,
            overrides_identity: None,
            protection: lpm_vault::EffectiveProtection::Protected(record),
            brokered: lpm_vault::EffectiveBrokered::None,
            has_brokered_credentials: false,
            values_projected: false,
            cross_class_tainted_keys: std::collections::BTreeSet::from([
                ("default".to_owned(), "PUBLIC_TEAM_URL".to_owned()),
                ("default".to_owned(), "PUBLIC_OVERRIDE_URL".to_owned()),
            ]),
        };

        let ps = build_all_environments_pattern_set(&all, None)
            .expect("cross-class tainted public keys must produce masking patterns");
        assert_eq!(
            lpm_common::secret_mask::mask_str(&ps, "https://tainted-team-token-98765.example.com"),
            "[hidden:PUBLIC_TEAM_URL]"
        );
        assert_eq!(
            lpm_common::secret_mask::mask_str(
                &ps,
                "https://tainted-override-token-54321.example.com"
            ),
            "[hidden:PUBLIC_OVERRIDE_URL]"
        );
        assert_eq!(
            lpm_common::secret_mask::mask_str(
                &ps,
                "proxy=https://tainted-team-token-98765.example.com/v1"
            ),
            "[hidden:DERIVED_PUBLIC_URL]"
        );
        assert_eq!(
            lpm_common::secret_mask::mask_str(&ps, "https://clean.example.com"),
            "https://clean.example.com"
        );
    }

    #[test]
    fn classify_run_environment_propagates_cross_class_taint_from_other_environments() {
        let mut record = lpm_vault::ProtectionRecord::empty("proj-other-env-taint");
        record.public.insert(
            "development".into(),
            std::collections::BTreeSet::from([
                "DERIVED_FROM_TEAM".into(),
                "DERIVED_FROM_OVERRIDE".into(),
                "CLEAN_DEV".into(),
            ]),
        );
        record.public.insert(
            "local".into(),
            std::collections::BTreeSet::from([
                "TAINTED_LOCAL_TEAM".into(),
                "TAINTED_LOCAL_OVERRIDE".into(),
            ]),
        );

        let values = HashMap::from([
            (
                "DERIVED_FROM_TEAM".to_owned(),
                "endpoint=https://other-team-secret-112233.example.com/api".to_owned(),
            ),
            (
                "DERIVED_FROM_OVERRIDE".to_owned(),
                "endpoint=https://other-override-secret-445566.example.com/api".to_owned(),
            ),
            (
                "CLEAN_DEV".to_owned(),
                "https://clean.example.com".to_owned(),
            ),
        ]);

        let other_env_values = lpm_vault::EnvironmentMap::from([(
            "local".to_owned(),
            HashMap::from([(
                "TAINTED_LOCAL_TEAM".to_owned(),
                "https://other-team-secret-112233.example.com".to_owned(),
            )]),
        )]);
        let mut local_overrides = lpm_vault::PersonalOverrides::default();
        local_overrides.set.insert(
            "TAINTED_LOCAL_OVERRIDE".to_owned(),
            "https://other-override-secret-445566.example.com".to_owned(),
        );
        let other_env_overrides =
            std::collections::BTreeMap::from([("local".to_owned(), local_overrides)]);

        let raw = lpm_vault::RunEnvironment {
            values,
            values_environment: "development".to_owned(),
            overrides: lpm_vault::PersonalOverrides::default(),
            overrides_identity: None,
            protection: lpm_vault::EffectiveProtection::Protected(record),
            brokered: lpm_vault::EffectiveBrokered::None,
            has_brokered_credentials: false,
            other_env_values,
            other_env_overrides,
            values_projected: true,
            cross_class_tainted_keys: std::collections::BTreeSet::from([
                ("local".to_owned(), "TAINTED_LOCAL_TEAM".to_owned()),
                ("local".to_owned(), "TAINTED_LOCAL_OVERRIDE".to_owned()),
            ]),
        };

        let classified = classify_run_environment("development", &raw, None, true);
        assert!(classified.hidden_keys.contains("DERIVED_FROM_TEAM"));
        assert!(classified.hidden_keys.contains("DERIVED_FROM_OVERRIDE"));
        assert!(!classified.hidden_keys.contains("CLEAN_DEV"));

        let ps = classified
            .pattern_set
            .expect("derived cross-class tainted keys must produce patterns");
        assert_eq!(
            lpm_common::secret_mask::mask_str(
                &ps,
                "endpoint=https://other-team-secret-112233.example.com/api"
            ),
            "[hidden:DERIVED_FROM_TEAM]"
        );
        assert_eq!(
            lpm_common::secret_mask::mask_str(
                &ps,
                "endpoint=https://other-override-secret-445566.example.com/api"
            ),
            "[hidden:DERIVED_FROM_OVERRIDE]"
        );
    }

    #[test]
    fn take_child_env_and_into_validated_preserve_vault_env_broker_binding_ids() {
        let mut mirror = lpm_vault::BrokeredMirror::default();
        mirror.0.entry("dev".to_owned()).or_default().insert(
            "CUSTOM_HTTP_TOKEN".to_owned(),
            lpm_vault::BrokeredKeyEntry {
                binding_id: "bind_custom_http".to_owned(),
                generation: 1,
                kind: "http".to_owned(),
                label: "api.fixture.example".to_owned(),
                hidden_form: "lpm_lpm*** → api.fixture.example".to_owned(),
                placeholder_shape: "lpm_lpm".to_owned(),
            },
        );
        mirror.0.entry("dev".to_owned()).or_default().insert(
            "DATABASE_URL".to_owned(),
            lpm_vault::BrokeredKeyEntry {
                binding_id: "bind_pg_reader".to_owned(),
                generation: 1,
                kind: "postgresql".to_owned(),
                label: "127.0.0.1:5432".to_owned(),
                hidden_form: "postgresql://reader:[hidden]@127.0.0.1:5432/app".to_owned(),
                placeholder_shape: "postgresql-stand-in".to_owned(),
            },
        );

        let make_layers = || ProjectEnvLayers {
            brokered: lpm_vault::EffectiveBrokered::Mirror(mirror.clone()),
            has_brokered_credentials: true,
            requested_environment: "dev".to_owned(),
            stripped_vault_keys: vec!["DATABASE_URL".to_owned()],
            vault_env_allowlist: Some(vec!["CUSTOM_HTTP_TOKEN".to_owned()]),
            broker_binding_ids: Some(vec!["bind_custom_http".to_owned()]),
            ..ProjectEnvLayers::default()
        };

        let mut layers_take = make_layers();
        let _child = layers_take.take_child_env().expect("take child env");
        assert_eq!(
            layers_take.broker_binding_ids(),
            Some(&["bind_custom_http".to_owned()][..]),
            "take_child_env must preserve broker_binding_ids so open_broker_session excludes non-allowlisted PostgreSQL bindings"
        );

        let validated = make_layers()
            .into_validated(|_| Ok(()))
            .expect("into_validated");
        assert_eq!(
            validated.broker_binding_ids(),
            Some(&["bind_custom_http".to_owned()][..]),
            "into_validated must preserve broker_binding_ids"
        );
    }

    #[test]
    fn unfiltered_platform_loader_retains_undeclared_dotenv_keys_under_strict_closure() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".env"),
            "DECLARED_KEY=ok\nUNDECLARED_KEY=keep-for-platform-sync\n",
        )
        .unwrap();
        let cfg = lpm_json::parse_lpm_json(
            r#"{"envSchema":{"strictClosure":true,"vars":{"DECLARED_KEY":{"required":true}}}}"#,
        )
        .unwrap();
        let resolved = resolve_project_environment(None, Some(&cfg)).unwrap();

        let unfiltered = load_project_env_for_resolved_with_config_unfiltered(
            dir.path(),
            &resolved,
            Some(&cfg),
            OverridePolicy::Exclude,
        )
        .expect("unfiltered platform loader must succeed");
        assert_eq!(
            unfiltered.get("DECLARED_KEY").map(String::as_str),
            Some("ok")
        );
        assert_eq!(
            unfiltered.get("UNDECLARED_KEY").map(String::as_str),
            Some("keep-for-platform-sync")
        );
    }

    #[test]
    fn inherited_managed_npm_keys_do_not_satisfy_required_schema_vars_during_script_runs() {
        const KEY: &str = "npm_package_config_lpm_runner_outer_only_test";
        struct EnvGuard(&'static str);
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                // SAFETY: `KEY` is unique to this test and nothing else reads or writes it.
                unsafe { std::env::remove_var(self.0) };
            }
        }
        // SAFETY: `KEY` is unique to this test and nothing else reads or writes it.
        unsafe { std::env::set_var(KEY, "from-outer-package") };
        let _guard = EnvGuard(KEY);

        let cfg = lpm_json::parse_lpm_json(&format!(
            r#"{{"envSchema":{{"vars":{{"{KEY}":{{"required":true}}}}}}}}"#
        ))
        .unwrap();
        let mut vars = HashMap::from([("npm_lifecycle_event".to_string(), "build".to_string())]);
        let err = validate_project_env_with_case_policy(&mut vars, Some(&cfg), false)
            .expect_err("inherited npm_package_config_* stripped at spawn must not pass schema");
        assert!(err.to_string().contains(KEY), "unexpected error: {err}");
    }

    #[test]
    fn case_insensitive_schema_strips_inherited_npm_keys_for_uppercased_lifecycle_event() {
        const KEY: &str = "NPM_PACKAGE_CONFIG_LPM_RUNNER_UPPERCASE_LIFECYCLE_TEST";
        struct EnvGuard(&'static str);
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                // SAFETY: `KEY` is unique to this test and nothing else reads or writes it.
                unsafe { std::env::remove_var(self.0) };
            }
        }
        // SAFETY: `KEY` is unique to this test and nothing else reads or writes it.
        unsafe { std::env::set_var(KEY, "from-outer-package") };
        let _guard = EnvGuard(KEY);

        let cfg = lpm_json::parse_lpm_json(&format!(
            r#"{{"envSchema":{{"vars":{{"NPM_LIFECYCLE_EVENT":{{"required":true}},"{KEY}":{{"required":true}}}}}}}}"#
        ))
        .unwrap();
        let mut vars = HashMap::from([("NPM_LIFECYCLE_EVENT".to_string(), "build".to_string())]);
        let err = validate_project_env_with_case_policy(&mut vars, Some(&cfg), true)
            .expect_err("case-aligned NPM_LIFECYCLE_EVENT must still block inherited managed keys");
        assert!(err.to_string().contains(KEY), "unexpected error: {err}");
    }

    #[test]
    fn missing_configured_env_file_in_script_mapping_returns_env_not_found() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".env"), "DB=dev-database\n").unwrap();
        let cfg = lpm_json::parse_lpm_json(r#"{"env":{"migrate":".env.stagng"}}"#).unwrap();

        let err = load_project_env_with_config(
            dir.path(),
            Some("migrate"),
            Some(&cfg),
            OverridePolicy::Exclude,
        )
        .expect_err("missing configured file in env.<script> must fail closed");
        assert_eq!(err.error_code(), "env_not_found", "got error: {err}");
    }

    #[test]
    fn missing_configured_env_file_in_environments_definition_returns_env_not_found() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".env"), "DB=dev-database\n").unwrap();
        let cfg = lpm_json::parse_lpm_json(
            r#"{"environments":{"base":".env","staging":{"extends":"base","file":"config/staging.env"}}}"#,
        )
        .unwrap();

        let err = load_project_env_with_config(
            dir.path(),
            Some("staging"),
            Some(&cfg),
            OverridePolicy::Exclude,
        )
        .expect_err("missing configured file in environments.<name>.file must fail closed");
        assert_eq!(err.error_code(), "env_not_found", "got error: {err}");
    }

    #[test]
    fn explicit_unknown_env_name_returns_env_not_found() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".env"), "DB=dev-database\n").unwrap();
        fs::write(dir.path().join(".env.staging"), "DB=staging-database\n").unwrap();

        let err =
            load_project_env_with_config(dir.path(), Some("stagng"), None, OverridePolicy::Exclude)
                .expect_err("misspelled --env must fail closed");
        assert_eq!(err.error_code(), "env_not_found", "got error: {err}");
    }

    #[test]
    fn declared_environment_without_file_stays_valid_for_ci() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = lpm_json::parse_lpm_json(r#"{"environments":{"production":{}}}"#).unwrap();

        let vars = load_project_env_with_config(
            dir.path(),
            Some("production"),
            Some(&cfg),
            OverridePolicy::Exclude,
        )
        .expect("declared environment without file must stay valid for CI");
        assert!(vars.is_empty());
    }

    #[test]
    fn allow_missing_env_permits_unknown_env_name_but_rejects_missing_configured_file() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".env"), "DB=dev-database\n").unwrap();
        fs::write(dir.path().join(".env.staging"), "DB=staging-database\n").unwrap();

        let err = load_project_env_with_config_context_and_missing_policy(
            dir.path(),
            Some("stagng"),
            None,
            lpm_env::EnvStage::Runtime,
            None,
            OverridePolicy::Exclude,
            Some(false),
        )
        .expect_err("unknown --env must fail without --allow-missing-env");
        match &err {
            LpmError::EnvNotFound(ctx) => {
                assert_eq!(ctx.requested, "stagng");
                assert_eq!(ctx.did_you_mean.as_deref(), Some("staging"));
                assert!(ctx.available.contains(&"staging".to_owned()));
            }
            other => panic!("expected EnvNotFound, got: {other:?}"),
        }

        let allowed = load_project_env_with_config_context_and_missing_policy(
            dir.path(),
            Some("stagng"),
            None,
            lpm_env::EnvStage::Runtime,
            None,
            OverridePolicy::Exclude,
            Some(true),
        )
        .expect("--allow-missing-env should allow unknown --env name");
        assert_eq!(
            allowed.vars().get("DB").map(String::as_str),
            Some("dev-database")
        );

        let cfg = lpm_json::parse_lpm_json(r#"{"env":{"migrate":".env.stagng"}}"#).unwrap();
        let configured_err = load_project_env_with_config_context_and_missing_policy(
            dir.path(),
            Some("migrate"),
            Some(&cfg),
            lpm_env::EnvStage::Runtime,
            None,
            OverridePolicy::Exclude,
            Some(true),
        )
        .expect_err("explicitly configured missing file must error even with --allow-missing-env");
        assert_eq!(configured_err.error_code(), "env_not_found");
    }

    #[test]
    fn outer_injected_env_manifest_identifies_unchanged_keys_and_preserves_overrides() {
        let project = tempfile::tempdir().unwrap();
        let other_project = tempfile::tempdir().unwrap();
        let mut child = ChildEnv::plain(HashMap::from([
            ("DATABASE_URL".to_owned(), "db-of-dev".to_owned()),
            ("DEV_ONLY".to_owned(), "dev-secret".to_owned()),
            ("VAULT_SECRET".to_owned(), "super-vault-secret".to_owned()),
        ]));
        child.project_dir = Some(project.path().to_path_buf());
        child.manifest_environment = "development".to_owned();
        child.environment_unchosen = false;
        child.vault_keys = vec!["VAULT_SECRET".to_owned()];
        child.insert_runtime("LPM_SCRIPT_CHILD".to_owned(), "1".to_owned());

        let spawn_vars = child.into_spawn_vars();
        let manifest = spawn_vars
            .get(LPM_INJECTED_ENV_MANIFEST)
            .expect("project env keys must produce an injected env manifest");
        assert!(
            !manifest.contains("dev-secret"),
            "manifest must not contain raw secret values"
        );
        assert!(
            !manifest.contains("super-vault-secret"),
            "manifest must not contain raw vault secret values"
        );
        assert!(
            !manifest.contains("VAULT_SECRET=*"),
            "vault keys must use uniform salted BLAKE3 fingerprints instead of name-only `*` markers: {manifest}"
        );
        assert!(
            !manifest.contains("LPM_SCRIPT_CHILD"),
            "runtime markers must not be tracked as project env keys"
        );

        // Same project with NO inner env selection inherits outer explicit `--env`.
        assert_eq!(
            outer_selected_env_from_manifest(manifest, project.path()).as_deref(),
            Some("development")
        );
        // Unchanged outer keys (including vault keys) are always detected so inheriting
        // levels reload them cleanly and strip unchanged outer copies, while inline
        // overrides (including vault overrides) are preserved.
        let unchanged_all = unchanged_outer_injected_env_keys_from(manifest, |key| match key {
            "DATABASE_URL" => Some("db-of-dev".to_owned()),
            "DEV_ONLY" => Some("dev-secret".to_owned()),
            "VAULT_SECRET" => Some("super-vault-secret".to_owned()),
            _ => None,
        });
        assert!(unchanged_all.contains("DATABASE_URL"));
        assert!(unchanged_all.contains("DEV_ONLY"));
        assert!(unchanged_all.contains("VAULT_SECRET"));

        // Inline overrides (for both plain `.env` and vault keys) do not match the
        // salted BLAKE3 fingerprint and are preserved across env/project switches.
        let with_overrides = unchanged_outer_injected_env_keys_from(manifest, |key| match key {
            "DATABASE_URL" => Some("db-of-dev".to_owned()),
            "DEV_ONLY" => Some("overridden-by-script".to_owned()),
            "VAULT_SECRET" => Some("inline-vault-override".to_owned()),
            _ => None,
        });
        assert!(with_overrides.contains("DATABASE_URL"));
        assert!(
            !with_overrides.contains("DEV_ONLY"),
            "values modified by the outer script must be kept as script overrides"
        );
        assert!(
            !with_overrides.contains("VAULT_SECRET"),
            "vault keys overridden inline by the outer script must be preserved"
        );

        // Different project (e.g. workspace member) does not inherit outer env.
        assert_eq!(
            outer_selected_env_from_manifest(manifest, other_project.path()),
            None
        );
    }

    #[test]
    fn ordinary_run_without_dotenv_or_explicit_env_emits_no_injected_env_manifest() {
        let mut child = ChildEnv::plain(HashMap::from([
            ("PATH".to_owned(), "/usr/bin".to_owned()),
            ("INIT_CWD".to_owned(), "/tmp/project".to_owned()),
            ("npm_lifecycle_event".to_owned(), "build".to_owned()),
        ]));
        child.environment_unchosen = true;
        child.insert_runtime("LPM_SCRIPT_CHILD".to_owned(), "1".to_owned());

        let spawn_vars = child.into_spawn_vars();
        assert!(
            !spawn_vars.contains_key(LPM_INJECTED_ENV_MANIFEST),
            "ordinary run without project env or explicit --env must emit no manifest"
        );
    }

    #[test]
    fn alias_explicit_file_still_fails_closed_when_canonical_environment_has_empty_definition() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = lpm_json::parse_lpm_json(
            r#"{"env":{"release":".env.production"},"environments":{"production":{}}}"#,
        )
        .unwrap();

        let err = load_project_env_with_config_context_and_missing_policy(
            dir.path(),
            Some("release"),
            Some(&cfg),
            lpm_env::EnvStage::Runtime,
            None,
            OverridePolicy::Exclude,
            Some(true),
        )
        .expect_err("missing alias file must fail closed even when canonical environment is {} and --allow-missing-env is set");
        match &err {
            LpmError::EnvNotFound(ctx) => {
                assert_eq!(ctx.missing_file.as_deref(), Some(".env.production"));
                assert_eq!(ctx.config_key.as_deref(), Some("env.release"));
            }
            other => panic!("expected EnvNotFound, got: {other:?}"),
        }
    }

    #[test]
    fn ensure_requested_env_exists_short_circuits_before_vault_when_allowed() {
        let dir = tempfile::tempdir().unwrap();
        // Plant an invalid vault ID that would error if vault storage were touched.
        fs::write(
            dir.path().join("lpm.json"),
            r#"{"vault":"../bad-vault-id"}"#,
        )
        .unwrap();

        ensure_requested_env_exists(dir.path(), "nonexistent", None, None, true)
            .expect("allow_missing_env must short-circuit before touching the vault");
    }

    static CRON_TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// RAII guard that snapshots and restores process environment variables even
    /// if a test panics, serialized via `CRON_TEST_ENV_LOCK`.
    struct CronTestEnvGuard {
        saved: Vec<(String, Option<std::ffi::OsString>)>,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl CronTestEnvGuard {
        fn new(keys: &[&str]) -> Self {
            let lock = CRON_TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let saved = keys
                .iter()
                .map(|k| ((*k).to_owned(), std::env::var_os(k)))
                .collect();
            Self { saved, _lock: lock }
        }

        fn set(&self, key: &str, value: impl AsRef<std::ffi::OsStr>) {
            // SAFETY: serialized by `CRON_TEST_ENV_LOCK`.
            unsafe {
                std::env::set_var(key, value);
            }
        }

        fn remove(&self, key: &str) {
            // SAFETY: serialized by `CRON_TEST_ENV_LOCK`.
            unsafe {
                std::env::remove_var(key);
            }
        }
    }

    impl Drop for CronTestEnvGuard {
        fn drop(&mut self) {
            // SAFETY: serialized by `CRON_TEST_ENV_LOCK`.
            unsafe {
                for (key, value) in &self.saved {
                    match value {
                        Some(val) => std::env::set_var(key, val),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }
    }

    #[test]
    fn cron_preloaded_layers_preserve_vault_protection_and_vault_env_filtering() {
        let env = CronTestEnvGuard::new(&[
            "LPM_CRON",
            LPM_CRON_ENV_PRELOADED,
            LPM_CRON_ENV_KEYS,
            LPM_CRON_ENV_VAULT_KEYS,
            LPM_CRON_ENV_HIDDEN_KEYS,
            LPM_CRON_ENV_PROTECTED,
            LPM_CRON_ENV_PROJECT_DIR,
            "STRIPPED_VAULT_SECRET",
            "ALLOWED_VAULT_SECRET",
            "PUBLIC_API_URL",
        ]);
        let dir = tempfile::tempdir().unwrap();
        let cfg = lpm_json::parse_lpm_json(r#"{"vault":"test-protected-vault"}"#).unwrap();

        let secret_val = "s3cr3t-vault-token-xyz987654";
        let allowed_secret = "allowed-secret-abc123456";
        let public_val = "https://api.example.com";

        env.set("LPM_CRON", "1");
        env.set(LPM_CRON_ENV_PRELOADED, "production");
        env.set(
            LPM_CRON_ENV_KEYS,
            "ALLOWED_VAULT_SECRET,PUBLIC_API_URL,STRIPPED_VAULT_SECRET",
        );
        env.set(
            LPM_CRON_ENV_VAULT_KEYS,
            "ALLOWED_VAULT_SECRET,PUBLIC_API_URL,STRIPPED_VAULT_SECRET",
        );
        env.set(
            LPM_CRON_ENV_HIDDEN_KEYS,
            "ALLOWED_VAULT_SECRET,STRIPPED_VAULT_SECRET",
        );
        env.set(LPM_CRON_ENV_PROTECTED, "1");
        env.set(LPM_CRON_ENV_PROJECT_DIR, dir.path());
        env.set("STRIPPED_VAULT_SECRET", secret_val);
        env.set("ALLOWED_VAULT_SECRET", allowed_secret);
        env.set("PUBLIC_API_URL", public_val);

        let vault_env = vec![
            "ALLOWED_VAULT_SECRET".to_owned(),
            "PUBLIC_API_URL".to_owned(),
        ];
        let mut cache = DotenvFileCache::default();
        let layers = with_cron_explicit_env_scope(None, || {
            load_project_env_layers_with_options(
                dir.path(),
                Some("production"),
                Some(".env.production"),
                Some(&cfg),
                OverridePolicy::Apply,
                LayerLoadOptions {
                    vault_env: Some(&vault_env),
                    ..LayerLoadOptions::default()
                },
                &mut cache,
            )
            .expect("reconstruct preloaded protected layers")
        });

        assert!(
            layers.protection().is_protected(),
            "reconstructed cron layers must preserve EffectiveProtection::Protected"
        );
        assert!(
            !layers.vars.contains_key("STRIPPED_VAULT_SECRET"),
            "disallowed vault key must be stripped by vaultEnv"
        );
        assert_eq!(
            layers.stripped_vault_keys(),
            &["STRIPPED_VAULT_SECRET".to_owned()]
        );
        assert_eq!(
            layers.vars.get("ALLOWED_VAULT_SECRET").map(String::as_str),
            Some(allowed_secret)
        );
        assert_eq!(
            layers.vars.get("PUBLIC_API_URL").map(String::as_str),
            Some(public_val)
        );

        let classification = layers.classify_hidden_values("production", None);
        assert!(
            classification.hidden_keys.contains("ALLOWED_VAULT_SECRET"),
            "hidden vault key must remain classified hidden: {:?}",
            classification.hidden_keys
        );
        assert!(
            !classification.hidden_keys.contains("PUBLIC_API_URL"),
            "public vault key must remain public: {:?}",
            classification.hidden_keys
        );
        let ps = classification
            .pattern_set
            .expect("protected cron layers must build masking PatternSet");
        let masked = lpm_common::secret_mask::mask_str(&ps, allowed_secret);
        assert!(
            !masked.contains(allowed_secret),
            "mask_str must redact hidden vault secret: {masked}"
        );

        let (public_id, hidden_vault_vals) =
            layers.partitioned_vault_values(&classification.hidden_keys);
        assert!(
            public_id.is_some(),
            "public vault key must produce public identity"
        );
        assert_eq!(
            hidden_vault_vals
                .get("ALLOWED_VAULT_SECRET")
                .map(String::as_str),
            Some(allowed_secret)
        );
    }

    #[test]
    fn cron_preloaded_env_matches_alias_without_double_resolution() {
        let env = CronTestEnvGuard::new(&[
            "LPM_CRON",
            LPM_CRON_ENV_PRELOADED,
            LPM_CRON_ENV_KEYS,
            LPM_CRON_ENV_PROJECT_DIR,
            "ENV_TAG",
        ]);
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".env.production"), "ENV_TAG=prod-file\n").unwrap();
        fs::write(dir.path().join(".env.staging"), "ENV_TAG=staging-file\n").unwrap();
        // Chained alias: `prod` resolves to `production`, while `production`
        // points at `.env.staging`. Child must NOT double-resolve the already
        // canonical `LPM_CRON_ENV_PRELOADED=production` into `staging`.
        let cfg = lpm_json::parse_lpm_json(
            r#"{"env":{"prod":".env.production","production":".env.staging"}}"#,
        )
        .unwrap();

        env.set("LPM_CRON", "1");
        env.set(LPM_CRON_ENV_PRELOADED, "production");
        env.set(LPM_CRON_ENV_KEYS, "ENV_TAG");
        env.set(LPM_CRON_ENV_PROJECT_DIR, dir.path());
        env.set("ENV_TAG", "preloaded-prod");

        let mut cache = DotenvFileCache::default();
        let alias_layers = with_cron_explicit_env_scope(Some("prod"), || {
            load_project_env_layers_with_options(
                dir.path(),
                Some("production"),
                Some(".env.production"),
                Some(&cfg),
                OverridePolicy::Apply,
                LayerLoadOptions {
                    requested_label: Some("prod"),
                    ..LayerLoadOptions::default()
                },
                &mut cache,
            )
            .expect("alias matching canonical storage key must reuse preloaded env without double resolution")
        });
        assert_eq!(
            alias_layers.vars.get("ENV_TAG").map(String::as_str),
            Some("preloaded-prod")
        );
        assert_eq!(alias_layers.requested_environment(), "production");
    }

    #[test]
    fn cron_preloaded_env_beats_implicit_mappings_when_no_cli_env_flag() {
        let env = CronTestEnvGuard::new(&[
            "LPM_CRON",
            LPM_CRON_ENV_PRELOADED,
            LPM_CRON_ENV_KEYS,
            LPM_CRON_ENV_PROJECT_DIR,
            "ENV_TAG",
        ]);
        let dir = tempfile::tempdir().unwrap();
        let cfg = lpm_json::parse_lpm_json(
            r#"{"env":{"default":".env.development","build":".env.production"}}"#,
        )
        .unwrap();

        env.set("LPM_CRON", "1");
        env.set(LPM_CRON_ENV_PRELOADED, "staging");
        env.set(LPM_CRON_ENV_KEYS, "ENV_TAG");
        env.set(LPM_CRON_ENV_PROJECT_DIR, dir.path());
        env.set("ENV_TAG", "preloaded-staging");

        let mut cache = DotenvFileCache::default();
        let implicit_layers = with_cron_explicit_env_scope(None, || {
            load_project_env_layers_with_options(
                dir.path(),
                Some("development"),
                Some(".env.development"),
                Some(&cfg),
                OverridePolicy::Apply,
                LayerLoadOptions::default(),
                &mut cache,
            )
            .expect("implicit env.default must not override preloaded cron env")
        });
        assert_eq!(
            implicit_layers.vars.get("ENV_TAG").map(String::as_str),
            Some("preloaded-staging")
        );
    }

    #[test]
    fn cron_non_run_env_commands_cannot_bypass_gate_for_different_profile() {
        let env = CronTestEnvGuard::new(&[
            "LPM_CRON",
            "LPM_CRON_NAME",
            LPM_CRON_ENV_PRELOADED,
            LPM_CRON_ENV_KEYS,
            LPM_CRON_ENV_PROJECT_DIR,
            "ENV_TAG",
        ]);
        let dir = tempfile::tempdir().unwrap();
        let cfg = lpm_json::parse_lpm_json(r#"{"vault":"linked-vault-id"}"#).unwrap();

        env.set("LPM_CRON", "1");
        env.set("LPM_CRON_NAME", "nightly-staging");
        env.set(LPM_CRON_ENV_PRELOADED, "staging");
        env.set(LPM_CRON_ENV_KEYS, "ENV_TAG");
        env.set(LPM_CRON_ENV_PROJECT_DIR, dir.path());
        env.set("ENV_TAG", "staging-val");

        // Simulates `lpm env inspect/check/push --env production` (outside a
        // CLI `run` scope, `requested_label = None`, `env_name = Some("production")`):
        // must NOT reuse staging and must fail closed with `cron.env_not_approved`.
        let err = load_project_env_layers_for_inspect(
            dir.path(),
            Some("production"),
            None,
            None,
            Some(&cfg),
            OverridePolicy::Exclude,
            None,
            "ENV_TAG",
        )
        .expect_err("non-run command requesting different vault env must fail closed");
        match err {
            LpmError::Cron { code, message } => {
                assert_eq!(code, "cron.env_not_approved");
                assert!(message.contains("production"), "msg: {message}");
            }
            other => panic!("expected cron.env_not_approved, got {other:?}"),
        }
    }

    #[test]
    fn cron_exec_without_preloaded_env_loads_dotenv_and_masks_secrets() {
        let env = CronTestEnvGuard::new(&[
            "LPM_CRON",
            LPM_CRON_ENV_PRELOADED,
            LPM_CRON_ENV_KEYS,
            LPM_CRON_ENV_PROJECT_DIR,
        ]);
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join(".env"),
            "FROM_DOTENV=plain-dotenv-val\nDOTENV_API_KEY=sk-dotenv-secret-value-98765\n",
        )
        .unwrap();

        env.set("LPM_CRON", "1");
        env.remove(LPM_CRON_ENV_PRELOADED);
        env.remove(LPM_CRON_ENV_KEYS);
        env.remove(LPM_CRON_ENV_PROJECT_DIR);

        let mut exec_cache = DotenvFileCache::default();
        let exec_layers = with_cron_explicit_env_scope(None, || {
            load_project_env_layers_with_options(
                dir.path(),
                None,
                None,
                None,
                OverridePolicy::Apply,
                LayerLoadOptions::default(),
                &mut exec_cache,
            )
            .expect("Exec cron job without preloaded env must still load .env")
        });

        assert_eq!(
            exec_layers.vars.get("FROM_DOTENV").map(String::as_str),
            Some("plain-dotenv-val")
        );
        let exec_class = exec_layers.classify_hidden_values("default", None);
        assert!(
            exec_class.hidden_keys.is_empty(),
            "unprotected .env project must keep hidden_keys empty"
        );
        let ps = exec_class
            .pattern_set
            .expect("nested .env secret must compile masking PatternSet");
        let masked = lpm_common::secret_mask::mask_str(&ps, "sk-dotenv-secret-value-98765");
        assert!(
            !masked.contains("sk-dotenv-secret-value-98765"),
            "nested .env secret must be masked: {masked}"
        );
    }

    #[test]
    fn cron_preloaded_env_matches_workspace_member_without_distinct_vault_only() {
        let env = CronTestEnvGuard::new(&[
            "LPM_CRON",
            LPM_CRON_ENV_PRELOADED,
            LPM_CRON_ENV_KEYS,
            LPM_CRON_ENV_PROJECT_DIR,
        ]);
        let ws = tempfile::tempdir().unwrap();
        let member_shared = ws.path().join("packages").join("shared");
        let member_same_vault = ws.path().join("packages").join("same-vault");
        let member_own_vault = ws.path().join("packages").join("isolated");
        let member_corrupt = ws.path().join("packages").join("corrupt");
        let unrelated_nested = ws.path().join("vendor-other");
        fs::create_dir_all(&member_shared).unwrap();
        fs::create_dir_all(&member_same_vault).unwrap();
        fs::create_dir_all(&member_own_vault).unwrap();
        fs::create_dir_all(&member_corrupt).unwrap();
        fs::create_dir_all(&unrelated_nested).unwrap();

        fs::write(
            ws.path().join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        fs::write(ws.path().join("lpm.json"), r#"{"vault":"root-vault"}"#).unwrap();
        fs::write(
            member_shared.join("package.json"),
            r#"{"name":"@ws/shared"}"#,
        )
        .unwrap();
        fs::write(
            member_same_vault.join("package.json"),
            r#"{"name":"@ws/same-vault"}"#,
        )
        .unwrap();
        fs::write(
            member_same_vault.join("lpm.json"),
            r#"{"vault":"root-vault"}"#,
        )
        .unwrap();
        fs::write(
            member_own_vault.join("package.json"),
            r#"{"name":"@ws/isolated"}"#,
        )
        .unwrap();
        fs::write(
            member_own_vault.join("lpm.json"),
            r#"{"vault":"distinct-member-vault"}"#,
        )
        .unwrap();
        fs::write(
            member_corrupt.join("package.json"),
            r#"{"name":"@ws/corrupt"}"#,
        )
        .unwrap();
        fs::write(member_corrupt.join("lpm.json"), "{not-valid-json").unwrap();
        fs::write(
            unrelated_nested.join("package.json"),
            r#"{"name":"unrelated"}"#,
        )
        .unwrap();

        env.set("LPM_CRON", "1");
        env.set(LPM_CRON_ENV_PRELOADED, "staging");
        env.set(LPM_CRON_ENV_KEYS, "TOKEN");
        env.set(LPM_CRON_ENV_PROJECT_DIR, ws.path());

        assert_eq!(
            cron_preloaded_env_for_project(ws.path()).as_deref(),
            Some("staging")
        );
        assert_eq!(
            cron_preloaded_env_for_project(&member_shared).as_deref(),
            Some("staging"),
            "workspace member without its own vault must inherit root preloaded env"
        );
        assert_eq!(
            cron_preloaded_env_for_project(&member_same_vault).as_deref(),
            Some("staging"),
            "workspace member declaring the same vault ID must inherit root preloaded env"
        );
        assert_eq!(
            cron_preloaded_env_for_project(&member_own_vault),
            None,
            "workspace member declaring a distinct vault ID must NOT inherit root preloaded env"
        );
        assert_eq!(
            cron_preloaded_env_for_project(&member_corrupt),
            None,
            "corrupt member lpm.json must fail closed"
        );
        assert_eq!(
            cron_preloaded_env_for_project(&unrelated_nested),
            None,
            "unrelated nested folder outside workspace members must NOT inherit root preloaded env"
        );

        // Asymmetric rule: a Vault-less member cron job MUST NOT match the
        // Vault-linked workspace root (nor any sibling member).
        env.set(LPM_CRON_ENV_PROJECT_DIR, &member_shared);
        assert_eq!(
            cron_preloaded_env_for_project(&member_shared).as_deref(),
            Some("staging"),
            "exact match on member must still succeed"
        );
        assert_eq!(
            cron_preloaded_env_for_project(ws.path()),
            None,
            "Vault-less member cron job must NOT match Vault-linked workspace root"
        );
        assert_eq!(
            cron_preloaded_env_for_project(&member_same_vault),
            None,
            "member cron job must NOT match sibling member"
        );

        // Member explicitly declaring the EXACT same `Some(vault_id)` as root
        // matches the workspace root, but still never matches sibling members.
        env.set(LPM_CRON_ENV_PROJECT_DIR, &member_same_vault);
        assert_eq!(
            cron_preloaded_env_for_project(ws.path()).as_deref(),
            Some("staging"),
            "workspace root must match a member job declaring the same vault ID"
        );
        assert_eq!(
            cron_preloaded_env_for_project(&member_shared),
            None,
            "member job must NOT match sibling member"
        );
        assert_eq!(
            cron_preloaded_env_for_project(&member_own_vault),
            None,
            "distinct-vault sibling must NOT match a member-registered job"
        );
    }

    #[test]
    fn cron_strict_alias_conflict_rejects_remapped_env() {
        let env = CronTestEnvGuard::new(&[
            "LPM_CRON",
            "LPM_CRON_NAME",
            LPM_CRON_ENV_PRELOADED,
            LPM_CRON_ENV_KEYS,
            LPM_CRON_ENV_PROJECT_DIR,
        ]);
        let ws = tempfile::tempdir().unwrap();
        let member = ws.path().join("packages").join("app");
        fs::create_dir_all(&member).unwrap();
        fs::write(
            ws.path().join("package.json"),
            r#"{"name":"ws-alias","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        fs::write(
            ws.path().join("lpm.json"),
            r#"{"vault":"ws-vault","env":{"live":".env.staging","root_only":".env.staging"}}"#,
        )
        .unwrap();
        fs::write(member.join("package.json"), r#"{"name":"@ws/app"}"#).unwrap();
        fs::write(
            member.join("lpm.json"),
            r#"{"vault":"ws-vault","env":{"live":".env.production","staging":".env.production"}}"#,
        )
        .unwrap();

        env.set("LPM_CRON", "1");
        env.set("LPM_CRON_NAME", "nightly-staging");
        env.set(LPM_CRON_ENV_PRELOADED, "staging");
        env.set(LPM_CRON_ENV_KEYS, "TOKEN");
        env.set(LPM_CRON_ENV_PROJECT_DIR, ws.path());

        let member_cfg = lpm_json::read_lpm_json(&member).unwrap().unwrap();

        // Conflicting member alias (`live -> production` vs root `live -> staging`):
        // BOTH direct Vault gate AND `cron_preloaded_env_matching_explicit` must reject it.
        assert_eq!(
            cron_preloaded_env_matching_explicit(&member, "live", Some(&member_cfg)),
            None,
            "member's own conflicting alias must not be overridden by root fallback"
        );
        assert!(
            matches!(
                check_cron_vault_env_access(&member, &["live"], false, Some(&member_cfg)),
                Err(LpmError::Cron {
                    code: "cron.env_not_approved",
                    ..
                })
            ),
            "lpm env access for conflicting member alias must fail closed"
        );

        // Local remap (`staging -> production`): must NOT raw-shortcut `staging == staging`.
        assert_eq!(
            cron_preloaded_env_matching_explicit(&member, "staging", Some(&member_cfg)),
            None,
            "remapped staging alias must not raw-shortcut to preloaded staging"
        );
        assert!(
            matches!(
                check_cron_vault_env_access(&member, &["staging"], false, Some(&member_cfg)),
                Err(LpmError::Cron {
                    code: "cron.env_not_approved",
                    ..
                })
            ),
            "lpm env access for locally remapped staging must fail closed"
        );

        // Root-only alias NOT defined in member: allowed in `cron_preloaded_env_matching_explicit`
        // for `lpm run`/filtered scripts, while direct `check_cron_vault_env_access` stays strict.
        assert_eq!(
            cron_preloaded_env_matching_explicit(&member, "root_only", Some(&member_cfg))
                .as_deref(),
            Some("staging"),
            "root-only alias absent from member config must still match for filtered scripts"
        );
    }

    #[test]
    fn literal_default_gate_ignores_env_default_alias_and_blocks_cloud_delete_without_vault() {
        let env = CronTestEnvGuard::new(&[
            "LPM_CRON",
            "LPM_CRON_NAME",
            LPM_CRON_ENV_PRELOADED,
            LPM_CRON_ENV_KEYS,
            LPM_CRON_ENV_PROJECT_DIR,
        ]);
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("app");
        let non_vault = tmp.path().join("plain");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(&non_vault).unwrap();
        fs::write(
            project.join("lpm.json"),
            r#"{"vault":"vault_test_default","env":{"default":".env.staging"}}"#,
        )
        .unwrap();

        env.set("LPM_CRON", "1");
        env.set("LPM_CRON_NAME", "default-alias-job");
        env.set(LPM_CRON_ENV_PRELOADED, "staging");
        env.set(LPM_CRON_ENV_KEYS, "SECRET");
        env.set(LPM_CRON_ENV_PROJECT_DIR, &project);

        let cfg = lpm_json::read_lpm_json(&project).unwrap().unwrap();
        // Explicit `--env default` follows the alias -> staging -> approved.
        assert!(
            check_cron_vault_env_access_with_literals(
                &project,
                &["default"],
                &[],
                false,
                false,
                Some(&cfg),
            )
            .is_ok(),
            "explicit --env default aliased to staging should be approved"
        );
        // Omitted `--env` checks literal storage key `"default"` -> must NOT
        // follow `env.default` alias and must fail closed.
        assert!(
            matches!(
                check_cron_vault_env_access_with_literals(
                    &project,
                    &[],
                    &["default"],
                    false,
                    false,
                    Some(&cfg),
                ),
                Err(LpmError::Cron {
                    code: "cron.env_not_approved",
                    ..
                })
            ),
            "omitted --env targeting literal default must reject even when env.default aliases staging"
        );
        // Cloud Vault deletion must fail closed even from a non-Vault directory.
        assert!(
            matches!(
                check_cron_vault_env_access_with_literals(&non_vault, &[], &[], true, true, None),
                Err(LpmError::Cron {
                    code: "cron.env_not_approved",
                    ..
                })
            ),
            "cloud delete must fail closed under cron even outside a linked Vault directory"
        );
    }

    #[test]
    fn cron_dotenv_pattern_set_honors_explicit_secret_false_and_keeps_omitted_secret_masked() {
        let schema: lpm_env::EnvSchema = serde_json::from_str(
            r#"{"vars":{"DATABASE_URL":{"required":true},"PUBLIC_API_TOKEN":{"secret":false},"EXPLICIT_PIN":{"secret":true}}}"#,
        )
        .unwrap();
        let vars = HashMap::from([
            (
                "DATABASE_URL".to_string(),
                "postgres://user:cron-db-pass-98765@db.internal/app".to_string(),
            ),
            (
                "PUBLIC_API_TOKEN".to_string(),
                "explicit-non-secret-cron-token-54321".to_string(),
            ),
            (
                "public_api_token".to_string(),
                "lowercase-non-secret-cron-token-67890".to_string(),
            ),
            ("EXPLICIT_PIN".to_string(), "424242".to_string()),
        ]);

        let patterns =
            build_cron_dotenv_pattern_set(&vars, Some(&schema)).expect("expected cron pattern set");
        let masked_db = lpm_common::secret_mask::mask_str(
            &patterns,
            "postgres://user:cron-db-pass-98765@db.internal/app",
        );
        assert!(
            !masked_db.contains("cron-db-pass-98765"),
            "omitted-secret DATABASE_URL must remain masked: {masked_db}"
        );
        assert_eq!(
            lpm_common::secret_mask::mask_str(&patterns, "explicit-non-secret-cron-token-54321"),
            "explicit-non-secret-cron-token-54321",
            "explicit secret:false key must be exempted from cron dotenv masking"
        );
        if cfg!(windows) {
            assert_eq!(
                lpm_common::secret_mask::mask_str(
                    &patterns,
                    "lowercase-non-secret-cron-token-67890"
                ),
                "lowercase-non-secret-cron-token-67890",
                "explicit secret:false key must match case-insensitively on Windows"
            );
        } else {
            assert_ne!(
                lpm_common::secret_mask::mask_str(
                    &patterns,
                    "lowercase-non-secret-cron-token-67890"
                ),
                "lowercase-non-secret-cron-token-67890",
                "distinct-case secret-like key must remain masked on Unix"
            );
        }
        assert_eq!(
            lpm_common::secret_mask::mask_str(&patterns, "424242"),
            "[hidden:EXPLICIT_PIN]"
        );
    }
}
