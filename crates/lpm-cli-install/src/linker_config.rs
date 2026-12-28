//! Linker mode resolution for the install pipeline.
//!
//! Surfaces — in precedence order — that can override the default:
//!
//! 1. `--linker <isolated|hoisted>` CLI flag (clamped at clap parse time
//!    via `LinkerCli` and supplied by the caller as
//!    `Option<LinkerMode>`). Only the top-level `lpm install` dispatch has
//!    its own flag; internal callers that reuse the install pipeline
//!    (`lpm add`, `lpm upgrade`, `lpm dev`, `lpm migrate`, `lpm deploy`,
//!    `lpm dlx`, `lpm install -g`, `lpm global update`, `lpm doctor --fix`)
//!    pass `None` so the rest of the chain still applies.
//! 2. `LPM_LINKER` env var — process-scoped override, useful for hermetic
//!    CI runs and scripts.
//! 3. `package.json > lpm > linker` — project-scoped value (read inside
//!    the install pipeline because it lives next to the manifest read).
//! 4. `~/.lpm/config.toml > linker` — machine-global default when neither
//!    the invocation nor the repository specifies a linker mode.
//! 5. **Workspace-aware default**: if
//!    [`lpm_workspace::discover_workspace`] resolves to a workspace root
//!    (npm/yarn `workspaces` field OR `pnpm-workspace.yaml`) at the
//!    project dir or any ancestor, return `Isolated` — strict per-package
//!    dep boundaries pay off in monorepos where phantom-dep regressions
//!    are most expensive. Otherwise fall through.
//! 6. Default [`LinkerMode::default`] = `Hoisted` —
//!    single-package projects keep the npm-compat fast path.
//!
//! Unknown values from any non-CLI surface return an error pointing at the
//! offending surface so the install pipeline can surface them as
//! `LpmError::Config` BEFORE any work begins. The CLI flag never reaches
//! this module as a free string — clap rejects bad values at parse time.
//!
//! Living here (not on `main.rs`) keeps the module callable from inside
//! `commands::install` and re-usable from any future install entry point.

use std::path::Path;

use lpm_cli_config::GlobalConfig;
use lpm_linker::LinkerMode;
use lpm_workspace::PackageJson;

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
    /// No explicit override; auto-resolved to `Isolated` because
    /// [`lpm_workspace::discover_workspace`] found a workspace root
    /// (npm/yarn `workspaces` field or `pnpm-workspace.yaml`) at the
    /// project dir or any ancestor.
    WorkspaceAutoDetected,
    /// No explicit override and not a workspace project — fell through
    /// to [`LinkerMode::default`] (Hoisted).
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
            Self::WorkspaceAutoDetected => "workspace auto-detected",
            Self::Default => "default",
        }
    }
}

/// Resolve the FULL linker chain to a single concrete `LinkerMode`.
/// Precedence: `cli_override` > `LPM_LINKER` > `package.json > lpm > linker` >
/// `~/.lpm/config.toml > linker` > workspace detection > default hoisted.
///
/// This is the single source of truth used by both the install pipeline's
/// validation seam (where errors must surface loudly) AND the freshness
/// path (where the resolved mode is folded into the install-hash so a
/// post-install env or config change invalidates the "up to date" cache).
///
/// `project_dir` powers the workspace-detection step: a project sitting under a workspace root
/// auto-resolves to `Isolated` even without an explicit
/// `package.json > lpm > linker` setting. Single-package projects keep
/// the default `Hoisted`. Adding/removing a workspace globs file flips
/// the resolved mode, which feeds into the install-hash and triggers a
/// re-link on the next install — no manual cache bust required.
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
                "invalid `linker` in ~/.lpm/config.toml: expected string (\"isolated\" or \"hoisted\"), got {}",
                value.type_str()
            )
        })?;
        let mode = LinkerMode::parse_str(s)
            .map_err(|e| format!("invalid `linker` in ~/.lpm/config.toml: {e}"))?;
        return Ok((mode, LinkerModeSource::GlobalConfig));
    }
    if workspace_detected {
        return Ok((
            LinkerMode::Isolated,
            LinkerModeSource::WorkspaceAutoDetected,
        ));
    }
    Ok((LinkerMode::default(), LinkerModeSource::Default))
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
    if let Some(val) = cli_override {
        return val;
    }
    if let Some(val) = pkg
        .and_then(|p| p.lpm.as_ref())
        .and_then(|l| l.strict_hoist)
    {
        return val;
    }
    if let Some((_, Some(ws))) =
        crate::workspace_discovery_cache::active_workspace_linker_context(project_dir)
        && let Some(val) = ws.root_package.lpm.as_ref().and_then(|l| l.strict_hoist)
    {
        return val;
    }
    if let Ok(Some((location, root_pkg))) =
        lpm_workspace::find_workspace_location_with_package(project_dir)
        && location.undeclared_project.is_none()
        && !lpm_workspace::is_same_directory(&location.root, project_dir)
        && let Some(val) = root_pkg.lpm.as_ref().and_then(|l| l.strict_hoist)
    {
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

/// Whether `project_dir` is a workspace member whose effective `strict_hoist`
/// differs from its owning workspace root's effective `strict_hoist`.
/// Such members must use their own isolated `<member>/node_modules/.lpm/`
/// instead of sharing `<workspace_root>/node_modules/.lpm/`.
pub fn member_strict_hoist_differs_from_workspace_root(
    project_dir: &Path,
    member_strict_hoist: bool,
    cfg: &GlobalConfig,
) -> bool {
    let ws_root_and_pkg = if let Some((_, Some(ws))) =
        crate::workspace_discovery_cache::active_workspace_linker_context(project_dir)
    {
        Some((ws.root.clone(), ws.root_package.clone()))
    } else if let Ok(Some((location, root_pkg))) =
        lpm_workspace::find_workspace_location_with_package(project_dir)
        && location.undeclared_project.is_none()
        && !lpm_workspace::is_same_directory(&location.root, project_dir)
    {
        Some((location.root, root_pkg))
    } else {
        None
    };
    let Some((ws_root, root_pkg)) = ws_root_and_pkg else {
        return false;
    };
    let root_strict_hoist = resolve_effective_strict_hoist(
        current_strict_hoist_override(),
        Some(&root_pkg),
        cfg,
        &ws_root,
    );
    member_strict_hoist != root_strict_hoist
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

/// Configure `strict_hoist`, mixed-workspace virtual store isolation,
/// local-store reuse trust, and recursive deferred pruning on a prepared
/// [`lpm_linker::v2::LinkPlanV2`].
pub fn configure_link_plan_for_project(
    project_dir: &Path,
    mut plan: lpm_linker::v2::LinkPlanV2,
    allow_trust_existing_local_store: bool,
) -> Result<lpm_linker::v2::LinkPlanV2, lpm_common::LpmError> {
    let cli_override = current_strict_hoist_override();
    let cfg = GlobalConfig::load();
    let strict_hoist = if let Some(val) = cli_override {
        val
    } else {
        let pkg_content = lpm_common::read_text_file_capped(
            &project_dir.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .unwrap_or_default();
        resolve_effective_strict_hoist_from_bytes(None, &pkg_content, &cfg, project_dir)
    };
    if plan.is_shared_workspace_store
        && member_strict_hoist_differs_from_workspace_root(project_dir, strict_hoist, &cfg)
    {
        plan = plan.with_isolated_virtual_store()?;
    }
    if plan.is_shared_workspace_store
        && let Some(coordinator) = crate::commands::install::workspace_materialization::current()
    {
        let shared_index = coordinator.shared_store_index_for(&plan.virtual_store_root);
        plan = plan.with_shared_store_index(shared_index);
    }
    let trust_existing_local_store = allow_trust_existing_local_store
        && should_trust_existing_local_store(
            project_dir,
            &plan.virtual_store_root,
            plan.is_shared_workspace_store,
        );
    Ok(plan
        .with_strict_hoist(strict_hoist)
        .with_trust_existing_local_store(trust_existing_local_store)
        .with_deferred_store_pruning(crate::commands::install::in_recursive_install()))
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
    let importer_dirs: Vec<std::path::PathBuf> = workspace
        .members
        .iter()
        .map(|member| member.path.clone())
        .collect();
    let root_strict_hoist = resolve_effective_strict_hoist_for_project(&workspace.root);
    lpm_linker::v2::reconcile_shared_workspace_virtual_store(
        &workspace.root,
        &importer_dirs,
        root_strict_hoist,
    )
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
        assert_eq!(mode, LinkerMode::Hoisted);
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
        assert_eq!(mode, LinkerMode::Hoisted);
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
    fn single_package_project_defaults_to_hoisted() {
        let _env = ScopedEnv::update([("LPM_LINKER", None)]);
        let pkg_content = r#"{"name":"single","version":"1.0.0"}"#;
        let (_dir, project) = temp_project(pkg_content);
        let pkg = parse_pkg(pkg_content);
        assert_eq!(
            resolve_effective_linker(None, &pkg, &empty_cfg(), &project).unwrap(),
            LinkerMode::Hoisted,
            "no workspaces glob anywhere → fall back to default Hoisted",
        );
    }

    #[test]
    fn npm_yarn_workspaces_field_flips_default_to_isolated() {
        let _env = ScopedEnv::update([("LPM_LINKER", None)]);
        let pkg_content = r#"{
            "name":"monorepo-root",
            "version":"1.0.0",
            "workspaces":["packages/*"]
        }"#;
        let (_dir, project) = temp_project(pkg_content);
        // Materialize a member dir so `discover_workspace` finds at
        // least one resolved workspace member (some implementations
        // require a non-empty member set).
        let member = project.join("packages").join("a");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"@scope/a","version":"0.1.0"}"#,
        )
        .unwrap();
        let pkg = parse_pkg(pkg_content);
        assert_eq!(
            resolve_effective_linker(None, &pkg, &empty_cfg(), &project).unwrap(),
            LinkerMode::Isolated,
            "npm/yarn `workspaces` field at the project root → Isolated",
        );
    }

    #[test]
    fn pnpm_workspace_yaml_flips_default_to_isolated() {
        let _env = ScopedEnv::update([("LPM_LINKER", None)]);
        let pkg_content = r#"{"name":"pnpm-monorepo","version":"1.0.0"}"#;
        let (_dir, project) = temp_project(pkg_content);
        // pnpm-workspace.yaml as the alternate workspace signal.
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
        assert_eq!(
            resolve_effective_linker(None, &pkg, &empty_cfg(), &project).unwrap(),
            LinkerMode::Isolated,
            "pnpm-workspace.yaml at the project root → Isolated",
        );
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
        // Resolve from the MEMBER's perspective — `discover_workspace`
        // walks up to find the root manifest.
        let pkg = parse_pkg(member_pkg);
        assert_eq!(
            resolve_effective_linker(None, &pkg, &empty_cfg(), &member).unwrap(),
            LinkerMode::Isolated,
            "running `lpm install` inside a workspace member must resolve to Isolated",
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
}
