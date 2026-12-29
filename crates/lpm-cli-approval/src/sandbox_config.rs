//! sandbox-config loader.
//!
//! Resolves the [`lpm_sandbox::SandboxOptions`] the install / rebuild
//! pipelines pass through to [`lpm_sandbox::new_for_platform_with_options`].
//! Reads the `[sandbox]` table from two TOML files in precedence
//! order:
//!
//! 1. **Project config**: `<project_dir>/lpm.toml`. Highest
//!    precedence — a project that wants strict containment in every
//!    contributor's environment sets `allow-degraded = false` (or
//!    leaves it absent — the default).
//! 2. **Global config**: `~/.lpm/config.toml`. Per-user opt-in to the
//!    degraded posture on a specific machine (RHEL 9 / Ubuntu 22.04
//!    / Debian 12 / Amazon Linux 2023 boxes that knowingly accept
//!    the trade-off of running without kernel-level outbound network
//!    denial).
//! 3. **Built-in default**: `allow-degraded = false` — the strict
//!    posture, honest about what the kernel can deliver.
//!
//! Per-project values win over per-user values. The
//! `[sandbox] allow-degraded` knob is read by both the
//! `lpm install` / `lpm rebuild` lifecycle-script pipelines and by
//! `lpm doctor` (so the doctor surface reflects the same opt-in
//! that the install will actually use).
//!
//! ## File format
//!
//! ```toml
//! [sandbox]
//! allow-degraded = false   # bool; true falls back to V1 on kernels < 6.7
//! ```
//!
//! The `[sandbox] allow-degraded` opt-in is persistent (not a flag-only
//! escape) — it lives in lpm.toml / ~/.lpm/config.toml so a machine's
//! degraded posture is a property of that machine, not a one-off invocation.
//!
//! ## Why not under `package.json > lpm`?
//!
//! The opt-in is a per-environment (machine / kernel / distro)
//! trade-off, not a publishable package metadata trait. A project
//! whose contributors include both 6.7+ and < 6.7 hosts gets the
//! best of both worlds: contributors on capable kernels get strict
//! containment; contributors on older kernels opt in to degraded.
//! Putting the toggle in `package.json` would force the project to
//! pick one posture for every contributor — exactly the wrong
//! design lever.

use lpm_cli_config::sandbox_config::{
    RawSandboxKeys, SandboxModeKey, env_strict_sandbox_set, read_project_sandbox_keys_from_file,
    read_sandbox_keys_from_file, read_sandbox_keys_from_table, sandbox_mode_key_name,
};
pub use lpm_cli_config::sandbox_config::{
    ResolvedSandboxMode, dependency_builds_may_run_unsandboxed, project_sandbox_may_be_off,
};
use lpm_common::LpmError;
use lpm_sandbox::{SandboxMode, SandboxOptions};
use std::path::Path;

/// Read the sandbox knobs from `<project_dir>/lpm.toml`
/// + `~/.lpm/config.toml` and resolve them to a [`SandboxOptions`].
///
/// Missing files / missing keys fall through to defaults.
///
/// Returns `Err(LpmError::Config)` only if a file exists but is
/// malformed (invalid TOML, non-bool `allow-degraded` value,
/// unknown `mode` string). The error names the offending file
/// path so the user sees which side needs editing.
///
/// rework this loader reports the
/// CONFIG-ONLY view (project lpm.toml + user config.toml). CLI
/// flags (`--strict-sandbox` / `--paranoid` / `--no-sandbox`) and
/// the `LPM_STRICT_SANDBOX` env var sit at HIGHER priority and are
/// applied by [`resolve_sandbox_mode_from_chain`] — call sites
/// that have CLI / env signals should use that wrapper instead of
/// this raw loader.
#[allow(dead_code)]
pub fn load_sandbox_options(project_dir: &Path) -> Result<SandboxOptions, LpmError> {
    let (options, _) = load_sandbox_options_with_mode(project_dir)?;
    Ok(options)
}

fn workspace_root_respects_home_boundary(workspace_root: &Path) -> bool {
    let Some(home) = dirs::home_dir() else {
        return true;
    };
    let home_canon = home.canonicalize().unwrap_or(home);
    let root_canon = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    !home_canon.starts_with(&root_canon)
}

fn read_effective_project_sandbox_keys(project_dir: &Path) -> Result<RawSandboxKeys, LpmError> {
    let project_path = project_dir.join("lpm.toml");
    let mut project = read_project_sandbox_keys_from_file(&project_path)?;
    if let Ok(Some(ws_root)) = lpm_workspace::find_workspace_root(project_dir)
        && !lpm_workspace::is_same_directory(&ws_root, project_dir)
        && workspace_root_respects_home_boundary(&ws_root)
        && lpm_workspace::workspace_declares_member(&ws_root, project_dir).unwrap_or(false)
    {
        if project.mode.is_some() || project.allow_degraded.is_some() {
            lpm_cli_config::project_config::warn_deprecated_member_lpm_toml(
                &project_path,
                &ws_root,
            );
        }
        let workspace = read_project_sandbox_keys_from_file(&ws_root.join("lpm.toml"))?;
        project.mode = project.mode.or(workspace.mode);
        project.allow_degraded = project.allow_degraded.or(workspace.allow_degraded);
    }
    Ok(project)
}

/// Same as [`load_sandbox_options`] but also returns the resolved
/// user-facing sandbox mode (`default` / `strict` / `none`) for
/// callers that need to short-circuit to `SandboxMode::Disabled`
/// when the mode is `None`.
pub fn load_sandbox_options_with_mode(
    project_dir: &Path,
) -> Result<(SandboxOptions, ResolvedSandboxMode), LpmError> {
    let project = read_effective_project_sandbox_keys(project_dir)?;

    let global_path = lpm_common::LpmRoot::from_env()?.root().join("config.toml");
    let global = read_sandbox_keys_from_file(&global_path)?;
    let effective_floor = crate::security_approval::load_effective_authorized_posture()?;

    Ok(merge_with_floor(project, global, &effective_floor))
}

/// resolve the FULL precedence chain into a
/// concrete sandbox mode. Highest priority first:
///
/// 1. CLI flag (`no_sandbox_flag` / `strict_sandbox_flag`). Caller
///    passes the parsed boolean from clap. Conflicting flags
///    (`--no-sandbox` + `--strict-sandbox`) are clap-rejected at
///    arg parse so this resolver never sees both true.
/// 2. `LPM_STRICT_SANDBOX=1` env var (CI / one-shot).
/// 3. `./lpm.toml > [sandbox] mode` (project, committed to git).
/// 4. `~/.lpm/config.toml > [sandbox] mode` (user, not committed).
/// 5. Default: [`ResolvedSandboxMode::Default`].
///
/// Returns the resolved mode + a [`SandboxOptions`] with
/// `deny_outbound_network` aligned to the resolved mode. Callers
/// then pick `SandboxMode::Enforce` (for Default + Strict) or
/// `SandboxMode::Disabled` (for None) at the constructor call
/// site.
pub fn resolve_sandbox_mode_from_chain(
    project_dir: &Path,
    no_sandbox_flag: bool,
    strict_sandbox_flag: bool,
    json_output: bool,
) -> Result<(SandboxOptions, ResolvedSandboxMode), LpmError> {
    let global_config = lpm_cli_config::GlobalConfig::load_checked()?;
    resolve_sandbox_mode_from_chain_with_global(
        project_dir,
        no_sandbox_flag,
        strict_sandbox_flag,
        json_output,
        &global_config,
    )
}

pub fn resolve_sandbox_mode_from_chain_with_global(
    project_dir: &Path,
    no_sandbox_flag: bool,
    strict_sandbox_flag: bool,
    json_output: bool,
    global_config: &lpm_cli_config::GlobalConfig,
) -> Result<(SandboxOptions, ResolvedSandboxMode), LpmError> {
    resolve_chain(
        project_dir,
        no_sandbox_flag,
        strict_sandbox_flag,
        json_output,
        global_config,
        &mut Unapproved::Stop,
    )
}

/// The approvals a run with these flags would stop for, in the order it
/// asks for them. Nothing is asked and nothing is recorded.
pub fn sandbox_approvals_a_run_needs(
    project_dir: &Path,
    no_sandbox_flag: bool,
    strict_sandbox_flag: bool,
    json_output: bool,
    global_config: &lpm_cli_config::GlobalConfig,
) -> Result<Vec<lpm_common::SecurityApprovalRequiredErrorContext>, LpmError> {
    let mut needed = Vec::new();
    resolve_chain(
        project_dir,
        no_sandbox_flag,
        strict_sandbox_flag,
        json_output,
        global_config,
        &mut Unapproved::Note(&mut needed),
    )?;
    let mut distinct: Vec<lpm_common::SecurityApprovalRequiredErrorContext> = Vec::new();
    for need in needed {
        if !distinct.contains(&need) {
            distinct.push(need);
        }
    }
    Ok(distinct)
}

/// What a resolution does about a weakening this machine hasn't approved.
enum Unapproved<'a> {
    /// A run asks for the approval and stops without it.
    Stop,
    /// A preview notes what the run will stop for, and resolves on as that
    /// run does once it is approved.
    Note(&'a mut Vec<lpm_common::SecurityApprovalRequiredErrorContext>),
}

impl Unapproved<'_> {
    /// A weakening an unlock of the project settles.
    fn project_unlock(
        &mut self,
        scope: crate::security_approval::ApprovalScope,
        project_dir: &Path,
        json_output: bool,
        source: crate::security_approval::ApprovalSource,
        message: &str,
    ) -> Result<(), LpmError> {
        match self {
            Self::Stop => crate::security_approval::ensure_project_unlock(
                scope,
                project_dir,
                json_output,
                source,
                message,
                None,
                &[],
            ),
            Self::Note(needed) => {
                needed.extend(crate::security_approval::project_unlock_a_run_needs(
                    scope,
                    project_dir,
                )?);
                Ok(())
            }
        }
    }

    /// A weakening the user's own saved settings hold, which only changing
    /// them through the command `refusal` names settles.
    fn saved_setting(&mut self, refusal: LpmError) -> Result<(), LpmError> {
        match (self, refusal) {
            (Self::Note(needed), LpmError::SecurityApprovalRequired(need)) => {
                needed.push(*need);
                Ok(())
            }
            (_, refusal) => Err(refusal),
        }
    }
}

fn sandbox_mode_key_from_resolved(mode: ResolvedSandboxMode) -> SandboxModeKey {
    match mode {
        ResolvedSandboxMode::Default => SandboxModeKey::Default,
        ResolvedSandboxMode::Strict => SandboxModeKey::Strict,
        ResolvedSandboxMode::None => SandboxModeKey::None,
    }
}

fn sandbox_approval_scope_for_mode(
    mode: SandboxModeKey,
) -> crate::security_approval::ApprovalScope {
    match mode {
        SandboxModeKey::None => crate::security_approval::ApprovalScope::SandboxNone,
        SandboxModeKey::Default | SandboxModeKey::Strict => {
            crate::security_approval::ApprovalScope::SandboxDefault
        }
    }
}

fn managed_sandbox_denied(
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
    control: &str,
    enforced: &str,
    requested: &str,
    source: &str,
) -> LpmError {
    let policy_path = effective
        .managed_policy
        .as_ref()
        .map_or("managed-policy", |policy| policy.path.as_str());
    crate::security_approval::managed_policy_denied_error(
        policy_path,
        control,
        enforced,
        requested,
        format!(
            "managed security policy `{policy_path}` keeps `{control}` at `{enforced}`; `{requested}` from {source} cannot weaken it."
        ),
        Some(source.to_string()),
    )
}

fn resolve_chain(
    project_dir: &Path,
    no_sandbox_flag: bool,
    strict_sandbox_flag: bool,
    json_output: bool,
    global_config: &lpm_cli_config::GlobalConfig,
    unapproved: &mut Unapproved<'_>,
) -> Result<(SandboxOptions, ResolvedSandboxMode), LpmError> {
    use crate::security_approval::{AuthorityDecision, AuthorityFloors, SandboxAllowDegraded};

    let mut project = read_effective_project_sandbox_keys(project_dir)?;
    let global = read_sandbox_keys_from_table(global_config.table(), "~/.lpm/config.toml")?;
    let effective = crate::security_approval::load_effective_authorized_posture()?;
    if let Some(policy) = effective.managed_policy.as_ref() {
        crate::security_approval::emit_managed_policy_warnings_once(policy, json_output);
    }
    let force_security_floor = crate::security_floor::force_security_floor_enabled(global_config);

    let managed_mode = effective
        .managed_floors
        .sandbox_mode
        .map(sandbox_mode_key_from_resolved);
    let approved_mode = sandbox_mode_key_from_resolved(effective.approved_posture.sandbox_mode());
    let managed_allow_degraded = effective
        .managed_floors
        .sandbox_allow_degraded
        .map(SandboxAllowDegraded);
    let approved_allow_degraded =
        SandboxAllowDegraded(effective.approved_posture.sandbox_allow_degraded());

    let mode_floors = if force_security_floor {
        AuthorityFloors::with_explicit_floors(managed_mode, approved_mode)
    } else {
        AuthorityFloors::new(managed_mode, approved_mode, global.mode)
    };
    let allow_degraded_floors = if force_security_floor {
        AuthorityFloors::with_explicit_floors(managed_allow_degraded, approved_allow_degraded)
    } else {
        AuthorityFloors::new(
            managed_allow_degraded,
            approved_allow_degraded,
            global.allow_degraded.map(SandboxAllowDegraded),
        )
    };

    let cli_unlock_authorized = if no_sandbox_flag {
        match mode_floors.evaluate(Some(SandboxModeKey::None)) {
            AuthorityDecision::Allow(_) => false,
            AuthorityDecision::ManagedDenied { enforced, .. } => {
                return Err(managed_sandbox_denied(
                    &effective,
                    "sandbox.mode",
                    sandbox_mode_key_name(enforced),
                    "none",
                    "--no-sandbox",
                ));
            }
            AuthorityDecision::NeedsUserApproval { .. } => {
                unapproved.project_unlock(
                    crate::security_approval::ApprovalScope::SandboxNone,
                    project_dir,
                    json_output,
                    crate::security_approval::ApprovalSource::CliFlag,
                    "This install request disables the sandbox for this project.",
                )?;
                true
            }
        }
    } else {
        false
    };

    let project_mode_unlock_authorized = if let Some(mode) = project.mode {
        match mode_floors.evaluate(Some(mode)) {
            AuthorityDecision::Allow(_) => false,
            AuthorityDecision::ManagedDenied { enforced, .. } => {
                return Err(managed_sandbox_denied(
                    &effective,
                    "sandbox.mode",
                    sandbox_mode_key_name(enforced),
                    sandbox_mode_key_name(mode),
                    "lpm.toml",
                ));
            }
            AuthorityDecision::NeedsUserApproval { .. } => {
                unapproved.project_unlock(
                    sandbox_approval_scope_for_mode(mode),
                    project_dir,
                    json_output,
                    crate::security_approval::ApprovalSource::ProjectConfig,
                    "lpm.toml requests a weaker sandbox mode than this machine has approved.",
                )?;
                true
            }
        }
    } else {
        false
    };

    if let Some(mode) = global.mode {
        if let Some(managed) = managed_mode
            && mode.loosens(managed)
        {
            return Err(managed_sandbox_denied(
                &effective,
                "sandbox.mode",
                sandbox_mode_key_name(managed),
                sandbox_mode_key_name(mode),
                "~/.lpm/config.toml",
            ));
        }
        if mode.loosens(approved_mode) {
            unapproved.saved_setting(crate::security_approval::approval_required_error(
                "the persisted global sandbox mode is weaker than this machine has approved",
                vec![sandbox_approval_scope_for_mode(mode).as_str().to_string()],
                None,
                Some(format!(
                    "lpm config sandbox --set {}",
                    sandbox_mode_key_name(mode)
                )),
            ))?;
        }
    }
    if global.allow_degraded == Some(true) {
        if managed_allow_degraded == Some(SandboxAllowDegraded(false)) {
            return Err(managed_sandbox_denied(
                &effective,
                "sandbox.allow-degraded",
                "false",
                "true",
                "~/.lpm/config.toml",
            ));
        }
        if !approved_allow_degraded.0 {
            unapproved.saved_setting(crate::security_approval::approval_required_error(
                "the persisted global sandbox.allow-degraded value is weaker than this machine has approved",
                vec![
                    crate::security_approval::ApprovalScope::SandboxAllowDegraded
                        .as_str()
                        .to_string(),
                ],
                None,
                Some("lpm config sandbox --set default".to_string()),
            ))?;
        }
    }

    let project_allow_degraded_unlock_authorized = if project.allow_degraded == Some(true) {
        match allow_degraded_floors.evaluate(Some(SandboxAllowDegraded(true))) {
            AuthorityDecision::Allow(_) => false,
            AuthorityDecision::ManagedDenied { .. } => {
                return Err(managed_sandbox_denied(
                    &effective,
                    "sandbox.allow-degraded",
                    "false",
                    "true",
                    "lpm.toml",
                ));
            }
            AuthorityDecision::NeedsUserApproval { .. } => {
                unapproved.project_unlock(
                    crate::security_approval::ApprovalScope::SandboxAllowDegraded,
                    project_dir,
                    json_output,
                    crate::security_approval::ApprovalSource::ProjectConfig,
                    "lpm.toml enables sandbox.allow-degraded beyond this machine's approved posture.",
                )?;
                true
            }
        }
    } else {
        false
    };

    let mut effective_no_sandbox_flag = no_sandbox_flag;
    if force_security_floor {
        let floor_mode = global.mode.unwrap_or(SandboxModeKey::Default);
        let floor_allow_degraded = global.allow_degraded.unwrap_or(false);

        if effective_no_sandbox_flag
            && !matches!(floor_mode, SandboxModeKey::None)
            && !cli_unlock_authorized
        {
            crate::security_floor::record_suppression(
                crate::security_floor::SuppressionRecord::new(
                    crate::security_floor::GuardedControl::SandboxMode,
                    crate::security_floor::SuppressionSource::Cli,
                    "none",
                    sandbox_mode_key_name(floor_mode),
                ),
                json_output,
            );
            effective_no_sandbox_flag = false;
        }

        if let Some(mode) = project.mode
            && mode.loosens(floor_mode)
            && !project_mode_unlock_authorized
        {
            crate::security_floor::record_suppression(
                crate::security_floor::SuppressionRecord::new(
                    crate::security_floor::GuardedControl::SandboxMode,
                    crate::security_floor::SuppressionSource::Project,
                    sandbox_mode_key_name(mode),
                    sandbox_mode_key_name(floor_mode),
                ),
                json_output,
            );
            project.mode = None;
        }

        if project.allow_degraded == Some(true)
            && !floor_allow_degraded
            && !project_allow_degraded_unlock_authorized
        {
            crate::security_floor::record_suppression(
                crate::security_floor::SuppressionRecord::new(
                    crate::security_floor::GuardedControl::SandboxAllowDegraded,
                    crate::security_floor::SuppressionSource::Project,
                    "true",
                    "false",
                ),
                json_output,
            );
            project.allow_degraded = None;
        }
    }

    if effective_no_sandbox_flag {
        return Ok((SandboxOptions::default(), ResolvedSandboxMode::None));
    }

    let floor_mode = if project_mode_unlock_authorized {
        managed_mode.unwrap_or(SandboxModeKey::None)
    } else {
        mode_floors.effective_floor()
    };
    let floor_allow_degraded = if project_allow_degraded_unlock_authorized {
        managed_allow_degraded.is_none_or(|m| m.0)
    } else {
        allow_degraded_floors.effective_floor().0
    };

    let (mut options, mut resolved) = merge_with_bounds(
        project,
        global,
        floor_mode,
        floor_allow_degraded,
        managed_allow_degraded.map(|m| m.0),
    );
    if strict_sandbox_flag || env_strict_sandbox_set() {
        options.deny_outbound_network = true;
        resolved = ResolvedSandboxMode::Strict;
    }
    Ok((options, resolved))
}

/// Display-oriented merge of project and global `[sandbox]` tables clamped to
/// the active managed and approved posture floor (used by `lpm config list`).
/// Interactive/unlock enforcement uses [`resolve_sandbox_mode_from_chain`] or
/// [`resolve_sandbox_mode_from_chain_with_global`].
pub fn load_sandbox_options_from_tables(
    project: &toml::map::Map<String, toml::Value>,
    global: &lpm_cli_config::GlobalConfig,
    project_source: &str,
    global_source: &str,
) -> Result<(SandboxOptions, ResolvedSandboxMode), LpmError> {
    load_sandbox_options_from_tables_with_workspace(
        project,
        None,
        global,
        project_source,
        project_source,
        global_source,
    )
}

pub fn load_sandbox_options_from_tables_with_workspace(
    project: &toml::map::Map<String, toml::Value>,
    workspace: Option<&toml::map::Map<String, toml::Value>>,
    global: &lpm_cli_config::GlobalConfig,
    project_source: &str,
    workspace_source: &str,
    global_source: &str,
) -> Result<(SandboxOptions, ResolvedSandboxMode), LpmError> {
    let mut effective_project = read_sandbox_keys_from_table(project, project_source)?;
    if let Some(workspace_table) = workspace {
        let ws_keys = read_sandbox_keys_from_table(workspace_table, workspace_source)?;
        effective_project.mode = effective_project.mode.or(ws_keys.mode);
        effective_project.allow_degraded =
            effective_project.allow_degraded.or(ws_keys.allow_degraded);
    }
    let global_keys = read_sandbox_keys_from_table(global.table(), global_source)?;
    let effective_floor = crate::security_approval::load_effective_authorized_posture()?;
    Ok(merge_with_floor(
        effective_project,
        global_keys,
        &effective_floor,
    ))
}

fn merge_with_floor(
    project: RawSandboxKeys,
    global: RawSandboxKeys,
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
) -> (SandboxOptions, ResolvedSandboxMode) {
    use crate::security_approval::MonotonicControl as _;

    let managed_mode = effective
        .managed_floors
        .sandbox_mode
        .map(sandbox_mode_key_from_resolved);
    let approved_mode = sandbox_mode_key_from_resolved(effective.approved_posture.sandbox_mode());
    let floor_mode = managed_mode.map_or(approved_mode, |m| m.stricter(approved_mode));
    let managed_allow_degraded = effective.managed_floors.sandbox_allow_degraded;
    let floor_allow_degraded = managed_allow_degraded.unwrap_or(true)
        && effective.approved_posture.sandbox_allow_degraded();

    merge_with_bounds(
        project,
        global,
        floor_mode,
        floor_allow_degraded,
        managed_allow_degraded,
    )
}

fn merge_with_bounds(
    project: RawSandboxKeys,
    global: RawSandboxKeys,
    floor_mode: SandboxModeKey,
    floor_allow_degraded: bool,
    managed_allow_degraded: Option<bool>,
) -> (SandboxOptions, ResolvedSandboxMode) {
    use crate::security_approval::MonotonicControl as _;

    let requested_mode = project.mode.or(global.mode);
    let mode = match requested_mode {
        Some(requested) => floor_mode.stricter(requested),
        None => floor_mode.stricter(SandboxModeKey::builtin_default()),
    };
    let deny_outbound_network = matches!(mode, SandboxModeKey::Strict);
    let resolved = match mode {
        SandboxModeKey::Default => ResolvedSandboxMode::Default,
        SandboxModeKey::Strict => ResolvedSandboxMode::Strict,
        SandboxModeKey::None => ResolvedSandboxMode::None,
    };
    let allow_degraded = match project.allow_degraded.or(global.allow_degraded) {
        Some(requested) => {
            requested && floor_allow_degraded && managed_allow_degraded != Some(false)
        }
        None => false,
    };
    let options = SandboxOptions {
        allow_degraded,
        deny_outbound_network,
        build_cache_isolation: false,
        #[cfg(target_os = "linux")]
        virtualize_self_process_group: false,
        #[cfg(target_os = "macos")]
        apple_developer_dir: None,
        #[cfg(target_os = "macos")]
        apple_build_tools: false,
    };
    (options, resolved)
}

pub fn decide_runtime_sandbox_mode(
    no_sandbox_flag: bool,
    sandbox_log_flag: bool,
    resolved: ResolvedSandboxMode,
) -> (SandboxMode, bool) {
    if no_sandbox_flag {
        // CLI `--no-sandbox` is the per-command escape hatch.
        // Single-flag drop of containment AND env scrubbing — the
        //
        return (SandboxMode::Disabled, false);
    }
    if sandbox_log_flag {
        // Diagnostic-only override on the CLI. The clap layer
        // rejects `--sandbox-log` paired with `--no-sandbox`, so
        // this branch never co-occurs with the prior one.
        return (SandboxMode::LogOnly, true);
    }
    if matches!(resolved, ResolvedSandboxMode::None) {
        // Persistent `[sandbox] mode = "none"` — the wizard's
        // off-mode shape. Same runtime behaviour as the CLI
        // `--no-sandbox` escape so the contract is symmetric.
        return (SandboxMode::Disabled, false);
    }
    // Default / Strict: containment is on. Strict's deny-outbound-
    // network bit is carried separately on `SandboxOptions`.
    (SandboxMode::Enforce, true)
}

/// The per-install stderr banner that announces strict mode is in
/// effect, or `None` when no banner is needed. Returned as a static
/// string so the install pipeline only has the decision to make,
/// not the prose to template.
///
/// caught that the previous version only
/// fired this banner when `--strict-sandbox` / `--paranoid` arrived
/// on the CLI — config-set (`[sandbox] mode = "strict"`) and env-set
/// (`LPM_STRICT_SANDBOX=1`) users got the kernel-level network
/// denial silently. The DX-doc walkthroughs / / all show
/// the same banner regardless of source, so the gating must be on
/// the resolved mode, not on which tier supplied it.
///
/// The banner must also gate on the final [`SandboxMode`], not just the resolved
/// tier. `--sandbox-log` (macOS Seatbelt diagnostic) wins over
/// resolved Strict in [`decide_runtime_sandbox_mode`] and produces
/// [`SandboxMode::LogOnly`] — observed-but-not-enforced. Emitting
/// "outbound network will be denied" alongside the existing
/// "logged but NOT enforced" sandbox-log banner is a lie about
/// the runtime contract. Under LogOnly the rules are loaded but
/// not enforced, so the strict banner must suppress itself.
/// Similarly under [`SandboxMode::Disabled`] — containment is off,
/// so claiming any enforcement is wrong (the disabled-sandbox
/// banner at the env-scrub site already covers that case).
///
/// Wording is intentionally neutral (no `--strict-sandbox` prefix)
/// because the banner runs the same for config / env / CLI sources;
/// claiming a source the install can't actually attribute would be
/// misleading. The provenance
/// ("which tier set strict") belongs on `lpm doctor`, which DOES
/// have the resolver result available and a stable surface for it.
pub fn strict_banner_for_runtime(
    sandbox_mode: SandboxMode,
    resolved: ResolvedSandboxMode,
) -> Option<&'static str> {
    // Truthfulness gate: only announce "will be denied" when the
    // runtime is actually going to enforce. LogOnly / Disabled
    // produce contradictory UX without this.
    if !matches!(sandbox_mode, SandboxMode::Enforce) {
        return None;
    }
    match resolved {
        ResolvedSandboxMode::Strict => Some(
            "strict-sandbox: outbound network will be denied for every lifecycle script in \
             this run (filesystem + env containment also active).",
        ),
        ResolvedSandboxMode::Default | ResolvedSandboxMode::None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    struct Env {
        _tmp: TempDir,
        project: std::path::PathBuf,
    }

    struct ScopedHomeDir {
        dir: TempDir,
        _env: lpm_cli_test_support::test_env::ScopedEnv,
    }

    impl ScopedHomeDir {
        fn path(&self) -> &Path {
            self.dir.path()
        }
    }

    fn fixture(lpm_toml_body: Option<&str>) -> Env {
        let tmp = tempfile::tempdir().expect("tempdir");
        let project = tmp.path().to_path_buf();
        if let Some(body) = lpm_toml_body {
            fs::write(project.join("lpm.toml"), body).expect("write lpm.toml");
        }
        Env { _tmp: tmp, project }
    }

    fn scoped_home_dir() -> ScopedHomeDir {
        let dir = tempfile::tempdir().expect("tempdir");
        // `HOME` alone doesn't move the LPM root on Windows, where it comes
        // from the shell's profile folder, so `LPM_HOME` names it too.
        let env = lpm_cli_test_support::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").into_os_string()),
            (
                "LPM_SECURITY_DIR",
                dir.path().join(".lpm").join("security").into_os_string(),
            ),
            (
                "LPM_SECURITY_POLICY_PATH",
                dir.path().join("no-managed-policy.toml").into_os_string(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
        ]);
        ScopedHomeDir { dir, _env: env }
    }

    fn write_global_config(home: &Path, body: &str) {
        let path = home.join(".lpm").join("config.toml");
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create .lpm");
        }
        fs::write(path, body).expect("write config.toml");
    }

    fn write_authorized_sandbox_mode(mode: ResolvedSandboxMode) {
        let posture = crate::security_approval::AuthorizedPosture {
            sandbox_mode: mode.as_str().to_string(),
            ..crate::security_approval::AuthorizedPosture::default()
        };
        crate::security_approval::persist_authorized_posture(&posture).unwrap();
    }

    /// Convenience: read the project-side only (ignore the global
    /// `~/.lpm/config.toml`). The full chain is exercised separately
    /// via `load_sandbox_options` against a controlled HOME.
    fn read_project_only(env: &Env) -> Result<RawSandboxKeys, LpmError> {
        read_project_sandbox_keys_from_file(&env.project.join("lpm.toml"))
    }

    #[test]
    fn missing_lpm_toml_yields_default_options() {
        let env = fixture(None);
        let r = read_project_only(&env).unwrap();
        assert_eq!(r, RawSandboxKeys::default());
    }

    #[test]
    fn lpm_toml_without_sandbox_section_yields_default() {
        let env = fixture(Some(r#"save-prefix = "^""#));
        let r = read_project_only(&env).unwrap();
        assert_eq!(r, RawSandboxKeys::default());
    }

    #[test]
    fn lpm_toml_with_sandbox_section_but_no_allow_degraded_yields_default() {
        let env = fixture(Some(
            r#"
[sandbox]
"#,
        ));
        let r = read_project_only(&env).unwrap();
        assert_eq!(r, RawSandboxKeys::default());
    }

    #[test]
    fn lpm_toml_native_bool_true_sets_allow_degraded() {
        let env = fixture(Some(
            r#"
[sandbox]
allow-degraded = true
"#,
        ));
        let r = read_project_only(&env).unwrap();
        assert_eq!(r.allow_degraded, Some(true));
    }

    #[test]
    fn lpm_toml_native_bool_false_sets_allow_degraded() {
        let env = fixture(Some(
            r#"
[sandbox]
allow-degraded = false
"#,
        ));
        let r = read_project_only(&env).unwrap();
        assert_eq!(r.allow_degraded, Some(false));
    }

    #[test]
    fn lpm_toml_string_aliases_coerce_to_bool() {
        for (raw, expected) in &[
            (r#""true""#, true),
            (r#""1""#, true),
            (r#""yes""#, true),
            (r#""false""#, false),
            (r#""0""#, false),
            (r#""no""#, false),
        ] {
            let body = format!(
                r#"
[sandbox]
allow-degraded = {raw}
"#,
            );
            let env = fixture(Some(&body));
            let r = read_project_only(&env).unwrap();
            assert_eq!(
                r.allow_degraded,
                Some(*expected),
                "string alias {raw} must coerce to {expected}",
            );
        }
    }

    #[test]
    fn lpm_toml_invalid_value_errors_with_actionable_message() {
        let env = fixture(Some(
            r#"
[sandbox]
allow-degraded = "maybe"
"#,
        ));
        match read_project_only(&env) {
            Err(LpmError::Config(msg)) => {
                assert!(msg.contains("allow-degraded"));
                assert!(msg.contains("boolean"));
            }
            other => panic!("expected Config error, got {other:?}"),
        }
    }

    #[test]
    fn lpm_toml_non_table_sandbox_errors() {
        let env = fixture(Some(r#"sandbox = "not-a-table""#));
        match read_project_only(&env) {
            Err(LpmError::Config(msg)) => {
                assert!(msg.contains("`[sandbox]`"));
                assert!(msg.contains("table"));
            }
            other => panic!("expected Config error, got {other:?}"),
        }
    }

    #[test]
    fn lpm_toml_malformed_toml_errors_with_filepath() {
        let env = fixture(Some(r#"[sandbox INVALID"#));
        match read_project_only(&env) {
            Err(LpmError::Config(msg)) => {
                assert!(msg.contains("parse"));
                assert!(msg.contains("lpm.toml"), "must name the source file: {msg}");
            }
            other => panic!("expected Config error, got {other:?}"),
        }
    }

    // ── merge_with_bounds() ──

    #[test]
    fn merge_default_is_default_when_both_tiers_absent() {
        let (options, mode) = merge_with_bounds(
            RawSandboxKeys::default(),
            RawSandboxKeys::default(),
            SandboxModeKey::Default,
            false,
            None,
        );
        assert!(!options.allow_degraded);
        assert!(!options.deny_outbound_network);
        assert_eq!(mode, ResolvedSandboxMode::Default);
    }

    #[test]
    fn merge_global_supplies_allow_degraded_when_project_silent() {
        let global = RawSandboxKeys {
            allow_degraded: Some(true),
            mode: None,
        };
        let (options, mode) = merge_with_bounds(
            RawSandboxKeys::default(),
            global,
            SandboxModeKey::Default,
            true,
            None,
        );
        assert!(options.allow_degraded);
        assert_eq!(mode, ResolvedSandboxMode::Default);
    }

    #[test]
    fn merge_project_allow_degraded_wins_over_global() {
        let project = RawSandboxKeys {
            allow_degraded: Some(false),
            mode: None,
        };
        let global = RawSandboxKeys {
            allow_degraded: Some(true),
            mode: None,
        };
        let (options, _) = merge_with_bounds(project, global, SandboxModeKey::Default, true, None);
        assert!(
            !options.allow_degraded,
            "project allow-degraded=false MUST override global allow-degraded=true",
        );
    }

    #[test]
    fn merge_project_allow_degraded_opt_in_wins_over_global() {
        let project = RawSandboxKeys {
            allow_degraded: Some(true),
            mode: None,
        };
        let global = RawSandboxKeys {
            allow_degraded: Some(false),
            mode: None,
        };
        let (options, _) = merge_with_bounds(project, global, SandboxModeKey::Default, true, None);
        assert!(
            options.allow_degraded,
            "project allow-degraded=true MUST override global allow-degraded=false when allowed by floor",
        );
    }

    #[test]
    fn merge_project_mode_strict_sets_deny_outbound_network() {
        let project = RawSandboxKeys {
            allow_degraded: None,
            mode: Some(SandboxModeKey::Strict),
        };
        let (options, mode) = merge_with_bounds(
            project,
            RawSandboxKeys::default(),
            SandboxModeKey::Default,
            false,
            None,
        );
        assert!(options.deny_outbound_network);
        assert_eq!(mode, ResolvedSandboxMode::Strict);
    }

    #[test]
    fn merge_project_mode_none_propagates_to_resolved() {
        let project = RawSandboxKeys {
            allow_degraded: None,
            mode: Some(SandboxModeKey::None),
        };
        let (options, mode) = merge_with_bounds(
            project,
            RawSandboxKeys::default(),
            SandboxModeKey::None,
            false,
            None,
        );
        assert!(!options.deny_outbound_network);
        assert_eq!(mode, ResolvedSandboxMode::None);
    }

    #[test]
    fn merge_project_mode_wins_over_global_mode() {
        let project = RawSandboxKeys {
            allow_degraded: None,
            mode: Some(SandboxModeKey::Default),
        };
        let global = RawSandboxKeys {
            allow_degraded: None,
            mode: Some(SandboxModeKey::Strict),
        };
        let (options, mode) = merge_with_bounds(project, global, SandboxModeKey::None, false, None);
        assert!(!options.deny_outbound_network);
        assert_eq!(mode, ResolvedSandboxMode::Default);
    }

    #[test]
    fn merge_global_mode_supplies_when_project_silent() {
        let global = RawSandboxKeys {
            allow_degraded: None,
            mode: Some(SandboxModeKey::Strict),
        };
        let (options, mode) = merge_with_bounds(
            RawSandboxKeys::default(),
            global,
            SandboxModeKey::Default,
            false,
            None,
        );
        assert!(options.deny_outbound_network);
        assert_eq!(mode, ResolvedSandboxMode::Strict);
    }

    #[test]
    fn unset_sandbox_mode_stays_default_when_approved_floor_is_none() {
        let env = fixture(None);
        let _home = scoped_home_dir();
        write_authorized_sandbox_mode(ResolvedSandboxMode::None);

        let (options, resolved) =
            resolve_sandbox_mode_from_chain(&env.project, false, false, true).unwrap();
        assert_eq!(resolved, ResolvedSandboxMode::Default);
        assert!(!options.deny_outbound_network);

        let (_, display_mode) = load_sandbox_options_with_mode(&env.project).unwrap();
        assert_eq!(display_mode, ResolvedSandboxMode::Default);
    }

    #[test]
    fn unset_allow_degraded_stays_false_when_approved_floor_allows_it() {
        let env = fixture(None);
        let _home = scoped_home_dir();
        let posture = crate::security_approval::AuthorizedPosture {
            sandbox_allow_degraded: true,
            ..crate::security_approval::AuthorizedPosture::default()
        };
        crate::security_approval::persist_authorized_posture(&posture).unwrap();

        let (options, _) =
            resolve_sandbox_mode_from_chain(&env.project, false, false, true).unwrap();
        assert!(!options.allow_degraded);

        let (display_options, _) = load_sandbox_options_with_mode(&env.project).unwrap();
        assert!(!display_options.allow_degraded);
    }

    #[test]
    fn load_sandbox_options_with_mode_clamps_unapproved_project_allow_degraded_to_floor() {
        let env = fixture(Some("[sandbox]\nallow-degraded = true\n"));
        let _home = scoped_home_dir();
        write_authorized_sandbox_mode(ResolvedSandboxMode::Default);

        let (display_options, _) = load_sandbox_options_with_mode(&env.project).unwrap();
        assert!(!display_options.allow_degraded);
    }

    // ── SandboxModeKey::parse ──

    #[test]
    fn parse_sandbox_mode_key_accepts_known_values() {
        assert_eq!(
            SandboxModeKey::parse("default"),
            Some(SandboxModeKey::Default)
        );
        assert_eq!(
            SandboxModeKey::parse("strict"),
            Some(SandboxModeKey::Strict)
        );
        assert_eq!(SandboxModeKey::parse("none"), Some(SandboxModeKey::None));
    }

    #[test]
    fn parse_sandbox_mode_key_rejects_unknown() {
        assert_eq!(SandboxModeKey::parse("paranoid"), None);
        assert_eq!(SandboxModeKey::parse(""), None);
        assert_eq!(SandboxModeKey::parse("Default"), None); // case-sensitive
    }

    // ── decide_runtime_sandbox_mode  ──
    //
    // caught a real bug: the previous version
    // of `rebuild::run_under_store_lock` computed `SandboxMode` from
    // the CLI `no_sandbox` flag alone and discarded the resolved
    // mode, so persistent `[sandbox] mode = "none"` from the wizard
    // / config files silently fell back to the enforced default.
    // These tests pin the contract a future regression would break.

    #[test]
    fn decide_runtime_no_flags_default_mode_yields_enforce_with_scrub() {
        // The 90% case: user hasn't touched any sandbox knob, install
        // runs under filesystem-write containment + env scrubbing.
        let (mode, scrub) = decide_runtime_sandbox_mode(false, false, ResolvedSandboxMode::Default);
        assert_eq!(mode, SandboxMode::Enforce);
        assert!(scrub, "env scrubbing on under the default posture");
    }

    #[test]
    fn decide_runtime_no_flags_strict_mode_yields_enforce_with_scrub() {
        // Strict is distinguished at the SandboxOptions layer (the
        // `deny_outbound_network` bit), not at `SandboxMode`. The
        // runtime mode is the same Enforce as default; only the
        // ruleset narrows.
        let (mode, scrub) = decide_runtime_sandbox_mode(false, false, ResolvedSandboxMode::Strict);
        assert_eq!(mode, SandboxMode::Enforce);
        assert!(scrub, "env scrubbing on under strict posture");
    }

    #[test]
    fn decide_runtime_no_flags_config_none_yields_disabled_no_scrub() {
        // The bug `[sandbox] mode = "none"` from
        // config / the wizard MUST produce a fully-disabled runtime,
        // not silently fall back to Enforce. Symmetric with the CLI
        // `--no-sandbox` escape — same on-disk shape persisted via
        // `lpm config sandbox --set none`.
        let (mode, scrub) = decide_runtime_sandbox_mode(false, false, ResolvedSandboxMode::None);
        assert_eq!(
            mode,
            SandboxMode::Disabled,
            "config mode = 'none' MUST disable the sandbox (matches CLI --no-sandbox semantics)"
        );
        assert!(
            !scrub,
            "config mode = 'none' MUST drop env scrubbing (matches CLI --no-sandbox semantics)"
        );
    }

    #[test]
    fn decide_runtime_cli_no_sandbox_wins_over_strict_resolved() {
        // CLI escape always trumps any persistent state. Even when
        // config says strict, `--no-sandbox` for this command means
        // both containment and env scrub drop.
        let (mode, scrub) = decide_runtime_sandbox_mode(true, false, ResolvedSandboxMode::Strict);
        assert_eq!(mode, SandboxMode::Disabled);
        assert!(!scrub);
    }

    #[test]
    fn decide_runtime_cli_no_sandbox_wins_over_default_resolved() {
        let (mode, scrub) = decide_runtime_sandbox_mode(true, false, ResolvedSandboxMode::Default);
        assert_eq!(mode, SandboxMode::Disabled);
        assert!(!scrub);
    }

    #[test]
    fn decide_runtime_cli_no_sandbox_with_config_none_is_idempotent() {
        // Belt and braces: if the user passes `--no-sandbox` on top
        // of a `mode = "none"` config (no-op but legal), the result
        // is unchanged. Tests that no_sandbox + None doesn't
        // accidentally double-flip anything.
        let (mode, scrub) = decide_runtime_sandbox_mode(true, false, ResolvedSandboxMode::None);
        assert_eq!(mode, SandboxMode::Disabled);
        assert!(!scrub);
    }

    #[test]
    fn decide_runtime_cli_sandbox_log_overrides_default_resolved() {
        // `--sandbox-log` is the macOS Seatbelt diagnostic flag.
        // When set on the CLI, even a `default` config gets LogOnly
        // for this run.
        let (mode, scrub) = decide_runtime_sandbox_mode(false, true, ResolvedSandboxMode::Default);
        assert_eq!(mode, SandboxMode::LogOnly);
        assert!(scrub, "LogOnly is sandbox-active, env scrub stays on");
    }

    #[test]
    fn decide_runtime_cli_sandbox_log_overrides_config_none() {
        // Edge case: user has `mode = "none"` in config but passes
        // `--sandbox-log` for one run. The CLI diagnostic intent
        // wins over the persistent off-mode — sandbox engages in
        // LogOnly so the user can observe what would have been
        // denied.
        let (mode, scrub) = decide_runtime_sandbox_mode(false, true, ResolvedSandboxMode::None);
        assert_eq!(
            mode,
            SandboxMode::LogOnly,
            "CLI --sandbox-log (diagnostic intent) overrides persistent mode = 'none'"
        );
        assert!(scrub);
    }

    #[test]
    fn decide_runtime_cli_no_sandbox_wins_over_sandbox_log() {
        // Clap-layer mutex forbids this pair, but defense-in-depth:
        // if both somehow arrive true, the hard escape wins. A
        // `Disabled` sandbox can't usefully LogOnly anything.
        let (mode, scrub) = decide_runtime_sandbox_mode(true, true, ResolvedSandboxMode::Default);
        assert_eq!(mode, SandboxMode::Disabled);
        assert!(!scrub);
    }

    // ── strict_banner_for_runtime (follow-up) ──
    //
    // caught two related bugs here, both fixed by gating
    // on the (final SandboxMode, resolved tier) pair:
    //
    // Round 1 (Low): the banner only fired for `--strict-sandbox` /
    // `--paranoid` on the CLI. Config-set / env-set strict was
    // silent, contradicting DX-doc walkthroughs / /.
    //
    // Round 2 (Medium): once the banner fired for all resolved-Strict
    // sources, it ALSO fired when `--sandbox-log` was passed together
    // with strict — but `decide_runtime_sandbox_mode` collapses to
    // [`SandboxMode::LogOnly`] in that case, so the resulting UX was
    // contradictory ("network will be denied" immediately followed
    // by "logged but NOT enforced"). The clap layer doesn't reject
    // `--strict-sandbox --sandbox-log` (and can't reject the
    // env/config tier strict + CLI `--sandbox-log` combinations at
    // all). The decision-layer gate must catch it.
    //
    // These tests pin the corrected contract.

    #[test]
    fn strict_banner_fires_for_enforce_plus_resolved_strict() {
        // The 90% strict-mode case: backend will Enforce + resolved
        // is Strict. Banner announces outbound network will be
        // denied, regardless of which tier supplied Strict.
        let banner = strict_banner_for_runtime(SandboxMode::Enforce, ResolvedSandboxMode::Strict);
        let line = banner.expect(
            "strict mode under Enforce MUST emit a runtime banner — DX-doc walkthroughs / / \
             all require it regardless of source.",
        );
        assert!(
            line.contains("outbound network"),
            "banner must name what strict actually does — outbound network denial. got: {line}",
        );
        assert!(
            line.contains("strict-sandbox"),
            "banner must label itself as the strict-sandbox notice so users can grep for it. \
             got: {line}",
        );
        // Pre-fix regression pin: the banner used to start with
        // `--strict-sandbox:` (double-dash CLI-flag prefix), which
        // claimed a source the install pipeline can no longer
        // attribute correctly under env/config-tier strict.
        assert!(
            !line.starts_with("--"),
            "banner must NOT prefix `--` — that would falsely claim CLI-flag source when \
             strict can also come from `[sandbox] mode = \"strict\"` or `LPM_STRICT_SANDBOX=1`. \
             got: {line}",
        );
    }

    #[test]
    fn strict_banner_does_not_fire_under_default_or_none_resolved() {
        // Symmetric: no banner when there's nothing to announce.
        // Default is the relaxed posture (no network denial); None
        // is fully off and gets its own different banner up at the
        // env-scrub site.
        assert!(
            strict_banner_for_runtime(SandboxMode::Enforce, ResolvedSandboxMode::Default).is_none(),
            "no banner under the default posture — there's no behaviour change to announce",
        );
        assert!(
            strict_banner_for_runtime(SandboxMode::Enforce, ResolvedSandboxMode::None).is_none(),
            "no strict banner under `mode = \"none\"` — the disabled-sandbox banner at the \
             env-scrub site already covers it",
        );
    }

    #[test]
    fn strict_banner_suppressed_under_logonly_runtime_even_when_resolved_strict() {
        // LogOnly runtime: the failure mode.
        //
        // `lpm rebuild --strict-sandbox --sandbox-log` (or env/config
        // strict + CLI `--sandbox-log`) collapses to LogOnly in
        // `decide_runtime_sandbox_mode` — the user wants to OBSERVE,
        // not enforce. Under LogOnly the rules are loaded but rule
        // triggers are reported, not blocked — so "outbound network
        // will be denied" is a lie.
        //
        // The existing `--sandbox-log: diagnostic mode only. Rule
        // triggers are logged but NOT enforced…` banner downstream
        // is the right surface for this run; the strict banner must
        // suppress itself.
        let banner = strict_banner_for_runtime(SandboxMode::LogOnly, ResolvedSandboxMode::Strict);
        assert!(
            banner.is_none(),
            "strict banner MUST suppress itself under LogOnly — saying `outbound network \
             will be denied` while the next line says `logged but NOT enforced` is \
             contradictory UX. got: {banner:?}",
        );
    }

    #[test]
    fn strict_banner_suppressed_under_disabled_runtime() {
        // Defense-in-depth: SandboxMode::Disabled means containment
        // is off entirely. Even if the resolved tier somehow holds
        // Strict (it can't via the resolver — `no_sandbox=true`
        // returns `(SandboxOptions::default(), None)` — but a future
        // refactor could break that invariant), the banner must
        // suppress itself because enforcement isn't happening.
        // Under the current chain the disabled-sandbox banner at the
        // env-scrub site already covers the user-visible message.
        for resolved in [
            ResolvedSandboxMode::Strict,
            ResolvedSandboxMode::Default,
            ResolvedSandboxMode::None,
        ] {
            assert!(
                strict_banner_for_runtime(SandboxMode::Disabled, resolved).is_none(),
                "no strict banner under Disabled regardless of resolved tier (resolved={resolved:?})",
            );
        }
    }

    #[test]
    fn strict_banner_logonly_default_and_none_also_suppressed() {
        // Symmetric: LogOnly with non-strict resolved doesn't fire
        // the banner either. Pinned so a future refactor that
        // changes the gate order doesn't accidentally widen the
        // banner.
        assert!(
            strict_banner_for_runtime(SandboxMode::LogOnly, ResolvedSandboxMode::Default).is_none(),
        );
        assert!(
            strict_banner_for_runtime(SandboxMode::LogOnly, ResolvedSandboxMode::None).is_none(),
        );
    }

    fn user_config(body: &str) -> lpm_cli_config::GlobalConfig {
        lpm_cli_config::GlobalConfig::from_table(toml::from_str(body).unwrap())
    }

    const SANDBOX_OFF: &str = "[sandbox]\nmode = \"none\"\n";

    #[test]
    fn dependency_builds_stay_sandboxed_while_no_setting_turns_the_sandbox_off() {
        let strict = fixture(Some("[sandbox]\nmode = \"strict\"\n"));
        let unset = fixture(None);

        assert!(!dependency_builds_may_run_unsandboxed(
            [strict.project.as_path(), unset.project.as_path()],
            false,
            &user_config("[sandbox]\nmode = \"default\"\nallow-degraded = true\n"),
        ));
    }

    #[test]
    fn dependency_builds_may_run_unsandboxed_under_no_sandbox() {
        let project = fixture(None);

        assert!(dependency_builds_may_run_unsandboxed(
            [project.project.as_path()],
            true,
            &lpm_cli_config::GlobalConfig::empty(),
        ));
    }

    #[test]
    fn dependency_builds_may_run_unsandboxed_when_any_projects_lpm_toml_turns_the_sandbox_off() {
        let sandboxed = fixture(None);
        let off = fixture(Some(SANDBOX_OFF));

        assert!(dependency_builds_may_run_unsandboxed(
            [sandboxed.project.as_path(), off.project.as_path()],
            false,
            &lpm_cli_config::GlobalConfig::empty(),
        ));
        assert!(project_sandbox_may_be_off(&off.project));
        assert!(!project_sandbox_may_be_off(&sandboxed.project));
    }

    #[test]
    fn dependency_builds_may_run_unsandboxed_when_the_users_config_turns_the_sandbox_off() {
        let project = fixture(None);

        assert!(dependency_builds_may_run_unsandboxed(
            [project.project.as_path()],
            false,
            &user_config(SANDBOX_OFF),
        ));
    }

    #[test]
    fn dependency_builds_may_run_unsandboxed_when_a_projects_lpm_toml_cannot_be_read() {
        let malformed = fixture(Some("[sandbox\nmode = \"strict\"\n"));
        let unknown_mode = fixture(Some("[sandbox]\nmode = \"sometimes\"\n"));

        for project in [&malformed, &unknown_mode] {
            assert!(dependency_builds_may_run_unsandboxed(
                [project.project.as_path()],
                false,
                &lpm_cli_config::GlobalConfig::empty(),
            ));
        }
    }

    #[test]
    fn dependency_builds_may_run_unsandboxed_when_the_users_sandbox_settings_cannot_be_read() {
        let project = fixture(None);

        assert!(dependency_builds_may_run_unsandboxed(
            [project.project.as_path()],
            false,
            &user_config("sandbox = \"none\"\n"),
        ));
    }

    fn needs(env: &Env, no_sandbox: bool) -> Vec<(Vec<String>, Option<String>)> {
        let global = lpm_cli_config::GlobalConfig::load_checked().unwrap();
        sandbox_approvals_a_run_needs(&env.project, no_sandbox, false, true, &global)
            .unwrap()
            .into_iter()
            .map(|need| (need.requested_scopes, need.suggested_command))
            .collect()
    }

    #[test]
    fn a_preview_names_each_approval_a_run_would_stop_for_once_and_in_its_order() {
        let env = fixture(Some("[sandbox]\nmode = \"none\"\nallow-degraded = true\n"));
        let home = scoped_home_dir();
        let unlock =
            |scope: &str| Some(format!("lpm security unlock {scope} --project . --ttl 10m"));

        assert_eq!(
            needs(&env, true),
            [
                (vec!["sandbox-none".to_string()], unlock("sandbox-none")),
                (
                    vec!["sandbox-allow-degraded".to_string()],
                    unlock("sandbox-allow-degraded")
                ),
            ],
            "the flag and lpm.toml ask for the same unlock"
        );

        write_global_config(home.path(), "[sandbox]\nmode = \"none\"\n");
        assert_eq!(
            needs(&env, false)[1],
            (
                vec!["sandbox-none".to_string()],
                Some("lpm config sandbox --set none".to_string())
            ),
            "a saved setting is settled by the command that saves it"
        );
    }

    #[test]
    fn a_preview_needs_nothing_the_machine_already_approved() {
        let env = fixture(None);
        let home = scoped_home_dir();
        crate::security_floor::clear_recorded_suppressions_for_tests();
        assert_eq!(needs(&env, false), []);

        write_authorized_sandbox_mode(ResolvedSandboxMode::None);
        assert_eq!(needs(&env, true), []);

        write_global_config(
            home.path(),
            "force-security-floor = true\n[sandbox]\nmode = \"strict\"\n",
        );
        assert_eq!(needs(&env, true), []);
        crate::security_floor::clear_recorded_suppressions_for_tests();
    }

    #[test]
    fn resolve_sandbox_mode_force_floor_suppresses_cli_no_sandbox() {
        let env = fixture(None);
        let home = scoped_home_dir();
        write_authorized_sandbox_mode(ResolvedSandboxMode::None);
        write_global_config(
            home.path(),
            "force-security-floor = true\n[sandbox]\nmode = \"strict\"\n",
        );
        crate::security_floor::clear_recorded_suppressions_for_tests();

        let (_, resolved) =
            resolve_sandbox_mode_from_chain(&env.project, true, false, true).unwrap();

        assert_eq!(resolved, ResolvedSandboxMode::Strict);
        let suppressions = crate::security_floor::recorded_suppressions();
        assert_eq!(suppressions.len(), 1);
        assert_eq!(
            suppressions[0].control,
            crate::security_floor::GuardedControl::SandboxMode
        );
        crate::security_floor::clear_recorded_suppressions_for_tests();
    }

    #[test]
    fn resolve_sandbox_mode_force_floor_suppresses_looser_project_mode() {
        let env = fixture(Some(
            r#"
[sandbox]
mode = "none"
"#,
        ));
        let home = scoped_home_dir();
        write_authorized_sandbox_mode(ResolvedSandboxMode::None);
        write_global_config(
            home.path(),
            "force-security-floor = true\n[sandbox]\nmode = \"strict\"\n",
        );
        crate::security_floor::clear_recorded_suppressions_for_tests();

        let (_, resolved) =
            resolve_sandbox_mode_from_chain(&env.project, false, false, true).unwrap();

        assert_eq!(resolved, ResolvedSandboxMode::Strict);
        let suppressions = crate::security_floor::recorded_suppressions();
        assert_eq!(suppressions.len(), 1);
        assert_eq!(
            suppressions[0].source,
            crate::security_floor::SuppressionSource::Project
        );
        crate::security_floor::clear_recorded_suppressions_for_tests();
    }

    #[test]
    fn workspace_member_inherits_sandbox_strict_from_declared_workspace_root() {
        let dir = tempfile::tempdir().unwrap();
        let member = dir.path().join("packages").join("app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("lpm.toml"),
            "[sandbox]\nmode = \"strict\"\n",
        )
        .unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"@ws/app","version":"1.0.0"}"#,
        )
        .unwrap();

        let _home = scoped_home_dir();
        let (options, resolved) = load_sandbox_options_with_mode(&member).unwrap();
        assert_eq!(resolved, ResolvedSandboxMode::Strict);
        assert!(options.deny_outbound_network);
    }

    #[test]
    fn managed_strict_sandbox_applies_when_user_and_project_leave_sandbox_unset() {
        let env = fixture(None);
        let home = scoped_home_dir();
        fs::write(
            home.path().join("no-managed-policy.toml"),
            "[sandbox]\nmode = \"strict\"\n",
        )
        .unwrap();

        let (options, resolved) =
            resolve_sandbox_mode_from_chain(&env.project, false, false, true).unwrap();

        assert_eq!(resolved, ResolvedSandboxMode::Strict);
        assert!(options.deny_outbound_network);
    }

    #[test]
    fn managed_allow_degraded_false_rejects_project_opt_in_with_managed_policy_denied() {
        let env = fixture(Some("[sandbox]\nallow-degraded = true\n"));
        let home = scoped_home_dir();
        fs::write(
            home.path().join("no-managed-policy.toml"),
            "[sandbox]\nallow-degraded = false\n",
        )
        .unwrap();

        let err = resolve_sandbox_mode_from_chain(&env.project, false, false, true).unwrap_err();
        assert_eq!(err.error_code(), "managed_policy_denied");
    }

    #[test]
    fn weakening_strict_sandbox_to_default_requests_sandbox_default_scope() {
        let env = fixture(Some("[sandbox]\nmode = \"default\"\n"));
        let _home = scoped_home_dir();
        write_authorized_sandbox_mode(ResolvedSandboxMode::Strict);

        let err = resolve_sandbox_mode_from_chain(&env.project, false, false, true).unwrap_err();
        let LpmError::SecurityApprovalRequired(ctx) = err else {
            panic!("expected SecurityApprovalRequired, got {err:?}");
        };
        assert_eq!(ctx.requested_scopes, vec!["sandbox-default".to_string()]);
    }

    #[test]
    fn sandbox_default_weakening_accepts_either_sandbox_default_or_sandbox_none_grant() {
        for grant_scope in [
            crate::security_approval::ApprovalScope::SandboxDefault,
            crate::security_approval::ApprovalScope::SandboxNone,
        ] {
            let env = fixture(Some("[sandbox]\nmode = \"default\"\n"));
            let dir = tempfile::tempdir().unwrap();
            let _scoped = lpm_cli_test_support::test_env::ScopedEnv::set([
                ("HOME", dir.path().as_os_str().to_owned()),
                ("LPM_HOME", dir.path().join(".lpm").into_os_string()),
                (
                    "LPM_SECURITY_DIR",
                    dir.path().join(".lpm").join("security").into_os_string(),
                ),
                (
                    "LPM_SECURITY_POLICY_PATH",
                    dir.path().join("no-managed-policy.toml").into_os_string(),
                ),
                (
                    "LPM_TEST_SECURITY_SECRET_HEX",
                    std::ffi::OsString::from(
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    ),
                ),
                (
                    "LPM_TEST_SECURITY_AUTH_RESULT",
                    std::ffi::OsString::from("approve"),
                ),
            ]);
            write_authorized_sandbox_mode(ResolvedSandboxMode::Strict);
            crate::security_approval::unlock_scopes_command(
                grant_scope.as_str(),
                &[grant_scope],
                &env.project,
                crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
                false,
                None,
                &[],
            )
            .unwrap();

            let (_, resolved) =
                resolve_sandbox_mode_from_chain(&env.project, false, false, true).unwrap();
            assert_eq!(resolved, ResolvedSandboxMode::Default);
        }
    }

    #[test]
    fn permissive_managed_sandbox_none_and_allow_degraded_true_allow_user_approved_unlocks() {
        let env = fixture(Some("[sandbox]\nmode = \"none\"\nallow-degraded = true\n"));
        let dir = tempfile::tempdir().unwrap();
        let _scoped = lpm_cli_test_support::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").into_os_string()),
            (
                "LPM_SECURITY_DIR",
                dir.path().join(".lpm").join("security").into_os_string(),
            ),
            (
                "LPM_SECURITY_POLICY_PATH",
                dir.path().join("managed-policy.toml").into_os_string(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
            (
                "LPM_TEST_SECURITY_AUTH_RESULT",
                std::ffi::OsString::from("approve"),
            ),
        ]);
        fs::write(
            dir.path().join("managed-policy.toml"),
            "[sandbox]\nmode = \"none\"\nallow-degraded = true\n",
        )
        .unwrap();
        write_authorized_sandbox_mode(ResolvedSandboxMode::Strict);

        let err = resolve_sandbox_mode_from_chain(&env.project, false, false, true).unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");

        crate::security_approval::unlock_scopes_command(
            "sandbox-none",
            &[
                crate::security_approval::ApprovalScope::SandboxNone,
                crate::security_approval::ApprovalScope::SandboxAllowDegraded,
            ],
            &env.project,
            crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
            false,
            None,
            &[],
        )
        .unwrap();

        let (options, resolved) =
            resolve_sandbox_mode_from_chain(&env.project, false, false, true).unwrap();
        assert_eq!(resolved, ResolvedSandboxMode::None);
        assert!(options.allow_degraded);
    }
}
