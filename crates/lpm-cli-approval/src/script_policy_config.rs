//! — `script-policy` config loader and [`ScriptPolicy`] enum.
//!
//! Consolidates the pre-existing ad-hoc script-related readers
//! (the legacy auto-build reader in install
//! and the `read_deny_all_config` helper in build.rs) into a single
//! typed loader so the new `scriptPolicy` key doesn't spawn a
//! third ad-hoc reader. Each call returns a [`ScriptPolicyConfig`]
//! with all four `package.json > lpm > scripts` keys and the
//! `scriptPolicy` key, parsed once.
//!
//! ## Precedence (highest wins)
//!
//! 1. CLI flag on the install / build command:
//!    `--policy=deny|allow|triage` (canonical) or
//!    `--yolo` (alias for `--policy=allow`) or
//!    `--triage` (alias for `--policy=triage`).
//!    Mutually-exclusive validation is enforced at the clap layer.
//! 2. `package.json > lpm > scriptPolicy` (per-project, team-shared).
//! 3. `~/.lpm/config.toml` key `script-policy` (per-user, this machine).
//! 4. Default: [`ScriptPolicy::Deny`].
//!
//! ## String coercion policy (precedent)
//!
//! `lpm config set script-policy triage` writes the value as a string
//! under the hood (see `lpm config`'s generic `set`
//! handler). The reader therefore accepts both native TOML strings and
//! the canonical kebab-case form. Invalid values produce a clear
//! error pointing at the offending source (file path or CLI flag) so
//! the user can fix it without reading code.

use lpm_cli_config::GlobalConfig;
use lpm_cli_config::precedence::PurePolicyKnob;
use std::path::Path;

pub use lpm_cli_config::script_policy_config::{
    ScriptPolicy, ScriptPolicyConfig, collapse_policy_flags, resolve_script_policy,
    resolve_script_policy_raw, resolve_script_policy_raw_with_global,
};

/// JSON/reporting-aware shim for command paths that need the same
/// effective policy plus a structured suppression trace.
#[allow(dead_code)]
pub fn resolve_script_policy_with_reporting(
    cli_override: Option<ScriptPolicy>,
    project_config: &ScriptPolicyConfig,
) -> ScriptPolicy {
    let resolution = resolve_script_policy_raw(cli_override, project_config);
    lpm_cli_config::migration_warnings::emit_rejections(&resolution);
    record_force_floor_rejections(&resolution);
    resolution.effective
}

pub fn approval_scope_for_policy(policy: ScriptPolicy) -> crate::security_approval::ApprovalScope {
    match policy {
        ScriptPolicy::Deny => crate::security_approval::ApprovalScope::ScriptsTriage,
        ScriptPolicy::Triage => crate::security_approval::ApprovalScope::ScriptsTriage,
        ScriptPolicy::Allow => crate::security_approval::ApprovalScope::ScriptsAllow,
    }
}

/// Security-aware variant that treats raw config values as proposals
/// unless they are covered by the approved machine posture or an
/// active project unlock.
pub fn resolve_script_policy_with_security(
    project_dir: &Path,
    cli_override: Option<ScriptPolicy>,
    project_config: &ScriptPolicyConfig,
    json_output: bool,
) -> Result<ScriptPolicy, lpm_common::LpmError> {
    resolve_script_policy_with_security_for_packages(
        project_dir,
        cli_override,
        project_config,
        json_output,
        &[],
    )
}

pub fn resolve_script_policy_with_security_for_packages(
    project_dir: &Path,
    cli_override: Option<ScriptPolicy>,
    project_config: &ScriptPolicyConfig,
    json_output: bool,
    packages: &[String],
) -> Result<ScriptPolicy, lpm_common::LpmError> {
    let global = GlobalConfig::load_checked()?;
    let user = global
        .get_str("script-policy")
        .and_then(|s| ScriptPolicy::parse(s).ok());
    let authorized = crate::security_approval::load_effective_authorized_posture()?.posture;
    let authorized_floor = authorized.script_policy();

    if let Some(requested) = cli_override
        && requested.loosens(authorized_floor)
    {
        crate::security_approval::ensure_project_unlock(
            approval_scope_for_policy(requested),
            project_dir,
            json_output,
            crate::security_approval::ApprovalSource::CliFlag,
            &format!(
                "This command requests `script-policy = {}` for this project.",
                requested.as_str()
            ),
            None,
            packages,
        )?;
    } else if cli_override.is_none()
        && let Some(requested) = project_config.policy
        && requested.loosens(authorized_floor)
    {
        crate::security_approval::ensure_project_unlock(
            approval_scope_for_policy(requested),
            project_dir,
            json_output,
            crate::security_approval::ApprovalSource::ProjectConfig,
            "package.json requests a weaker script-policy than this machine has approved.",
            None,
            &[],
        )?;
    }

    if cli_override.is_none()
        && project_config.policy.is_none()
        && let Some(user_policy) = user
        && user_policy.loosens(authorized_floor)
    {
        return Err(crate::security_approval::approval_required_error(
            "the persisted global script-policy value is weaker than this machine has approved",
            vec![approval_scope_for_policy(user_policy).as_str().to_string()],
            None,
            Some(format!("lpm config scripts --set {}", user_policy.as_str())),
        ));
    }

    let override_authorized = if let Some(requested) = cli_override {
        requested.loosens(authorized_floor)
    } else if let Some(requested) = project_config.policy {
        requested.loosens(authorized_floor)
    } else {
        false
    };
    let force_security_floor =
        global.get_bool("force-security-floor").unwrap_or(false) && !override_authorized;
    let resolution =
        lpm_cli_config::precedence::resolve_pure_policy(lpm_cli_config::precedence::PolicyInputs {
            cli: cli_override,
            project: project_config.policy,
            user,
            default: ScriptPolicy::default(),
            force_security_floor,
        });
    lpm_cli_config::migration_warnings::emit_rejections(&resolution);
    record_force_floor_rejections(&resolution);
    Ok(resolution.effective)
}

fn record_force_floor_rejections(
    resolution: &lpm_cli_config::precedence::Resolution<ScriptPolicy>,
) {
    for rejection in &resolution.rejections {
        let source = match rejection.source {
            lpm_cli_config::precedence::PolicyTier::Cli => {
                crate::security_floor::SuppressionSource::Cli
            }
            lpm_cli_config::precedence::PolicyTier::Project => {
                crate::security_floor::SuppressionSource::Project
            }
            lpm_cli_config::precedence::PolicyTier::User
            | lpm_cli_config::precedence::PolicyTier::Default => {
                continue;
            }
        };
        match rejection.reason {
            lpm_cli_config::precedence::RejectionReason::ForceFlagSuppressesCli
            | lpm_cli_config::precedence::RejectionReason::ForceFlagRejectsProject => {
                crate::security_floor::record_suppression(
                    crate::security_floor::SuppressionRecord::new(
                        crate::security_floor::GuardedControl::ScriptPolicy,
                        source,
                        rejection.rejected_value.as_str(),
                        resolution.effective.as_str(),
                    ),
                    true,
                );
            }
            lpm_cli_config::precedence::RejectionReason::NewKnobProjectLoosens => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write_pkg_json(dir: &Path, content: &str) {
        std::fs::write(dir.join("package.json"), content).unwrap();
    }

    fn scoped_home_with_security(dir: &Path) -> lpm_cli_test_support::test_env::ScopedEnv {
        lpm_cli_test_support::test_env::ScopedEnv::set([
            ("HOME", dir.as_os_str().to_owned()),
            ("LPM_HOME", dir.join(".lpm").into_os_string()),
            (
                "LPM_SECURITY_DIR",
                dir.join("security").as_os_str().to_owned(),
            ),
            (
                "LPM_SECURITY_POLICY_PATH",
                dir.join("no-managed-policy.toml").into_os_string(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
        ])
    }

    // ── ScriptPolicy parsing ──────────────────────────────────────

    #[test]
    fn parse_accepts_canonical_kebab_forms() {
        assert_eq!(ScriptPolicy::parse("deny").unwrap(), ScriptPolicy::Deny);
        assert_eq!(ScriptPolicy::parse("allow").unwrap(), ScriptPolicy::Allow);
        assert_eq!(ScriptPolicy::parse("triage").unwrap(), ScriptPolicy::Triage,);
    }

    #[test]
    fn parse_rejects_unknown_variants() {
        assert!(ScriptPolicy::parse("yolo").is_err());
        assert!(ScriptPolicy::parse("safe").is_err());
        assert!(ScriptPolicy::parse("").is_err());
        assert!(ScriptPolicy::parse("DENY").is_err(), "case-sensitive");
    }

    #[test]
    fn as_str_roundtrips_through_parse() {
        for p in [
            ScriptPolicy::Deny,
            ScriptPolicy::Allow,
            ScriptPolicy::Triage,
        ] {
            assert_eq!(ScriptPolicy::parse(p.as_str()).unwrap(), p);
        }
    }

    #[test]
    fn default_is_deny() {
        assert_eq!(ScriptPolicy::default(), ScriptPolicy::Deny);
    }

    // ── ScriptPolicyConfig loader ─────────────────────────────────

    #[test]
    fn from_package_json_missing_file_returns_defaults() {
        let dir = tempdir().unwrap();
        let cfg = ScriptPolicyConfig::from_package_json(dir.path());
        assert_eq!(cfg, ScriptPolicyConfig::default());
        assert_eq!(cfg.policy, None);
        assert!(!cfg.auto_build);
        assert!(!cfg.deny_all);
        assert!(cfg.trusted_scopes.is_empty());
    }

    #[test]
    fn from_package_json_empty_lpm_block_returns_defaults() {
        let dir = tempdir().unwrap();
        write_pkg_json(dir.path(), r#"{"name":"test","lpm":{}}"#);
        let cfg = ScriptPolicyConfig::from_package_json(dir.path());
        assert_eq!(cfg, ScriptPolicyConfig::default());
    }

    #[test]
    fn from_package_json_reads_all_four_keys() {
        let dir = tempdir().unwrap();
        write_pkg_json(
            dir.path(),
            r#"{
                "name": "test",
                "lpm": {
                    "scriptPolicy": "triage",
                    "scripts": {
                        "autoBuild": true,
                        "denyAll": false,
                        "trustedScopes": ["@myorg/*", "@internal/*"]
                    }
                }
            }"#,
        );
        let cfg = ScriptPolicyConfig::from_package_json(dir.path());
        assert_eq!(cfg.policy, Some(ScriptPolicy::Triage));
        assert!(cfg.auto_build);
        assert!(!cfg.deny_all);
        assert_eq!(
            cfg.trusted_scopes,
            vec!["@myorg/*".to_string(), "@internal/*".to_string()]
        );
    }

    #[test]
    fn from_package_json_script_policy_deny_is_explicit_not_none() {
        // A user who writes `"scriptPolicy": "deny"` explicitly is
        // locking the default against a teammate's global override.
        // Distinguishing `Some(Deny)` from `None` is load-bearing.
        let dir = tempdir().unwrap();
        write_pkg_json(dir.path(), r#"{"lpm": {"scriptPolicy": "deny"}}"#);
        let cfg = ScriptPolicyConfig::from_package_json(dir.path());
        assert_eq!(
            cfg.policy,
            Some(ScriptPolicy::Deny),
            "explicit deny must not be indistinguishable from unset"
        );
    }

    #[test]
    fn from_package_json_invalid_script_policy_fails() {
        let dir = tempdir().unwrap();
        write_pkg_json(dir.path(), r#"{"lpm": {"scriptPolicy": "invalid"}}"#);
        let error = ScriptPolicyConfig::try_from_package_json(dir.path()).unwrap_err();
        assert!(error.to_string().contains("scriptPolicy"));
    }

    #[test]
    fn from_package_json_absent_script_policy_is_none() {
        let dir = tempdir().unwrap();
        write_pkg_json(dir.path(), r#"{"lpm": {}}"#);
        assert_eq!(
            ScriptPolicyConfig::from_package_json(dir.path()).policy,
            None
        );
    }

    #[test]
    fn from_package_json_malformed_json_fails() {
        let dir = tempdir().unwrap();
        write_pkg_json(dir.path(), "{not valid json");
        assert!(ScriptPolicyConfig::try_from_package_json(dir.path()).is_err());
    }

    #[test]
    fn from_package_json_empty_trusted_scopes_array_yields_empty_vec() {
        let dir = tempdir().unwrap();
        write_pkg_json(dir.path(), r#"{"lpm": {"scripts": {"trustedScopes": []}}}"#);
        let cfg = ScriptPolicyConfig::from_package_json(dir.path());
        assert!(cfg.trusted_scopes.is_empty());
    }

    #[test]
    fn from_package_json_rejects_non_string_trusted_scopes() {
        let dir = tempdir().unwrap();
        write_pkg_json(
            dir.path(),
            r#"{"lpm":{"scripts":{"trustedScopes":["@ok/*",42,null]}}}"#,
        );
        let error = ScriptPolicyConfig::try_from_package_json(dir.path()).unwrap_err();
        assert!(error.to_string().contains("trustedScopes"));
    }

    // ── triage_advisor reader ──────────────────────────────
    //
    // The reader stores the value verbatim; resolution + slug
    // validation happens later at the install-time call site
    // (`triage_advisor_session::AdvisorSession::preflight`). These
    // tests pin the read contract: correct key spelling, absence
    // vs presence distinguishable, type-safety on non-strings.

    #[test]
    fn from_package_json_reads_triage_advisor_string() {
        let dir = tempdir().unwrap();
        write_pkg_json(dir.path(), r#"{"lpm": {"triageAdvisor": "claude-cli"}}"#);
        let cfg = ScriptPolicyConfig::from_package_json(dir.path());
        assert_eq!(cfg.triage_advisor.as_deref(), Some("claude-cli"));
    }

    #[test]
    fn from_package_json_triage_advisor_absent_is_none() {
        // No `triageAdvisor` key → `None` so the resolver falls
        // through to `~/.lpm/config.toml` then default. Distinct
        // from `Some("none")` which is an explicit per-project
        // opt-out (the resolver short-circuits on it).
        let dir = tempdir().unwrap();
        write_pkg_json(dir.path(), r#"{"lpm": {}}"#);
        let cfg = ScriptPolicyConfig::from_package_json(dir.path());
        assert_eq!(cfg.triage_advisor, None);
    }

    #[test]
    fn from_package_json_explicit_none_preserved_as_string() {
        // `"triageAdvisor": "none"` is an explicit project-level
        // opt-out the resolver must respect (it short-circuits in
        // preflight rather than falling through to global config).
        // Reader's job: round-trip the literal string; semantics
        // belong to the resolver.
        let dir = tempdir().unwrap();
        write_pkg_json(dir.path(), r#"{"lpm": {"triageAdvisor": "none"}}"#);
        let cfg = ScriptPolicyConfig::from_package_json(dir.path());
        assert_eq!(cfg.triage_advisor.as_deref(), Some("none"));
    }

    #[test]
    fn from_package_json_non_string_triage_advisor_fails() {
        for value in [
            serde_json::json!(["none"]),
            serde_json::json!(42),
            serde_json::json!(true),
            serde_json::Value::Null,
            serde_json::json!({"provider":"none"}),
        ] {
            let dir = tempdir().unwrap();
            write_pkg_json(
                dir.path(),
                &serde_json::json!({"lpm":{"triageAdvisor":value}}).to_string(),
            );
            let error = ScriptPolicyConfig::try_from_package_json(dir.path()).unwrap_err();
            assert!(error.to_string().contains("triageAdvisor"));
        }
    }

    #[test]
    fn from_package_json_triage_advisor_does_not_clobber_other_keys() {
        // Single-pass reader: a populated `triageAdvisor` must NOT
        // affect adjacent keys' parsing (scriptPolicy, autoBuild,
        // trustedScopes). Catches an accidental mutually-exclusive
        // branch if the parser ever moves to a match-tree shape.
        let dir = tempdir().unwrap();
        write_pkg_json(
            dir.path(),
            r#"{
                "lpm": {
                    "scriptPolicy": "triage",
                    "triageAdvisor": "ollama",
                    "scripts": {
                        "autoBuild": true,
                        "trustedScopes": ["@me/*"]
                    }
                }
            }"#,
        );
        let cfg = ScriptPolicyConfig::from_package_json(dir.path());
        assert_eq!(cfg.policy, Some(ScriptPolicy::Triage));
        assert_eq!(cfg.triage_advisor.as_deref(), Some("ollama"));
        assert!(cfg.auto_build);
        assert_eq!(cfg.trusted_scopes, vec!["@me/*".to_string()]);
    }

    // ── resolve_script_policy precedence ──────────────────────────

    #[test]
    fn resolve_cli_override_wins() {
        let dir = tempdir().unwrap();
        // Project says triage; CLI forces allow; CLI must win.
        write_pkg_json(dir.path(), r#"{"lpm": {"scriptPolicy": "triage"}}"#);
        let cfg = ScriptPolicyConfig::from_package_json(dir.path());
        let _env = lpm_cli_test_support::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").into_os_string()),
        ]);
        let resolved = resolve_script_policy(Some(ScriptPolicy::Allow), &cfg);
        assert_eq!(resolved, ScriptPolicy::Allow);
    }

    #[test]
    fn resolve_project_wins_over_global() {
        // Setting `HOME` and `LPM_HOME` to a temp dir isolates the global-config
        // read; without a global config there, the project-level value must
        // win on its own.
        let dir = tempdir().unwrap();
        write_pkg_json(dir.path(), r#"{"lpm": {"scriptPolicy": "triage"}}"#);
        let cfg = ScriptPolicyConfig::from_package_json(dir.path());
        let _env = lpm_cli_test_support::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").into_os_string()),
        ]);
        let resolved = resolve_script_policy(None, &cfg);
        assert_eq!(resolved, ScriptPolicy::Triage);
    }

    #[test]
    fn resolve_default_when_nothing_set() {
        let dir = tempdir().unwrap();
        write_pkg_json(dir.path(), r#"{}"#);
        let cfg = ScriptPolicyConfig::from_package_json(dir.path());
        let _env = lpm_cli_test_support::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").into_os_string()),
        ]);
        let resolved = resolve_script_policy(None, &cfg);
        assert_eq!(resolved, ScriptPolicy::Deny);
    }

    #[test]
    fn resolve_with_security_rejects_unapproved_project_allow() {
        let dir = tempdir().unwrap();
        write_pkg_json(dir.path(), r#"{"lpm": {"scriptPolicy": "allow"}}"#);
        let cfg = ScriptPolicyConfig::from_package_json(dir.path());
        let _env = scoped_home_with_security(dir.path());

        let err = resolve_script_policy_with_security(dir.path(), None, &cfg, true).unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");
        assert!(err.to_string().contains("security approval required"));
    }

    #[test]
    fn resolve_with_security_allows_project_allow_when_authorized() {
        let dir = tempdir().unwrap();
        write_pkg_json(dir.path(), r#"{"lpm": {"scriptPolicy": "allow"}}"#);
        let cfg = ScriptPolicyConfig::from_package_json(dir.path());
        let _env = scoped_home_with_security(dir.path());
        let posture = crate::security_approval::AuthorizedPosture {
            script_policy: "allow".to_string(),
            ..crate::security_approval::AuthorizedPosture::default()
        };
        crate::security_approval::persist_authorized_posture(&posture).unwrap();

        let resolved = resolve_script_policy_with_security(dir.path(), None, &cfg, true).unwrap();
        assert_eq!(resolved, ScriptPolicy::Allow);
    }
}
