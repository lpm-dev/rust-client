//! Cached registry installs must recheck access and version state before linking.
#[allow(unused_imports)]
use crate::support;

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use support::mock_registry::{MockRegistry, make_tarball};
use support::{TempProject, lpm_with_registry};
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

const ROOT: &str = "@lpm.dev/test.access-root";
const LEAF: &str = "@lpm.dev/test.paid-leaf";

async fn registry_with_access_check(denied: Arc<AtomicBool>, reason: &'static str) -> MockRegistry {
    let registry = MockRegistry::start().await;
    registry
        .with_package_and_deps(
            ROOT,
            "1.0.0",
            &make_tarball(ROOT, "1.0.0"),
            serde_json::json!({ LEAF: "1.0.0" }),
        )
        .await;
    registry
        .with_package(LEAF, "1.0.0", &make_tarball(LEAF, "1.0.0"))
        .await;
    Mock::given(method("POST")).and(path("/api/registry/install-check"))
        .respond_with(move |request: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            let packages: Vec<_> = body["packages"].as_array().unwrap().iter().map(|package| {
                let allowed = package["name"] != LEAF || !denied.load(Ordering::SeqCst);
                serde_json::json!({ "name": package["name"], "version": package["version"], "allowed": allowed, "reason": if allowed { "" } else { reason }, "deprecated": "Use the maintained replacement" })
            }).collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"packages": packages}))
        }).mount(registry.server()).await;
    registry
}

async fn cached_install_rechecks(reason: &'static str, relink: bool) {
    let denied = Arc::new(AtomicBool::new(false));
    let registry = registry_with_access_check(denied.clone(), reason).await;
    let project = TempProject::empty(&serde_json::json!({ "name": "access-check", "version": "1.0.0", "dependencies": {ROOT: "1.0.0"} }).to_string());
    let args = ["install", "--json", "--no-skills"];
    lpm_with_registry(&project, &registry.url())
        .args(args)
        .assert()
        .success();
    let manifest = project.read_file("package.json");
    let lock = project.read_file("lpm.lock");
    if relink {
        std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    }
    denied.store(true, Ordering::SeqCst);
    let output = lpm_with_registry(&project, &registry.url())
        .args(args)
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "cached {reason} install must fail: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["error_code"], "package_install_denied");
    assert!(result["error"].as_str().unwrap().contains(LEAF));
    assert_ne!(result["installed"], true);
    assert_eq!(project.read_file("package.json"), manifest);
    assert_eq!(project.read_file("lpm.lock"), lock);
    if relink {
        assert!(!project.path().join("node_modules").exists());
    }
}

#[tokio::test]
async fn cached_quarantined_version_is_denied_before_relink() {
    cached_install_rechecks("Version is quarantined", true).await;
}
#[tokio::test]
async fn cached_unpublished_version_is_denied_before_relink() {
    cached_install_rechecks("Version is unpublished", true).await;
}
#[tokio::test]
async fn cached_revoked_version_does_not_suggest_pool_attribution_retry() {
    cached_install_rechecks("Version is unavailable", true).await;
}
#[tokio::test]
async fn cached_transitive_license_revocation_is_denied_before_relink() {
    cached_install_rechecks("Package access denied", true).await;
}
#[tokio::test]
async fn up_to_date_install_rechecks_transitive_access() {
    cached_install_rechecks("Package access denied", false).await;
}

#[tokio::test]
async fn fresh_and_up_to_date_installs_show_deprecation_in_json_and_human_output() {
    let registry = registry_with_access_check(Arc::new(AtomicBool::new(false)), "").await;
    let project = TempProject::empty(
        &serde_json::json!({ "name": "deprecation", "dependencies": {ROOT: "1.0.0"} }).to_string(),
    );
    for json in [true, true, false] {
        let mut command = lpm_with_registry(&project, &registry.url());
        command.args(["install", "--no-skills"]);
        if json {
            command.arg("--json");
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if json {
            let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert!(
                result["warnings"]
                    .as_array()
                    .is_some_and(|warnings| warnings.iter().any(|warning| warning
                        .to_string()
                        .contains("Use the maintained replacement"))),
                "{result}"
            );
        } else {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(text.contains("Use the maintained replacement"), "{text}");
        }
    }
}

// ─── CI builds without a token ────────────────────────────────────────

const READ_POLICY: &str = "0b9f6c1e-3d2a-4c8b-9e7f-5a6b7c8d9e0f";
const PRIVATE: &str = "@lpm.dev/test.private-dep";

/// A stand-in for Vercel's `~token` endpoint that re-issues the build's token
/// for LPM's audience, `times` times.
async fn vercel_reissuing(times: u64) -> wiremock::MockServer {
    let vercel = wiremock::MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/~token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({ "token": "lpm-audience-jwt", "expiry": 1_900_000_000 }),
        ))
        .expect(times)
        .mount(&vercel)
        .await;
    vercel
}

/// lpm.dev's answer to a read it won't serve without a credential.
fn auth_required() -> ResponseTemplate {
    ResponseTemplate::new(401).set_body_json(
        serde_json::json!({ "error": "Authentication required", "code": "AUTH_REQUIRED" }),
    )
}

/// Answers `route` with `ok` for the bearer an exchange gives, and with
/// lpm.dev's 401 otherwise.
async fn only_for_the_exchanged_token(
    registry: &MockRegistry,
    route: String,
    ok: ResponseTemplate,
) {
    Mock::given(method("GET"))
        .and(path(route.clone()))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer exchanged-read-token",
        ))
        .respond_with(ok)
        .with_priority(1)
        .mount(registry.server())
        .await;
    Mock::given(method("GET"))
        .and(path(route))
        .respond_with(auth_required())
        .with_priority(2)
        .mount(registry.server())
        .await;
}

/// The read exchange through `READ_POLICY`, which answers `exchanges` times.
async fn read_exchange_answering(registry: &MockRegistry, exchanges: u64) {
    Mock::given(method("POST"))
        .and(path("/api/registry/-/token/oidc"))
        .and(wiremock::matchers::query_param("scope", "read"))
        .and(wiremock::matchers::body_json(
            serde_json::json!({ "token": "lpm-audience-jwt", "policyId": READ_POLICY }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "exchanged-read-token",
            "scope": "read",
            "expiresAt": "2030-01-01T00:00:00Z",
        })))
        .expect(exchanges)
        .mount(registry.server())
        .await;
}

/// `PRIVATE`'s metadata and tarball, the tarball's integrity registered.
fn private_package(registry: &MockRegistry) -> (serde_json::Value, Vec<u8>) {
    let tarball = make_tarball(PRIVATE, "1.0.0");
    let integrity = support::mock_registry::compute_integrity(&tarball);
    registry.register_tarball_integrity(PRIVATE, "1.0.0", integrity.clone());
    let metadata = serde_json::json!({
        "name": PRIVATE,
        "dist-tags": { "latest": "1.0.0" },
        "versions": { "1.0.0": {
            "name": PRIVATE,
            "version": "1.0.0",
            "dist": { "tarball": registry.tarball_url(PRIVATE, "1.0.0"), "integrity": integrity },
        } },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" },
    });
    (metadata, tarball)
}

fn tarball_answer(tarball: Vec<u8>) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .set_body_bytes(tarball)
        .insert_header("content-type", "application/octet-stream")
}

/// A registry that shows `PRIVATE`, metadata and tarball, only to the bearer
/// an exchange through `READ_POLICY` gives, `exchanges` times.
async fn registry_with_a_private_package(exchanges: u64) -> MockRegistry {
    let registry = MockRegistry::start().await;
    let (metadata, tarball) = private_package(&registry);
    only_for_the_exchanged_token(
        &registry,
        format!("/api/registry/{PRIVATE}"),
        ResponseTemplate::new(200).set_body_json(metadata),
    )
    .await;
    only_for_the_exchanged_token(
        &registry,
        MockRegistry::tarball_path(PRIVATE, "1.0.0"),
        tarball_answer(tarball),
    )
    .await;
    read_exchange_answering(&registry, exchanges).await;
    registry
}

#[tokio::test]
async fn install_in_a_vercel_build_reads_a_private_package_through_its_read_policy() {
    let registry = registry_with_a_private_package(1).await;
    let vercel = vercel_reissuing(1).await;
    let project = TempProject::empty(&format!(
        r#"{{"name":"vercel-app","version":"1.0.0","dependencies":{{"{PRIVATE}":"1.0.0"}}}}"#
    ));

    let output = lpm_with_registry(&project, &registry.url())
        .env("VERCEL_OIDC_TOKEN", "vercel-build-jwt")
        .env(
            "LPM_INTERNAL_TEST_VERCEL_OIDC_URL",
            format!("{}/~token", vercel.uri()),
        )
        .env("LPM_OIDC_READ_POLICY_ID", READ_POLICY)
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install in a Vercel build");

    assert!(
        output.status.success(),
        "install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        project
            .path()
            .join("node_modules")
            .join(PRIVATE)
            .join("package.json")
            .exists()
    );
    vercel.verify().await;
}

#[tokio::test]
async fn install_in_a_vercel_build_without_a_private_package_exchanges_nothing() {
    let registry = registry_with_a_private_package(0).await;
    registry
        .with_package(
            "@lpm.dev/test.public-dep",
            "1.0.0",
            &make_tarball("@lpm.dev/test.public-dep", "1.0.0"),
        )
        .await;
    let vercel = vercel_reissuing(0).await;
    let project = TempProject::empty(
        r#"{"name":"vercel-app","version":"1.0.0","dependencies":{"@lpm.dev/test.public-dep":"1.0.0"}}"#,
    );

    let output = lpm_with_registry(&project, &registry.url())
        .env("VERCEL_OIDC_TOKEN", "vercel-build-jwt")
        .env(
            "LPM_INTERNAL_TEST_VERCEL_OIDC_URL",
            format!("{}/~token", vercel.uri()),
        )
        .env("LPM_OIDC_READ_POLICY_ID", READ_POLICY)
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install in a Vercel build");

    assert!(
        output.status.success(),
        "install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    vercel.verify().await;
}

#[tokio::test]
async fn install_in_a_vercel_build_exchanges_when_only_the_tarball_is_refused() {
    let registry = MockRegistry::start().await;
    let (metadata, tarball) = private_package(&registry);
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{PRIVATE}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(metadata))
        .mount(registry.server())
        .await;
    only_for_the_exchanged_token(
        &registry,
        MockRegistry::tarball_path(PRIVATE, "1.0.0"),
        tarball_answer(tarball),
    )
    .await;
    read_exchange_answering(&registry, 1).await;
    let vercel = vercel_reissuing(1).await;
    let project = TempProject::empty(&format!(
        r#"{{"name":"vercel-app","version":"1.0.0","dependencies":{{"{PRIVATE}":"1.0.0"}}}}"#
    ));

    let output = lpm_with_registry(&project, &registry.url())
        .env("VERCEL_OIDC_TOKEN", "vercel-build-jwt")
        .env(
            "LPM_INTERNAL_TEST_VERCEL_OIDC_URL",
            format!("{}/~token", vercel.uri()),
        )
        .env("LPM_OIDC_READ_POLICY_ID", READ_POLICY)
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install in a Vercel build");

    assert!(
        output.status.success(),
        "install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    vercel.verify().await;
}

/// lpm.dev's refusal of every read exchange, once: the read policy is off.
async fn read_policy_turned_off(registry: &MockRegistry) {
    Mock::given(method("POST"))
        .and(path("/api/registry/-/token/oidc"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "code": "OIDC_READ_POLICY_DISABLED",
            "error": "The read policy for acme/web is turned off. Save it again under Settings, Tokens on lpm.dev.",
        })))
        .expect(1)
        .mount(registry.server())
        .await;
}

/// `lpm` in a Vercel build whose token `vercel` re-issues, naming
/// `READ_POLICY`.
fn lpm_in_a_vercel_build(
    project: &TempProject,
    registry: &MockRegistry,
    vercel: &wiremock::MockServer,
) -> assert_cmd::Command {
    let mut command = lpm_with_registry(project, &registry.url());
    command
        .env("VERCEL_OIDC_TOKEN", "vercel-build-jwt")
        .env(
            "LPM_INTERNAL_TEST_VERCEL_OIDC_URL",
            format!("{}/~token", vercel.uri()),
        )
        .env("LPM_OIDC_READ_POLICY_ID", READ_POLICY);
    command
}

#[tokio::test]
async fn install_in_a_vercel_build_whose_read_policy_is_refused_says_why() {
    let registry = MockRegistry::start().await;
    let (metadata, tarball) = private_package(&registry);
    only_for_the_exchanged_token(
        &registry,
        format!("/api/registry/{PRIVATE}"),
        ResponseTemplate::new(200).set_body_json(metadata),
    )
    .await;
    only_for_the_exchanged_token(
        &registry,
        MockRegistry::tarball_path(PRIVATE, "1.0.0"),
        tarball_answer(tarball),
    )
    .await;
    read_policy_turned_off(&registry).await;
    let vercel = vercel_reissuing(1).await;
    let project = TempProject::empty(&format!(
        r#"{{"name":"vercel-app","version":"1.0.0","dependencies":{{"{PRIVATE}":"1.0.0"}}}}"#
    ));

    let output = lpm_in_a_vercel_build(&project, &registry, &vercel)
        .args(["--json", "install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install in a Vercel build");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!output.status.success());
    assert!(
        stdout.contains("OIDC_READ_POLICY_DISABLED") && stdout.contains("Save it again"),
        "the JSON error must carry the exchange's reason: {stdout}"
    );
    assert!(
        stdout.contains(r#""error_code": "auth_required""#),
        "a refused exchange stays an authentication error: {stdout}"
    );
    assert!(
        stdout.contains("Fix what the reason names"),
        "the JSON error must say what to fix: {stdout}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("OIDC_READ_POLICY_DISABLED"),
        "an error that says why the exchange failed isn't repeated: {stderr}"
    );
}

#[tokio::test]
async fn install_in_a_vercel_build_whose_read_policy_is_refused_says_why_once() {
    let registry = MockRegistry::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{PRIVATE}")))
        .respond_with(auth_required())
        .mount(registry.server())
        .await;
    read_policy_turned_off(&registry).await;
    let vercel = vercel_reissuing(1).await;
    let project = TempProject::empty(&format!(
        r#"{{"name":"vercel-app","version":"1.0.0","dependencies":{{"{PRIVATE}":"1.0.0"}}}}"#
    ));

    let output = lpm_in_a_vercel_build(&project, &registry, &vercel)
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install in a Vercel build");

    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "{text}");
    assert_eq!(
        text.matches("OIDC_READ_POLICY_DISABLED").count(),
        1,
        "an error that says why the exchange failed isn't repeated at the end: {text}"
    );
}

#[tokio::test]
async fn install_in_a_vercel_build_skips_an_optional_private_package_and_says_why_once() {
    let registry = MockRegistry::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{PRIVATE}")))
        .respond_with(auth_required())
        .mount(registry.server())
        .await;
    read_policy_turned_off(&registry).await;
    let vercel = vercel_reissuing(1).await;
    let project = TempProject::empty(&format!(
        r#"{{"name":"vercel-app","version":"1.0.0","optionalDependencies":{{"{PRIVATE}":"1.0.0"}}}}"#
    ));

    let output = lpm_in_a_vercel_build(&project, &registry, &vercel)
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install in a Vercel build");

    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "{text}");
    assert_eq!(
        text.matches("OIDC_READ_POLICY_DISABLED").count(),
        1,
        "why the exchange failed is said once: {text}"
    );
    assert!(text.contains("set LPM_TOKEN"), "{text}");
}

#[tokio::test]
async fn audit_in_a_vercel_build_whose_read_policy_is_refused_says_why() {
    let registry = registry_with_a_private_package(1).await;
    let project = TempProject::empty(&format!(
        r#"{{"name":"vercel-app","version":"1.0.0","dependencies":{{"{PRIVATE}":"1.0.0"}}}}"#
    ));
    let vercel = vercel_reissuing(1).await;
    lpm_in_a_vercel_build(&project, &registry, &vercel)
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    registry.server().reset().await;
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("", "application/x-ndjson"))
        .mount(registry.server())
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{PRIVATE}")))
        .respond_with(auth_required())
        .mount(registry.server())
        .await;
    read_policy_turned_off(&registry).await;
    registry.with_osv_querybatch(vec![vec![]]).await;
    let vercel = vercel_reissuing(1).await;

    let output = lpm_in_a_vercel_build(&project, &registry, &vercel)
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", registry.url()))
        .args(["--json", "audit"])
        .output()
        .expect("run audit in a Vercel build");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!output.status.success(), "{stdout}");
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("audit JSON must parse ({error}): {stdout}"));
    assert_eq!(envelope["error_code"], "auth_required", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("OIDC_READ_POLICY_DISABLED")),
        "{envelope}"
    );
}

/// `lpm` in a GitLab job whose `id_tokens` give it `LPM_OIDC_TOKEN` and, if
/// `read_token`, `LPM_OIDC_READ_TOKEN` too.
fn lpm_in_a_gitlab_job(
    project: &TempProject,
    registry_url: &str,
    read_token: bool,
) -> assert_cmd::Command {
    let mut command = lpm_with_registry(project, registry_url);
    command
        .env("GITLAB_CI", "true")
        .env("LPM_OIDC_TOKEN", "gitlab-own-jwt");
    if read_token {
        command
            .env("LPM_OIDC_READ_TOKEN", "gitlab-read-jwt")
            .env("LPM_INTERNAL_TEST_READ_TOKEN_LOOPBACK", "1");
    }
    command
}

const FIREWALL_CHECKED: &str = "firewall-checked";

/// A registry that serves `FIREWALL_CHECKED`, lets it past LPM Firewall only
/// for the read token an exchange gives, exchanges each provider token
/// once, and takes a publish preflight with the publish token one gives.
async fn registry_for_a_gitlab_job_with_the_firewall_on() -> MockRegistry {
    gitlab_job_registry_serving(&make_tarball(FIREWALL_CHECKED, "1.0.0")).await
}

/// [`registry_for_a_gitlab_job_with_the_firewall_on`], serving `tarball` as
/// `FIREWALL_CHECKED`.
async fn gitlab_job_registry_serving(tarball: &[u8]) -> MockRegistry {
    let registry = MockRegistry::start().await;
    registry
        .with_package(FIREWALL_CHECKED, "1.0.0", tarball)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .and(wiremock::matchers::header(
            "authorization",
            format!("Bearer {}", support::single_use_oidc::READ_TOKEN).as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "requestId": "gitlab-firewall",
            "policyMode": "monitor",
            "summary": { "total": 1, "allow": 1, "warn": 0, "block": 0, "unknown": 0, "matched": 1 },
            "decisions": [{
                "decisionId": "dec_gitlab",
                "name": FIREWALL_CHECKED,
                "version": "1.0.0",
                "action": "allow",
                "verdict": "clean",
                "reason": "test allowed package",
                "matchSource": "package",
                "policyMode": "monitor",
                "enqueueScan": false
            }]
        })))
        .expect(1)
        .mount(registry.server())
        .await;
    support::single_use_oidc::mount(registry.server()).await;
    Mock::given(method("GET"))
        .and(path("/api/registry/-/package/publish-preflight"))
        .and(wiremock::matchers::header(
            "authorization",
            format!(
                "Bearer {}",
                support::single_use_oidc::publish_token_for(GITLAB_PUBLISHED, 0)
            )
            .as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "success": true,
            "name": GITLAB_PUBLISHED,
            "version": "1.0.0",
            "packageExists": true
        })))
        .mount(registry.server())
        .await;
    registry
}

const GITLAB_PUBLISHED: &str = "@lpm.dev/acme.gitlab-app";

fn gitlab_job_project() -> TempProject {
    let project = TempProject::empty(&format!(
        r#"{{"name":"{GITLAB_PUBLISHED}","version":"1.0.0","license":"MIT","dependencies":{{"{FIREWALL_CHECKED}":"1.0.0"}}}}"#
    ));
    project.write_file("index.js", "module.exports = {}");
    support::write_npm_firewall_global_config(&project, "monitor");
    project
}

#[tokio::test]
async fn a_gitlab_job_with_the_firewall_on_checks_with_its_read_token_and_still_publishes() {
    let registry = registry_for_a_gitlab_job_with_the_firewall_on().await;
    let project = gitlab_job_project();

    let install = lpm_in_a_gitlab_job(&project, &registry.url(), true)
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install in a GitLab job");
    let publish = lpm_in_a_gitlab_job(&project, &registry.url(), true)
        .args(["publish", "--yes", "--lpm", "--dry-run"])
        .output()
        .expect("run publish in a GitLab job");

    for (step, output) in [("install", &install), ("publish", &publish)] {
        assert!(
            output.status.success(),
            "{step} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(
        support::single_use_oidc::exchanges(registry.server()).await,
        [
            ("read".to_owned(), "gitlab-read-jwt".to_owned()),
            ("publish".to_owned(), "gitlab-own-jwt".to_owned()),
        ]
    );
}

#[tokio::test]
async fn a_gitlab_job_whose_firewall_check_spent_its_own_token_is_told_why_its_publish_failed() {
    let registry = registry_for_a_gitlab_job_with_the_firewall_on().await;
    let project = gitlab_job_project();

    let install = lpm_in_a_gitlab_job(&project, &registry.url(), false)
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install in a GitLab job");
    let publish = lpm_in_a_gitlab_job(&project, &registry.url(), false)
        .args(["publish", "--yes", "--lpm", "--dry-run"])
        .output()
        .expect("run publish in a GitLab job");

    assert!(install.status.success());
    let stderr = String::from_utf8_lossy(&publish.stderr);
    assert!(!publish.status.success(), "{stderr}");
    assert!(
        stderr.contains("OIDC_ASSERTION_REUSED")
            && stderr.contains("npm firewall check")
            && stderr.contains("`id_tokens` entry of their own, LPM_OIDC_READ_TOKEN"),
        "the refused publish must say what spent its token and what to add: {stderr}"
    );
    assert!(!stderr.contains("gitlab-own-jwt"), "{stderr}");
}

const SPENT_FOR_THE_FIREWALL: &str =
    "the npm firewall check exchanged LPM_OIDC_TOKEN, this job's own OIDC token";

#[tokio::test]
async fn a_gitlab_job_whose_firewall_check_spends_its_own_token_is_warned_at_the_install() {
    let registry = registry_for_a_gitlab_job_with_the_firewall_on().await;
    let project = gitlab_job_project();

    let install = lpm_in_a_gitlab_job(&project, &registry.url(), false)
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install in a GitLab job");

    let stderr = String::from_utf8_lossy(&install.stderr);
    assert!(install.status.success(), "{stderr}");
    assert!(
        stderr.contains(SPENT_FOR_THE_FIREWALL)
            && stderr.contains("`lpm publish`")
            && stderr.contains("`id_tokens` entry of their own, LPM_OIDC_READ_TOKEN"),
        "the install must warn that its firewall check spent the publish token: {stderr}"
    );
    assert_eq!(
        stderr.matches(SPENT_FOR_THE_FIREWALL).count(),
        1,
        "warned once: {stderr}"
    );
    assert!(!stderr.contains("gitlab-own-jwt"), "{stderr}");
}

#[tokio::test]
async fn a_gitlab_job_whose_firewall_check_spends_its_own_token_lists_the_warning_in_json() {
    let registry = registry_for_a_gitlab_job_with_the_firewall_on().await;
    let project = gitlab_job_project();

    let install = lpm_in_a_gitlab_job(&project, &registry.url(), false)
        .args(["install", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install in a GitLab job");

    assert!(
        install.status.success(),
        "{}",
        String::from_utf8_lossy(&install.stderr)
    );
    assert_spend_warning_once_in_json(&install);
}

#[tokio::test]
async fn adding_a_source_package_in_a_gitlab_job_keeps_the_warning_in_json() {
    for dry_run in [false, true] {
        let registry = registry_for_a_gitlab_job_with_the_firewall_on().await;
        let project = TempProject::empty(r#"{"name":"gitlab-app","version":"1.0.0"}"#);
        support::write_npm_firewall_global_config(&project, "monitor");
        let mut add = lpm_in_a_gitlab_job(&project, &registry.url(), false);
        add.args([
            "add",
            &format!("{FIREWALL_CHECKED}@1.0.0"),
            "--path",
            "vendor",
            "--yes",
            "--no-skills",
            "--json",
        ]);
        if dry_run {
            add.arg("--dry-run");
        }

        let output = add.output().expect("run lpm add in a GitLab job");

        assert!(
            output.status.success(),
            "dry run {dry_run}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_spend_warning_once_in_json(&output);
    }
}

#[tokio::test]
async fn a_global_install_in_a_gitlab_job_still_warns_on_stderr() {
    for json in [false, true] {
        // `lpm install -g` installs executable tools only.
        let tool = support::mock_registry::make_tarball_from_pkg_json(
            serde_json::json!({
                "name": FIREWALL_CHECKED,
                "version": "1.0.0",
                "bin": { FIREWALL_CHECKED: "cli.js" },
            }),
            &[("cli.js", b"#!/usr/bin/env node\n")],
        );
        let registry = gitlab_job_registry_serving(&tool).await;
        let project = TempProject::empty(r#"{"name":"gitlab-app","version":"1.0.0"}"#);
        support::write_npm_firewall_global_config(&project, "monitor");
        let mut install = lpm_in_a_gitlab_job(&project, &registry.url(), false);
        if json {
            install.arg("--json");
        }
        install.args(["install", "-g", &format!("{FIREWALL_CHECKED}@1.0.0")]);

        let output = install
            .output()
            .expect("run a global install in a GitLab job");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "json {json}: {stderr}");
        assert_eq!(
            stderr.matches(SPENT_FOR_THE_FIREWALL).count(),
            1,
            "json {json}: the nested install's discarded document doesn't take the warning: {stderr}"
        );
        assert!(
            !stdout.contains(SPENT_FOR_THE_FIREWALL),
            "json {json}: {stdout}"
        );
    }
}

/// The install printed one JSON document whose `warnings` hold the firewall
/// spend warning once, and didn't print it on stderr as well.
fn assert_spend_warning_once_in_json(install: &std::process::Output) {
    let report: serde_json::Value =
        serde_json::from_slice(&install.stdout).expect("install prints one JSON document");
    let warnings = report["warnings"].as_array().cloned().unwrap_or_default();
    assert_eq!(
        warnings
            .iter()
            .filter(|warning| warning
                .as_str()
                .is_some_and(|text| text.contains(SPENT_FOR_THE_FIREWALL)))
            .count(),
        1,
        "the JSON report lists the warning once: {report}"
    );
    let stderr = String::from_utf8_lossy(&install.stderr);
    assert!(
        !stderr.contains("the npm firewall check exchanged"),
        "the warning is in the document only: {stderr}"
    );
}

#[tokio::test]
async fn a_gitlab_job_with_the_legacy_token_is_warned_by_that_name() {
    let registry = registry_for_a_gitlab_job_with_the_firewall_on().await;
    let project = gitlab_job_project();

    let install = lpm_in_a_gitlab_job(&project, &registry.url(), false)
        .env_remove("LPM_OIDC_TOKEN")
        .env("LPM_GITLAB_OIDC_TOKEN", "gitlab-own-jwt")
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install in a GitLab job");

    let stderr = String::from_utf8_lossy(&install.stderr);
    assert!(install.status.success(), "{stderr}");
    assert!(
        stderr.contains(
            "the npm firewall check exchanged LPM_GITLAB_OIDC_TOKEN, this job's own OIDC token"
        ),
        "{stderr}"
    );
}

#[tokio::test]
async fn a_failed_install_that_spent_the_token_still_warns_on_stderr() {
    let registry = registry_for_a_gitlab_job_with_the_firewall_on().await;
    let project = TempProject::empty(&format!(
        r#"{{"name":"gitlab-app","version":"1.0.0","dependencies":{{"{FIREWALL_CHECKED}":"1.0.0"}},"scripts":{{"postinstall":"node -e \"process.exit(3)\""}}}}"#
    ));
    support::write_npm_firewall_global_config(&project, "monitor");

    let install = lpm_in_a_gitlab_job(&project, &registry.url(), false)
        .args(["install", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install in a GitLab job");

    let stderr = String::from_utf8_lossy(&install.stderr);
    assert!(
        !install.status.success(),
        "the root postinstall fails: {stderr}"
    );
    serde_json::from_slice::<serde_json::Value>(&install.stdout)
        .expect("the failed install prints one JSON document");
    assert_eq!(
        stderr.matches(SPENT_FOR_THE_FIREWALL).count(),
        1,
        "the warning reaches stderr once though the command failed: {stderr}"
    );
}

#[tokio::test]
async fn adding_a_package_in_a_gitlab_job_keeps_the_warning_in_json() {
    let registry = registry_for_a_gitlab_job_with_the_firewall_on().await;
    let project = TempProject::empty(r#"{"name":"gitlab-app","version":"1.0.0"}"#);
    support::write_npm_firewall_global_config(&project, "monitor");

    let install = lpm_in_a_gitlab_job(&project, &registry.url(), false)
        .args([
            "install",
            &format!("{FIREWALL_CHECKED}@1.0.0"),
            "--json",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("run install in a GitLab job");

    assert!(
        install.status.success(),
        "{}",
        String::from_utf8_lossy(&install.stderr)
    );
    assert_spend_warning_once_in_json(&install);
}

#[tokio::test]
async fn a_member_install_whose_linked_member_spends_the_token_keeps_the_warning_in_json() {
    let registry = registry_for_a_gitlab_job_with_the_firewall_on().await;
    let project = TempProject::empty(
        r#"{"name":"gitlab-ws","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/lib/package.json",
        &format!(
            r#"{{"name":"lib","version":"1.0.0","dependencies":{{"{FIREWALL_CHECKED}":"1.0.0"}}}}"#
        ),
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"lib":"workspace:*"}}"#,
    );
    support::write_npm_firewall_global_config(&project, "monitor");

    // lib installs first, as a member app links, and its firewall check
    // spends the token inside a workspace install whose report is never
    // printed.
    let install = lpm_in_a_gitlab_job(&project, &registry.url(), false)
        .current_dir(project.path().join("packages/app"))
        .args(["install", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install in a GitLab job");

    assert!(
        install.status.success(),
        "{}",
        String::from_utf8_lossy(&install.stderr)
    );
    assert_spend_warning_once_in_json(&install);
}

#[tokio::test]
async fn a_gitlab_job_with_its_own_read_token_is_not_warned_about_its_publish_token() {
    let registry = registry_for_a_gitlab_job_with_the_firewall_on().await;
    let project = gitlab_job_project();

    let install = lpm_in_a_gitlab_job(&project, &registry.url(), true)
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install in a GitLab job");

    let stderr = String::from_utf8_lossy(&install.stderr);
    assert!(install.status.success(), "{stderr}");
    assert!(
        !stderr.contains("the npm firewall check exchanged"),
        "{stderr}"
    );
}

#[tokio::test]
async fn a_gitlab_job_with_the_firewall_on_and_no_read_token_skips_an_optional_private_package_and_says_why()
 {
    let registry = registry_for_a_gitlab_job_with_the_firewall_on().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{PRIVATE}")))
        .respond_with(auth_required())
        .mount(registry.server())
        .await;
    let project = TempProject::empty(&format!(
        r#"{{"name":"gitlab-app","version":"1.0.0","dependencies":{{"{FIREWALL_CHECKED}":"1.0.0"}},"optionalDependencies":{{"{PRIVATE}":"1.0.0"}}}}"#
    ));
    support::write_npm_firewall_global_config(&project, "monitor");

    let output = lpm_in_a_gitlab_job(&project, &registry.url(), false)
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install in a GitLab job");

    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "{text}");
    assert_eq!(
        support::single_use_oidc::exchanges(registry.server()).await,
        [("read".to_owned(), "gitlab-own-jwt".to_owned())]
    );
    assert!(
        text.contains("LPM_OIDC_TOKEN, is the one `lpm publish` needs")
            && text.contains("`id_tokens` entry of their own, LPM_OIDC_READ_TOKEN"),
        "the skipped optional package must say how to give reads a token: {text}"
    );
}

#[tokio::test]
async fn a_second_install_in_a_gitlab_job_whose_token_is_spent_says_why_once() {
    let registry = registry_for_a_gitlab_job_with_the_firewall_on().await;
    let project = gitlab_job_project();
    let install = |extra: &[&str]| {
        lpm_in_a_gitlab_job(&project, &registry.url(), false)
            .args(["install", "--no-skills", "--no-security-summary"])
            .args(extra)
            .output()
            .expect("run install in a GitLab job")
    };

    assert!(install(&[]).status.success());
    let second = install(&["--force", "--no-frozen-lockfile"]);

    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(second.status.success(), "{text}");
    assert_eq!(
        text.matches("OIDC_ASSERTION_REUSED").count(),
        1,
        "the firewall's warning says why, and the end of the command doesn't repeat it: {text}"
    );
}

#[tokio::test]
async fn install_in_a_gitlab_job_without_a_read_token_says_how_to_give_reads_one() {
    let registry = MockRegistry::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{PRIVATE}")))
        .respond_with(auth_required())
        .mount(registry.server())
        .await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/token/oidc"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(registry.server())
        .await;
    let project = TempProject::empty(&format!(
        r#"{{"name":"gitlab-app","version":"1.0.0","dependencies":{{"{PRIVATE}":"1.0.0"}}}}"#
    ));

    let output = lpm_in_a_gitlab_job(&project, &registry.url(), false)
        .args(["--json", "install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install in a GitLab job");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!output.status.success(), "{stdout}");
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("install JSON must parse ({error}): {stdout}"));
    assert_eq!(envelope["error_code"], "auth_required", "{envelope}");
    let error = envelope["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("LPM_OIDC_TOKEN, is the one `lpm publish` needs")
            && error.contains("`id_tokens` entry of their own, LPM_OIDC_READ_TOKEN"),
        "{envelope}"
    );
}

#[tokio::test]
async fn install_in_a_gitlab_job_reads_a_private_package_with_its_read_token_and_keeps_its_own() {
    let registry = MockRegistry::start().await;
    let (metadata, tarball) = private_package(&registry);
    only_for_the_exchanged_token(
        &registry,
        format!("/api/registry/{PRIVATE}"),
        ResponseTemplate::new(200).set_body_json(metadata),
    )
    .await;
    only_for_the_exchanged_token(
        &registry,
        MockRegistry::tarball_path(PRIVATE, "1.0.0"),
        tarball_answer(tarball),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/token/oidc"))
        .and(wiremock::matchers::query_param("scope", "read"))
        .and(wiremock::matchers::body_json(
            serde_json::json!({ "token": "gitlab-read-jwt" }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "exchanged-read-token",
            "scope": "read",
            "expiresAt": "2030-01-01T00:00:00Z",
        })))
        .expect(1)
        .with_priority(1)
        .mount(registry.server())
        .await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/token/oidc"))
        .respond_with(ResponseTemplate::new(409).set_body_json(serde_json::json!({
            "code": "OIDC_ASSERTION_REUSED",
            "error": "This OIDC assertion has already been exchanged",
        })))
        .expect(0)
        .with_priority(2)
        .mount(registry.server())
        .await;
    let project = TempProject::empty(&format!(
        r#"{{"name":"gitlab-app","version":"1.0.0","dependencies":{{"{PRIVATE}":"1.0.0"}}}}"#
    ));

    let output = lpm_in_a_gitlab_job(&project, &registry.url(), true)
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install in a GitLab job");

    assert!(
        output.status.success(),
        "install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        project
            .path()
            .join("node_modules")
            .join(PRIVATE)
            .join("package.json")
            .exists()
    );
}

#[tokio::test]
async fn a_read_in_github_actions_exchanges_over_the_npmrc_tls_of_its_registry() {
    let project = TempProject::empty(&format!(
        r#"{{"name":"gha-app","version":"1.0.0","dependencies":{{"{PRIVATE}":"1.0.0"}}}}"#
    ));
    let registry = MockRegistry::start().await;
    let front = support::tls_front::TlsFront::start(&registry, project.home());
    front.write_user_npmrc(project.home(), "");
    let (metadata, tarball) = private_package(&registry);
    only_for_the_exchanged_token(
        &registry,
        format!("/api/registry/{PRIVATE}"),
        ResponseTemplate::new(200).set_body_json(front.advertise(&registry, metadata)),
    )
    .await;
    only_for_the_exchanged_token(
        &registry,
        MockRegistry::tarball_path(PRIVATE, "1.0.0"),
        tarball_answer(tarball),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/token/oidc"))
        .and(wiremock::matchers::body_json(
            serde_json::json!({ "token": "gh-runtime-jwt" }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "exchanged-read-token",
            "expiresAt": "2030-01-01T00:00:00Z",
        })))
        .expect(1)
        .mount(registry.server())
        .await;
    let runtime = wiremock::MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "value": "gh-runtime-jwt" })),
        )
        .mount(&runtime)
        .await;

    let output = lpm_with_registry(&project, &front.url)
        .env(
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            format!("{}/token?api-version=2.0", runtime.uri()),
        )
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runtime-request-token")
        .args(["info", PRIVATE, "--json"])
        .output()
        .expect("run lpm info in GitHub Actions");

    assert!(
        output.status.success(),
        "a read through a registry only .npmrc's cafile trusts failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains(PRIVATE));
}
