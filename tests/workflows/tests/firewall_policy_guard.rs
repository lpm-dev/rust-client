//! Approval for `[firewall.npm.policies]` settings that handle LPM Firewall
//! verdicts more leniently than the approved machine posture.

mod support;

use support::mock_registry::{MockRegistry, make_tarball};
use support::{
    TempProject, lpm_with_registry, write_npm_firewall_global_config_with_policies,
    write_signed_firewall_posture,
};
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, ResponseTemplate};

const VERDICTS_PATH: &str = "/api/registry/-/npm-firewall/verdicts";

fn allow_response(name: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(serde_json::json!({
        "requestId": "policy-guard",
        "policyMode": "enforce",
        "summary": { "total": 1, "allow": 1, "warn": 0, "block": 0, "unknown": 0, "matched": 0 },
        "decisions": [{
            "decisionId": name,
            "name": name,
            "version": "1.0.0",
            "action": "allow",
            "verdict": "clean",
            "reason": "clean",
            "matchSource": "none",
            "policyMode": "enforce",
            "enqueueScan": false
        }]
    }))
}

async fn registry_with_package(name: &str) -> MockRegistry {
    let mock = MockRegistry::start().await;
    mock.with_package(name, "1.0.0", &make_tarball(name, "1.0.0"))
        .await;
    mock
}

fn install(project: &TempProject, mock: &MockRegistry, name: &str) -> std::process::Output {
    lpm_with_registry(project, &mock.url())
        .args(["install", "--json", "--no-skills", &format!("{name}@1.0.0")])
        .output()
        .unwrap()
}

#[tokio::test]
async fn install_refuses_config_firewall_policy_looser_than_the_approved_policy() {
    let mock = registry_with_package("guarded-policy").await;
    Mock::given(method("POST"))
        .and(path(VERDICTS_PATH))
        .respond_with(allow_response("guarded-policy"))
        .expect(0)
        .mount(mock.server())
        .await;
    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    write_signed_firewall_posture(&project, "enforce", &[]);
    write_npm_firewall_global_config_with_policies(
        &project,
        "enforce",
        &[("lpm_ai_confirmed_malware", "allow")],
    );

    let output = install(&project, &mock, "guarded-policy");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!output.status.success(), "{stdout}");
    let envelope: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(envelope["error_code"], "security_approval_required");
    assert!(
        envelope["error"]["message"]
            .as_str()
            .unwrap()
            .contains("lpm_ai_confirmed_malware = allow (approved: block)"),
        "{envelope}"
    );
    assert_eq!(envelope["error"]["requested_scopes"][0], "firewall-disable");
    assert_eq!(
        envelope["error"]["suggested_command"],
        "lpm config firewall"
    );
    assert_eq!(envelope["next_steps"][0]["command"], "lpm config firewall");
    assert!(!project.file_exists("node_modules/guarded-policy/package.json"));
}

async fn install_sending_policy(
    name: &str,
    approved: &[(&str, &str)],
    config: &[(&str, &str)],
    expected_body: &[&str],
) {
    let mock = registry_with_package(name).await;
    let mut verdicts = Mock::given(method("POST")).and(path(VERDICTS_PATH));
    for fragment in expected_body {
        verdicts = verdicts.and(body_string_contains(*fragment));
    }
    verdicts
        .respond_with(allow_response(name))
        .expect(1)
        .mount(mock.server())
        .await;
    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    write_signed_firewall_posture(&project, "enforce", approved);
    write_npm_firewall_global_config_with_policies(&project, "enforce", config);

    let output = install(&project, &mock, name);

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(project.file_exists(&format!("node_modules/{name}/package.json")));
}

#[tokio::test]
async fn install_runs_the_default_policy_when_config_has_no_table_and_the_approved_one_is_looser() {
    install_sending_policy(
        "approved-policy",
        &[("lpm_ai_confirmed_malware", "allow")],
        &[],
        &[r#""lpmAiConfirmedMalware":"block""#],
    )
    .await;
}

#[tokio::test]
async fn install_keeps_a_stricter_approved_policy_when_config_has_no_table() {
    install_sending_policy(
        "strict-policy",
        &[("lpm_ai_agent_control_surface", "block")],
        &[],
        &[r#""lpmAiAgentControlSurface":"block""#],
    )
    .await;
}

#[tokio::test]
async fn install_sends_an_approved_looser_policy_the_config_asks_for() {
    install_sending_policy(
        "requested-policy",
        &[("lpm_ai_confirmed_malware", "allow")],
        &[("lpm_ai_confirmed_malware", "allow")],
        &[r#""lpmAiConfirmedMalware":"allow""#],
    )
    .await;
}

#[tokio::test]
async fn install_needs_no_policy_approval_where_the_approved_firewall_is_off() {
    let mock = registry_with_package("fresh-runner").await;
    Mock::given(method("POST"))
        .and(path(VERDICTS_PATH))
        .and(body_string_contains(r#""lpmAiConfirmedMalware":"allow""#))
        .respond_with(allow_response("fresh-runner"))
        .expect(1)
        .mount(mock.server())
        .await;
    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    write_npm_firewall_global_config_with_policies(
        &project,
        "enforce",
        &[("lpm_ai_confirmed_malware", "allow")],
    );

    let output = install(&project, &mock, "fresh-runner");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[tokio::test]
async fn install_keeps_a_stricter_approved_policy_a_partial_table_leaves_out() {
    install_sending_policy(
        "partial-policy",
        &[("lpm_ai_agent_control_surface", "block")],
        &[("lpm_ai_telemetry", "block")],
        &[
            r#""lpmAiAgentControlSurface":"block""#,
            r#""lpmAiTelemetry":"block""#,
        ],
    )
    .await;
}

#[tokio::test]
async fn telemetry_following_suspicious_keeps_an_approved_stricter_telemetry_action() {
    install_sending_policy(
        "inherited-policy",
        &[("lpm_ai_telemetry", "block")],
        &[("lpm_ai_suspicious", "warn")],
        &[r#""lpmAiTelemetry":"block""#, r#""lpmAiSuspicious":"warn""#],
    )
    .await;
}

#[tokio::test]
async fn telemetry_following_suspicious_keeps_the_approved_default_telemetry_action() {
    install_sending_policy(
        "inherited-default-policy",
        &[("lpm_ai_suspicious", "allow"), ("lpm_ai_telemetry", "warn")],
        &[("lpm_ai_suspicious", "allow")],
        &[r#""lpmAiTelemetry":"warn""#, r#""lpmAiSuspicious":"allow""#],
    )
    .await;
}

#[tokio::test]
async fn telemetry_follows_suspicious_down_to_an_approved_looser_telemetry_action() {
    install_sending_policy(
        "inherited-looser-policy",
        &[
            ("lpm_ai_suspicious", "allow"),
            ("lpm_ai_telemetry", "allow"),
        ],
        &[("lpm_ai_suspicious", "allow")],
        &[
            r#""lpmAiTelemetry":"allow""#,
            r#""lpmAiSuspicious":"allow""#,
        ],
    )
    .await;
}

/// The `policies` object the install sent with its verdict request.
async fn policies_sent_by_install(
    name: &str,
    approved: &[(&str, &str)],
    config: &[(&str, &str)],
) -> serde_json::Map<String, serde_json::Value> {
    let mock = registry_with_package(name).await;
    Mock::given(method("POST"))
        .and(path(VERDICTS_PATH))
        .respond_with(allow_response(name))
        .expect(1)
        .mount(mock.server())
        .await;
    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    write_signed_firewall_posture(&project, "enforce", approved);
    write_npm_firewall_global_config_with_policies(&project, "enforce", config);

    let output = install(&project, &mock, name);

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let requests = mock.server().received_requests().await.unwrap();
    let verdicts = requests
        .iter()
        .find(|request| request.url.path() == VERDICTS_PATH)
        .expect("the install asks for verdicts");
    let body: serde_json::Value = serde_json::from_slice(&verdicts.body).unwrap();
    body["policyProfile"]["policies"]
        .as_object()
        .cloned()
        .expect("the request carries the policy profile")
}

fn category_keys(policies: &serde_json::Map<String, serde_json::Value>) -> Vec<&str> {
    policies
        .keys()
        .map(String::as_str)
        .filter(|key| key.starts_with("lpmPolicy") || key.starts_with("lpmAiMalware"))
        .collect()
}

#[tokio::test]
async fn a_profile_that_sets_no_category_sends_none_so_its_malware_action_decides_them() {
    let policies = policies_sent_by_install(
        "upgraded-profile",
        &[("lpm_ai_confirmed_malware", "allow")],
        &[("lpm_ai_confirmed_malware", "allow")],
    )
    .await;

    assert_eq!(policies["lpmAiConfirmedMalware"], "allow");
    assert!(category_keys(&policies).is_empty(), "{policies:?}");
}

#[tokio::test]
async fn install_sends_only_the_categories_the_config_sets() {
    let categories = [
        ("lpm_policy_blocks", "warn"),
        ("lpm_policy_review_rule", "block"),
        ("lpm_ai_malware_typosquat", "warn"),
    ];

    let policies = policies_sent_by_install("categorized-profile", &categories, &categories).await;

    let mut sent = category_keys(&policies);
    sent.sort_unstable();
    assert_eq!(
        sent,
        [
            "lpmAiMalwareTyposquat",
            "lpmPolicyBlocks",
            "lpmPolicyReviewRule"
        ]
    );
    assert_eq!(policies["lpmPolicyBlocks"], "warn");
    assert_eq!(policies["lpmPolicyReviewRule"], "block");
    assert_eq!(policies["lpmAiMalwareTyposquat"], "warn");
}

#[tokio::test]
async fn install_keeps_an_approved_category_a_table_naming_only_its_parent_leaves_out() {
    let policies = policies_sent_by_install(
        "pinned-category",
        &[
            ("lpm_ai_confirmed_malware", "allow"),
            ("lpm_ai_malware_typosquat", "block"),
        ],
        &[("lpm_ai_confirmed_malware", "allow")],
    )
    .await;

    assert_eq!(policies["lpmAiConfirmedMalware"], "allow");
    assert_eq!(policies["lpmAiMalwareTyposquat"], "block");
    assert_eq!(category_keys(&policies), ["lpmAiMalwareTyposquat"]);
}

#[tokio::test]
async fn install_refuses_a_category_looser_than_the_approved_policy() {
    let mock = registry_with_package("loose-category").await;
    Mock::given(method("POST"))
        .and(path(VERDICTS_PATH))
        .respond_with(allow_response("loose-category"))
        .expect(0)
        .mount(mock.server())
        .await;
    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    write_signed_firewall_posture(&project, "enforce", &[]);
    write_npm_firewall_global_config_with_policies(
        &project,
        "enforce",
        &[("lpm_policy_sends_user_data", "allow")],
    );

    let output = install(&project, &mock, "loose-category");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!output.status.success(), "{stdout}");
    let envelope: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(envelope["error_code"], "security_approval_required");
    assert!(
        envelope["error"]["message"]
            .as_str()
            .unwrap()
            .contains("lpm_policy_sends_user_data = allow (approved: block)"),
        "{envelope}"
    );
}
