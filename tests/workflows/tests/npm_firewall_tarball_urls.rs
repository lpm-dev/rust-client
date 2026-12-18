//! LPM Firewall on dependencies declared as tarball URLs on the public npm
//! registry: the version the URL names is checked before it downloads, on a
//! fresh install, an install from `lpm.lock`, and `lpm fetch`.

#[allow(unused_imports)]
use crate::support;

use support::mock_registry::{MockRegistry, make_tarball};
use support::{
    TempProject, lpm_with_registry, write_npm_firewall_global_config, write_signed_firewall_bypass,
};
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, ResponseTemplate};

/// How many times `registry` served the npm registry's tarball of
/// `name@version`.
async fn npm_tarball_request_count(registry: &MockRegistry, name: &str, version: &str) -> usize {
    let tarball_path = format!("/{name}/-/{name}-{version}.tgz");
    registry
        .server()
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|request| request.url.path() == tarball_path)
        .count()
}

fn project_depending_on(name: &str, spec: &str) -> TempProject {
    TempProject::empty(
        &serde_json::json!({
            "name": "app",
            "version": "1.0.0",
            "dependencies": { name: spec },
        })
        .to_string(),
    )
}

fn run(project: &TempProject, registry: &MockRegistry, args: &[&str]) -> std::process::Output {
    lpm_with_registry(project, &registry.url())
        .args(args)
        .output()
        .unwrap()
}

fn combined(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn json(output: &std::process::Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {}", combined(output)))
}

#[tokio::test]
async fn an_npm_registry_tarball_url_lpm_firewall_blocks_stops_the_install_before_it_downloads() {
    let registry = MockRegistry::start().await;
    let url = registry
        .with_npm_registry_tarball("evil", "1.0.0", &make_tarball("evil", "1.0.0"))
        .await;
    registry.with_npm_firewall_block("evil", "1.0.0").await;
    let project = project_depending_on("evil", &url);
    write_npm_firewall_global_config(&project, "enforce");

    let output = run(&project, &registry, &["--json", "install", "--no-skills"]);

    assert!(!output.status.success(), "{}", combined(&output));
    assert_eq!(json(&output)["error_code"], "npm_firewall_blocked");
    assert_eq!(
        npm_tarball_request_count(&registry, "evil", "1.0.0").await,
        0
    );
    assert!(!project.path().join("node_modules/evil").exists());
}

#[tokio::test]
async fn lpm_firewall_checks_the_version_a_tarball_url_names_not_the_one_its_manifest_claims() {
    let registry = MockRegistry::start().await;
    let url = registry
        .with_npm_registry_tarball("evil", "1.0.0", &make_tarball("nice", "1.0.0"))
        .await;
    registry.with_npm_firewall_block("evil", "1.0.0").await;
    let project = project_depending_on("nice", &url);
    write_npm_firewall_global_config(&project, "enforce");

    let output = run(&project, &registry, &["--json", "install", "--no-skills"]);

    assert!(!output.status.success(), "{}", combined(&output));
    assert_eq!(json(&output)["error_code"], "npm_firewall_blocked");
    assert_eq!(
        npm_tarball_request_count(&registry, "evil", "1.0.0").await,
        0
    );
}

#[tokio::test]
async fn a_reinstall_with_a_lockfile_still_checks_its_npm_registry_tarball_urls() {
    let registry = MockRegistry::start().await;
    let url = registry
        .with_npm_registry_tarball("evil", "1.0.0", &make_tarball("evil", "1.0.0"))
        .await;
    let project = project_depending_on("evil", &url);
    let unchecked = run(&project, &registry, &["install", "--no-skills"]);
    assert!(unchecked.status.success(), "{}", combined(&unchecked));
    assert!(project.path().join("lpm.lock").exists());
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    registry.with_npm_firewall_block("evil", "1.0.0").await;
    write_npm_firewall_global_config(&project, "enforce");

    let output = run(&project, &registry, &["--json", "install", "--no-skills"]);

    assert!(!output.status.success(), "{}", combined(&output));
    assert_eq!(json(&output)["error_code"], "npm_firewall_blocked");
    assert!(!project.path().join("node_modules/evil").exists());
}

#[tokio::test]
async fn monitor_mode_reports_an_npm_registry_tarball_url_with_the_install() {
    let registry = MockRegistry::start().await;
    let url = registry
        .with_npm_registry_tarball("evil", "1.0.0", &make_tarball("evil", "1.0.0"))
        .await;
    registry.with_npm_firewall_block("evil", "1.0.0").await;
    let project = project_depending_on("evil", &url);
    write_npm_firewall_global_config(&project, "monitor");

    let output = run(&project, &registry, &["--json", "install", "--no-skills"]);

    assert!(output.status.success(), "{}", combined(&output));
    let firewall = &json(&output)["security"]["firewall"];
    assert_eq!(firewall["checked_count"], 1, "{firewall}");
    assert_eq!(firewall["block_count"], 1, "{firewall}");
    assert!(project.path().join("node_modules/evil").exists());
}

#[tokio::test]
async fn a_clean_npm_registry_tarball_url_installs_with_lpm_firewall_enforcing() {
    let registry = MockRegistry::start().await;
    let url = registry
        .with_npm_registry_tarball("fine", "1.0.0", &make_tarball("fine", "1.0.0"))
        .await;
    registry
        .with_npm_firewall_allow_expected("fine", "1.0.0", 1..=2)
        .await;
    let project = project_depending_on("fine", &url);
    write_npm_firewall_global_config(&project, "enforce");

    let output = run(&project, &registry, &["--json", "install", "--no-skills"]);

    assert!(output.status.success(), "{}", combined(&output));
    let firewall = &json(&output)["security"]["firewall"];
    assert_eq!(firewall["checked_count"], 1, "{firewall}");
    assert_eq!(firewall["block_count"], 0, "{firewall}");
    assert!(project.path().join("node_modules/fine").exists());
}

#[tokio::test]
async fn fetch_checks_the_version_a_locked_tarball_url_names() {
    let registry = MockRegistry::start().await;
    let url = registry
        .with_npm_registry_tarball("evil", "1.0.0", &make_tarball("nice", "1.0.0"))
        .await;
    let installed = project_depending_on("nice", &url);
    let unchecked = run(&installed, &registry, &["install", "--no-skills"]);
    assert!(unchecked.status.success(), "{}", combined(&unchecked));
    let project = TempProject::empty(&installed.read_file("package.json"));
    project.write_file("lpm.lock", &installed.read_file("lpm.lock"));
    let downloads_before = npm_tarball_request_count(&registry, "evil", "1.0.0").await;
    registry.with_npm_firewall_block("evil", "1.0.0").await;
    write_npm_firewall_global_config(&project, "enforce");

    let output = run(&project, &registry, &["--json", "fetch"]);

    assert!(!output.status.success(), "{}", combined(&output));
    assert_eq!(json(&output)["error_code"], "npm_firewall_blocked");
    assert_eq!(
        npm_tarball_request_count(&registry, "evil", "1.0.0").await,
        downloads_before
    );
}

#[tokio::test]
async fn an_npm_registry_url_naming_no_version_is_refused_while_lpm_firewall_enforces() {
    let registry = MockRegistry::start().await;
    registry
        .with_npm_registry_tarball("evil", "1.0.0", &make_tarball("evil", "1.0.0"))
        .await;
    let project = project_depending_on("evil", "https://registry.npmjs.org/evil/-/evil-latest.tgz");
    write_npm_firewall_global_config(&project, "enforce");

    let output = run(&project, &registry, &["install", "--no-skills"]);

    assert!(!output.status.success(), "{}", combined(&output));
    assert!(
        combined(&output).contains("its path names no npm package version"),
        "{}",
        combined(&output)
    );
}

/// LPM Firewall blocking `name@1.0.0` every time it is asked.
async fn firewall_blocking(registry: &MockRegistry, name: &str) {
    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .and(body_string_contains(format!("\"name\":\"{name}\"")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "requestId": "tarball-bypass",
            "policyMode": "enforce",
            "summary": { "total": 1, "allow": 0, "warn": 0, "block": 1, "unknown": 0, "matched": 1 },
            "decisions": [{
                "decisionId": format!("tarball-bypass:{name}"),
                "name": name,
                "version": "1.0.0",
                "action": "block",
                "verdict": "suspicious",
                "reason": "test blocked package",
                "matchSource": "package",
                "policyMode": "enforce",
                "enqueueScan": false,
                "policy": { "group": "lpm_ai_agent_control_surface" }
            }]
        })))
        .mount(registry.server())
        .await;
}

#[tokio::test]
async fn a_bypass_rule_lets_a_blocked_npm_registry_tarball_url_install_and_the_report_names_it() {
    let registry = MockRegistry::start().await;
    let url = registry
        .with_npm_registry_tarball("agent-tool", "1.0.0", &make_tarball("agent-tool", "1.0.0"))
        .await;
    firewall_blocking(&registry, "agent-tool").await;
    let project = project_depending_on("agent-tool", &url);
    write_npm_firewall_global_config(&project, "enforce");
    write_signed_firewall_bypass(
        &project,
        &[serde_json::json!({
            "id": "fwb_tarball",
            "spec": "agent-tool",
            "scope": "global",
            "added_at": "2026-11-25T10:00:00Z",
        })],
    );

    let output = run(&project, &registry, &["--json", "install", "--no-skills"]);

    assert!(output.status.success(), "{}", combined(&output));
    let firewall = &json(&output)["security"]["firewall"];
    assert_eq!(firewall["bypassed_count"], 1, "{firewall}");
    assert_eq!(firewall["bypassed"][0]["name"], "agent-tool", "{firewall}");
    assert!(project.path().join("node_modules/agent-tool").exists());
}

/// `project` installed with the firewalls off: `lpm.lock` pins `name`'s
/// tarball URL and the store holds it, so an `--offline` install replays it.
fn installed_offline_ready(project: &TempProject, registry: &MockRegistry) {
    let output = run(project, registry, &["install", "--no-skills"]);
    assert!(output.status.success(), "{}", combined(&output));
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
}

#[tokio::test]
async fn an_offline_replay_reports_a_locked_npm_registry_tarball_url_in_monitor_mode() {
    let registry = MockRegistry::start().await;
    let url = registry
        .with_npm_registry_tarball("fine", "1.0.0", &make_tarball("fine", "1.0.0"))
        .await;
    let project = project_depending_on("fine", &url);
    installed_offline_ready(&project, &registry);
    write_npm_firewall_global_config(&project, "monitor");

    let output = run(
        &project,
        &registry,
        &["--json", "install", "--offline", "--no-skills"],
    );

    assert!(output.status.success(), "{}", combined(&output));
    let firewall = &json(&output)["security"]["firewall"];
    assert_eq!(firewall["checked_count"], 1, "{firewall}");
    assert_eq!(firewall["offline_skipped"], true, "{firewall}");
}

#[tokio::test]
async fn an_offline_replay_refuses_a_locked_npm_url_naming_no_version_while_lpm_firewall_enforces()
{
    let registry = MockRegistry::start().await;
    let tarball = make_tarball("evil", "1.0.0");
    Mock::given(method("GET"))
        .and(path("/evil/-/evil-latest.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(registry.server())
        .await;
    let project = project_depending_on("evil", "https://registry.npmjs.org/evil/-/evil-latest.tgz");
    installed_offline_ready(&project, &registry);
    write_npm_firewall_global_config(&project, "enforce");

    let output = run(
        &project,
        &registry,
        &["install", "--offline", "--no-skills"],
    );

    assert!(!output.status.success(), "{}", combined(&output));
    assert!(
        combined(&output).contains("its path names no npm package version"),
        "{}",
        combined(&output)
    );
    assert!(!project.path().join("node_modules/evil").exists());
}

#[tokio::test]
async fn a_bypass_is_not_reported_when_socket_dev_then_blocks_the_same_url() {
    let registry = MockRegistry::start().await;
    let url = registry
        .with_npm_registry_tarball("agent-tool", "1.0.0", &make_tarball("agent-tool", "1.0.0"))
        .await;
    firewall_blocking(&registry, "agent-tool").await;
    let socket = wiremock::MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v0/organizations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "organizations": { "org-1": { "slug": "acme" } }
        })))
        .mount(&socket)
        .await;
    Mock::given(method("POST"))
        .and(path("/v0/orgs/acme/purl"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(
                serde_json::json!({
                    "type": "npm",
                    "name": "agent-tool",
                    "version": "1.0.0",
                    "alerts": [{ "type": "malware", "action": "error" }],
                })
                .to_string(),
            ),
        )
        .mount(&socket)
        .await;
    let project = project_depending_on("agent-tool", &url);
    write_npm_firewall_global_config(&project, "enforce");
    let config = project.home().join(".lpm/config.toml");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str("\n[socket]\nfirewall = true\n");
    std::fs::write(&config, text).unwrap();
    write_signed_firewall_bypass(
        &project,
        &[serde_json::json!({
            "id": "fwb_tarball",
            "spec": "agent-tool",
            "scope": "global",
            "added_at": "2026-11-25T10:00:00Z",
        })],
    );

    let output = lpm_with_registry(&project, &registry.url())
        .args(["--json", "install", "--no-skills"])
        .env("LPM_SOCKET_API_URL", format!("{}/v0", socket.uri()))
        .env("SOCKET_CLI_API_TOKEN", "socket-token")
        .env_remove("SOCKET_SECURITY_API_TOKEN")
        .output()
        .unwrap();

    assert!(!output.status.success(), "{}", combined(&output));
    let envelope = json(&output);
    assert_eq!(envelope["error_code"], "socket_firewall_blocked");
    assert!(
        envelope.get("security").is_none(),
        "nothing downloaded, so no bypass is reported: {envelope:#}"
    );
    assert_eq!(
        npm_tarball_request_count(&registry, "agent-tool", "1.0.0").await,
        0
    );
}

#[tokio::test]
async fn a_block_after_a_bypassed_tarball_url_lists_the_bypass_once() {
    let registry = MockRegistry::start().await;
    let url = registry
        .with_npm_registry_tarball("agent-tool", "1.0.0", &make_tarball("agent-tool", "1.0.0"))
        .await;
    registry
        .with_package("evil", "1.0.0", &make_tarball("evil", "1.0.0"))
        .await;
    firewall_blocking(&registry, "agent-tool").await;
    let decision = |name: &str| {
        serde_json::json!({
            "decisionId": format!("tarball-bypass:{name}"),
            "name": name,
            "version": "1.0.0",
            "action": "block",
            "verdict": "suspicious",
            "reason": "test blocked package",
            "matchSource": "package",
            "policyMode": "enforce",
            "enqueueScan": false,
            "policy": { "group": "lpm_ai_agent_control_surface" }
        })
    };
    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .and(body_string_contains("\"name\":\"evil\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "requestId": "tarball-bypass-both",
            "policyMode": "enforce",
            "summary": { "total": 2, "allow": 0, "warn": 0, "block": 2, "unknown": 0, "matched": 2 },
            "decisions": [decision("agent-tool"), decision("evil")]
        })))
        .with_priority(1)
        .mount(registry.server())
        .await;
    let project = TempProject::empty(
        &serde_json::json!({
            "name": "app",
            "version": "1.0.0",
            "dependencies": { "agent-tool": url, "evil": "1.0.0" },
        })
        .to_string(),
    );
    write_npm_firewall_global_config(&project, "enforce");
    write_signed_firewall_bypass(
        &project,
        &[serde_json::json!({
            "id": "fwb_tarball",
            "spec": "agent-tool",
            "scope": "global",
            "added_at": "2026-11-25T10:00:00Z",
        })],
    );

    let output = lpm_with_registry(&project, &registry.url())
        .args(["--json", "install", "--no-skills"])
        .env("LPM_GREEDY_FUSION", "0")
        .output()
        .unwrap();

    assert!(!output.status.success(), "{}", combined(&output));
    let envelope = json(&output);
    assert_eq!(
        envelope["error_code"], "npm_firewall_blocked",
        "{envelope:#}"
    );
    assert_eq!(
        envelope["error"]["bypassed"][0]["name"], "agent-tool",
        "{envelope:#}"
    );
    assert!(
        envelope.get("security").is_none(),
        "the block lists the bypass itself: {envelope:#}"
    );
}
