//! The Socket.dev firewall on install, global install and download: what it
//! blocks, warns about and leaves unchecked, how it shares the install line
//! with LPM Firewall, and the approval turning it off needs.

mod support;

use support::mock_registry::{MockRegistry, make_tarball};
use support::{TempProject, lpm, lpm_with_registry, write_npm_firewall_global_config};
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SOCKET_TOKEN: &str = "socket-firewall-token";

fn config_path(project: &TempProject) -> std::path::PathBuf {
    project.home().join(".lpm/config.toml")
}

/// Turns the Socket.dev firewall on in the user config, keeping what is
/// already there.
fn turn_socket_firewall_on(project: &TempProject) {
    let path = config_path(project);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut config = std::fs::read_to_string(&path).unwrap_or_default();
    config.push_str("\n[socket]\nfirewall = true\n");
    std::fs::write(path, config).unwrap();
}

/// A Socket.dev row reporting `alerts`, each an alert type and the action
/// the organization's policy takes on it.
fn socket_row(name: &str, version: &str, alerts: &[(&str, &str)]) -> String {
    serde_json::json!({
        "type": "npm",
        "name": name,
        "version": version,
        "alerts": alerts
            .iter()
            .map(|(kind, action)| serde_json::json!({ "type": kind, "action": action, "severity": "critical" }))
            .collect::<Vec<_>>(),
    })
    .to_string()
}

async fn socket_api(response: ResponseTemplate) -> MockServer {
    let server = MockServer::start().await;
    let bearer = format!("Bearer {SOCKET_TOKEN}");
    Mock::given(method("GET"))
        .and(path("/v0/organizations"))
        .and(header("authorization", bearer.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "organizations": { "org-1": { "slug": "acme" } }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v0/orgs/acme/purl"))
        .and(query_param("actions", "error,warn"))
        .and(header("authorization", bearer.as_str()))
        .respond_with(response)
        .mount(&server)
        .await;
    server
}

async fn socket_answering(rows: &[String]) -> MockServer {
    socket_api(ResponseTemplate::new(200).set_body_raw(rows.join("\n"), "application/x-ndjson"))
        .await
}

/// The PURLs each package lookup `socket` received asked about, in order.
async fn socket_lookups(socket: &MockServer) -> Vec<Vec<String>> {
    socket
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|request| request.method.as_str() == "POST")
        .map(|request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            body["components"]
                .as_array()
                .unwrap()
                .iter()
                .map(|component| component["purl"].as_str().unwrap().to_string())
                .collect()
        })
        .collect()
}

async fn registry_with(names: &[&str]) -> MockRegistry {
    let registry = MockRegistry::start().await;
    for name in names {
        registry
            .with_package(name, "1.0.0", &make_tarball(name, "1.0.0"))
            .await;
    }
    registry
}

/// `lpm <args>` against `registry`, with `socket` as Socket.dev's API and,
/// when given, `token` as the Socket.dev token in the environment.
fn run(
    project: &TempProject,
    registry: &MockRegistry,
    socket: &MockServer,
    token: Option<&str>,
    args: &[&str],
) -> std::process::Output {
    let mut command = lpm_with_registry(project, &registry.url());
    command
        .args(args)
        .env("LPM_SOCKET_API_URL", format!("{}/v0", socket.uri()))
        .env_remove("SOCKET_CLI_API_TOKEN")
        .env_remove("SOCKET_SECURITY_API_TOKEN");
    if let Some(token) = token {
        command.env("SOCKET_CLI_API_TOKEN", token);
    }
    command.output().unwrap()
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
async fn the_firewall_checks_every_npm_package_in_one_request_and_marks_the_install_line() {
    let registry = registry_with(&["clean-a", "clean-b"]).await;
    let socket = socket_answering(&[
        socket_row("clean-a", "1.0.0", &[]),
        socket_row("clean-b", "1.0.0", &[]),
    ])
    .await;
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    turn_socket_firewall_on(&project);

    let output = run(
        &project,
        &registry,
        &socket,
        Some(SOCKET_TOKEN),
        &["install", "clean-a@1.0.0", "clean-b@1.0.0", "--no-skills"],
    );

    assert!(output.status.success(), "{}", combined(&output));
    let text = combined(&output);
    assert!(
        text.contains("Installing 2 packages - Socket.dev Firewall active"),
        "{text}"
    );
    assert!(!text.contains("LPM Firewall"), "{text}");
    let mut lookups = socket_lookups(&socket).await;
    assert_eq!(lookups.len(), 1);
    lookups[0].sort();
    assert_eq!(
        lookups[0],
        ["pkg:npm/clean-a@1.0.0", "pkg:npm/clean-b@1.0.0"]
    );
}

#[tokio::test]
async fn a_version_the_policy_blocks_stops_the_install_before_it_downloads() {
    let registry = registry_with(&["evil"]).await;
    let socket = socket_answering(&[socket_row("evil", "1.0.0", &[("malware", "error")])]).await;
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    turn_socket_firewall_on(&project);

    let output = run(
        &project,
        &registry,
        &socket,
        Some(SOCKET_TOKEN),
        &["--json", "install", "evil@1.0.0", "--no-skills"],
    );

    assert!(!output.status.success(), "{}", combined(&output));
    let envelope = json(&output);
    insta::assert_json_snapshot!("socket_firewall_block_json_envelope", envelope);
    assert_eq!(registry.tarball_request_count("evil", "1.0.0").await, 0);
    assert!(!project.path().join("node_modules/evil").exists());
}

#[tokio::test]
async fn a_blocked_version_is_named_with_its_alerts_and_its_socket_dev_page() {
    let registry = registry_with(&["evil"]).await;
    let socket = socket_answering(&[socket_row(
        "evil",
        "1.0.0",
        &[("malware", "error"), ("criticalCVE", "warn")],
    )])
    .await;
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    turn_socket_firewall_on(&project);

    let output = run(
        &project,
        &registry,
        &socket,
        Some(SOCKET_TOKEN),
        &["install", "evil@1.0.0", "--no-skills"],
    );

    assert!(!output.status.success());
    let text = combined(&output);
    assert!(text.contains("Blocked by Socket.dev Firewall"), "{text}");
    assert!(text.contains("evil@1.0.0 - malware"), "{text}");
    assert!(
        text.contains("https://socket.dev/npm/package/evil/overview/1.0.0"),
        "{text}"
    );
}

#[tokio::test]
async fn a_version_the_policy_warns_about_installs_with_the_warning() {
    let registry = registry_with(&["old"]).await;
    let socket = socket_answering(&[socket_row("old", "1.0.0", &[("criticalCVE", "warn")])]).await;
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    turn_socket_firewall_on(&project);

    let human = run(
        &project,
        &registry,
        &socket,
        Some(SOCKET_TOKEN),
        &["install", "old@1.0.0", "--no-skills"],
    );

    assert!(human.status.success(), "{}", combined(&human));
    let text = combined(&human);
    assert!(text.contains("Socket.dev warns about 1 package:"), "{text}");
    assert!(text.contains("old@1.0.0 - criticalCVE"), "{text}");
    assert!(project.path().join("node_modules/old").exists());

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let report = run(
        &project,
        &registry,
        &socket,
        Some(SOCKET_TOKEN),
        &["--json", "install", "--force", "--no-skills"],
    );
    assert!(report.status.success(), "{}", combined(&report));
    insta::assert_json_snapshot!(
        "socket_firewall_warned_security_section",
        json(&report)["security"]["socket_firewall"]
    );
}

#[tokio::test]
async fn both_firewalls_share_one_install_line() {
    let registry = registry_with(&["clean"]).await;
    registry.with_npm_firewall_allow("clean", "1.0.0").await;
    let socket = socket_answering(&[socket_row("clean", "1.0.0", &[])]).await;
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_npm_firewall_global_config(&project, "enforce");
    turn_socket_firewall_on(&project);

    let output = run(
        &project,
        &registry,
        &socket,
        Some(SOCKET_TOKEN),
        &["install", "clean@1.0.0", "--no-skills"],
    );

    assert!(output.status.success(), "{}", combined(&output));
    assert!(
        combined(&output)
            .contains("Installing 1 package - 🔥 LPM Firewall + Socket.dev Firewall active"),
        "{}",
        combined(&output)
    );
}

#[tokio::test]
async fn without_a_token_the_install_says_nothing_is_checked_and_asks_nothing() {
    let registry = registry_with(&["clean"]).await;
    let socket = socket_answering(&[socket_row("clean", "1.0.0", &[])]).await;
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    turn_socket_firewall_on(&project);

    let output = run(
        &project,
        &registry,
        &socket,
        None,
        &["install", "clean@1.0.0", "--no-skills"],
    );

    assert!(output.status.success(), "{}", combined(&output));
    let text = combined(&output);
    assert!(
        text.contains(
            "Socket.dev Firewall is on, but no Socket.dev token is set; packages aren't checked (run `lpm login --socket`)"
        ),
        "{text}"
    );
    assert!(!text.contains("Socket.dev Firewall active"), "{text}");
    assert!(socket.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn when_socket_dev_cannot_answer_the_install_goes_on_and_says_what_went_unchecked() {
    let registry = registry_with(&["clean"]).await;
    let socket = socket_api(ResponseTemplate::new(503)).await;
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    turn_socket_firewall_on(&project);

    let output = run(
        &project,
        &registry,
        &socket,
        Some(SOCKET_TOKEN),
        &["install", "clean@1.0.0", "--no-skills"],
    );

    assert!(output.status.success(), "{}", combined(&output));
    let text = combined(&output);
    assert!(
        text.contains("Socket.dev Firewall couldn't check 1 package: Socket.dev answered 503"),
        "{text}"
    );
    assert!(project.path().join("node_modules/clean").exists());
}

#[tokio::test]
async fn a_later_install_within_the_hour_asks_only_about_versions_it_has_no_answer_for() {
    let registry = registry_with(&["first", "second"]).await;
    let socket = socket_answering(&[
        socket_row("first", "1.0.0", &[]),
        socket_row("second", "1.0.0", &[]),
    ])
    .await;
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    turn_socket_firewall_on(&project);

    for args in [
        &["install", "first@1.0.0", "--no-skills"][..],
        &["install", "second@1.0.0", "--no-skills"][..],
    ] {
        let output = run(&project, &registry, &socket, Some(SOCKET_TOKEN), args);
        assert!(output.status.success(), "{}", combined(&output));
    }

    assert_eq!(
        socket_lookups(&socket).await,
        [
            vec!["pkg:npm/first@1.0.0".to_string()],
            vec!["pkg:npm/second@1.0.0".to_string()],
        ]
    );
}

#[tokio::test]
async fn turning_the_firewall_off_for_one_run_needs_the_approval_the_posture_asks_for() {
    let registry = registry_with(&["clean"]).await;
    let socket = socket_answering(&[socket_row("clean", "1.0.0", &[])]).await;
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    lpm(&project)
        .args(["config", "set", "socket.firewall", "true"])
        .assert()
        .success();

    let mut command = lpm_with_registry(&project, &registry.url());
    let output = command
        .args(["--json", "install", "clean@1.0.0", "--no-skills"])
        .env("LPM_SOCKET_API_URL", format!("{}/v0", socket.uri()))
        .env("SOCKET_CLI_API_TOKEN", SOCKET_TOKEN)
        .env("LPM_SOCKET_FIREWALL", "0")
        .output()
        .unwrap();

    let envelope = support::assertions::assert_security_approval_required(&output);
    assert_eq!(
        envelope["error"]["requested_scopes"],
        serde_json::json!(["socket-firewall-disable"])
    );
    assert!(!project.path().join("node_modules/clean").exists());
}

#[tokio::test]
async fn download_refuses_a_version_the_policy_blocks() {
    let registry = registry_with(&["evil"]).await;
    let socket = socket_answering(&[socket_row("evil", "1.0.0", &[("malware", "error")])]).await;
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    turn_socket_firewall_on(&project);

    let output = run(
        &project,
        &registry,
        &socket,
        Some(SOCKET_TOKEN),
        &["--json", "download", "evil@1.0.0"],
    );

    assert!(!output.status.success(), "{}", combined(&output));
    assert_eq!(json(&output)["error_code"], "socket_firewall_blocked");
    assert_eq!(registry.tarball_request_count("evil", "1.0.0").await, 0);
}

#[tokio::test]
async fn a_global_install_is_checked_too() {
    let registry = registry_with(&["evil-tool"]).await;
    let socket =
        socket_answering(&[socket_row("evil-tool", "1.0.0", &[("malware", "error")])]).await;
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    turn_socket_firewall_on(&project);

    let output = run(
        &project,
        &registry,
        &socket,
        Some(SOCKET_TOKEN),
        &["--json", "install", "-g", "evil-tool@1.0.0"],
    );

    assert!(!output.status.success(), "{}", combined(&output));
    assert_eq!(json(&output)["error_code"], "socket_firewall_blocked");
    assert_eq!(
        registry.tarball_request_count("evil-tool", "1.0.0").await,
        0
    );
}
