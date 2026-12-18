//! How an install opens its connection to LPM Firewall.
//!
//! A server isolate loads its flagged-package index on its first verdict
//! request, and a connection keeps reaching the same isolate. An install that
//! resolves packages opens the connection with an empty batch while it
//! resolves, so the verdict request after resolution finds the index loaded.
//! The warm-up decides nothing: a failed one changes neither the verdict nor
//! the report.

#[allow(unused_imports)]
use crate::support;

use std::sync::{Arc, Mutex};

use support::mock_registry::{MockRegistry, make_tarball};
use support::{TempProject, lpm_with_registry, write_npm_firewall_global_config};
use wiremock::matchers::{method, path};
use wiremock::{Mock, Request, Respond, ResponseTemplate};

const PACKAGE: &str = "firewall-connection-pkg";
const VERSION: &str = "1.0.0";

type Bodies = Arc<Mutex<Vec<serde_json::Value>>>;

/// Answers each verdict request for every package it names, or with
/// `verdict_status` when that is an error, and an empty batch with
/// `warm_up_status`.
#[derive(Clone)]
struct VerdictEndpoint {
    bodies: Bodies,
    action: &'static str,
    warm_up_status: u16,
    verdict_status: u16,
}

impl Respond for VerdictEndpoint {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: serde_json::Value =
            serde_json::from_slice(&request.body).expect("verdict request is JSON");
        let names: Vec<String> = body["packages"]
            .as_array()
            .map(|packages| {
                packages
                    .iter()
                    .filter_map(|package| package["name"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        self.bodies
            .lock()
            .expect("record verdict request")
            .push(body);
        if names.is_empty() {
            return ResponseTemplate::new(self.warm_up_status).set_body_json(serde_json::json!({
                "requestId": "warm-up",
                "policyMode": "product_default",
                "summary": { "total": 0, "allow": 0, "warn": 0, "block": 0, "unknown": 0, "matched": 0 },
                "decisions": []
            }));
        }
        if self.verdict_status != 200 {
            return ResponseTemplate::new(self.verdict_status)
                .insert_header("retry-after", "5")
                .set_body_json(serde_json::json!({
                    "error": "npm_firewall_kv_error",
                    "requestId": "verdict"
                }));
        }
        let total = names.len();
        let flagged = if self.action == "allow" { 0 } else { total };
        let decisions: Vec<serde_json::Value> = names
            .iter()
            .filter(|_| flagged > 0)
            .map(|name| {
                serde_json::json!({
                    "decisionId": name,
                    "name": name,
                    "version": VERSION,
                    "action": self.action,
                    "verdict": if self.action == "block" { "malicious" } else { "suspicious" },
                    "reason": "Local policy reason",
                    "matchSource": "package",
                    "policyMode": "product_default",
                    "enqueueScan": false
                })
            })
            .collect();
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "requestId": "verdict",
            "policyMode": "product_default",
            "summary": {
                "total": total,
                "allow": total - flagged,
                "warn": if self.action == "warn" { flagged } else { 0 },
                "block": if self.action == "block" { flagged } else { 0 },
                "unknown": 0,
                "matched": total
            },
            "decisions": decisions
        }))
    }
}

struct FirewallProject {
    project: TempProject,
    mock: MockRegistry,
    bodies: Bodies,
}

impl FirewallProject {
    async fn start(mode: &str, action: &'static str, warm_up_status: u16) -> Self {
        Self::serve(mode, action, warm_up_status, 200).await
    }

    async fn serve(
        mode: &str,
        action: &'static str,
        warm_up_status: u16,
        verdict_status: u16,
    ) -> Self {
        let project = TempProject::empty(&format!(
            r#"{{"name":"firewall-connection","version":"1.0.0","dependencies":{{"{PACKAGE}":"{VERSION}"}}}}"#
        ));
        write_npm_firewall_global_config(&project, mode);
        let mock = MockRegistry::start().await;
        mock.with_package(PACKAGE, VERSION, &make_tarball(PACKAGE, VERSION))
            .await;
        let bodies = Bodies::default();
        Mock::given(method("POST"))
            .and(path("/api/registry/-/npm-firewall/verdicts"))
            .respond_with(VerdictEndpoint {
                bodies: Arc::clone(&bodies),
                action,
                warm_up_status,
                verdict_status,
            })
            .with_priority(1)
            .mount(mock.server())
            .await;
        Self {
            project,
            mock,
            bodies,
        }
    }

    fn install(&self) -> std::process::Output {
        lpm_with_registry(&self.project, &self.mock.url())
            .env("LPM_TOKEN", "lpm_firewall_connection_test_token")
            .env("LPM_RETRY_BACKOFF_MS_OVERRIDE", "10")
            .args([
                "install",
                "--json",
                "--timing",
                "--policy",
                "deny",
                "--no-security-summary",
                "--no-skills",
            ])
            .output()
            .expect("spawn lpm install")
    }

    /// How many packages each verdict request named since the last call, in
    /// the order the requests arrived.
    fn take_requested_package_counts(&self) -> Vec<usize> {
        std::mem::take(&mut *self.bodies.lock().unwrap())
            .iter()
            .map(|body| body["packages"].as_array().map_or(0, Vec::len))
            .collect()
    }
}

fn succeeded(output: &std::process::Output) -> serde_json::Value {
    assert!(
        output.status.success(),
        "install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    serde_json::from_slice(&output.stdout).expect("install --json output")
}

#[tokio::test]
async fn resolving_install_warms_the_firewall_connection_before_its_verdict_request() {
    let project = FirewallProject::start("monitor", "allow", 200).await;

    succeeded(&project.install());

    assert_eq!(project.take_requested_package_counts(), [0, 1]);
}

#[tokio::test]
async fn lockfile_install_asks_for_its_verdicts_without_a_warm_up() {
    let project = FirewallProject::start("enforce", "allow", 200).await;
    succeeded(&project.install());
    std::fs::remove_dir_all(project.project.path().join("node_modules")).expect("drop tree");
    project.take_requested_package_counts();

    succeeded(&project.install());

    assert_eq!(project.take_requested_package_counts(), [1]);
}

#[tokio::test]
async fn failed_firewall_warm_up_leaves_the_monitor_report_unchanged() {
    let warmed = FirewallProject::start("monitor", "warn", 200).await;
    let failed = FirewallProject::start("monitor", "warn", 500).await;

    let warmed_report = succeeded(&warmed.install());
    let failed_report = succeeded(&failed.install());

    assert_eq!(failed.take_requested_package_counts(), [0, 1]);
    for field in ["checked_count", "warn_count", "block_count", "rpc_failed"] {
        assert_eq!(
            failed_report["timing"]["firewall"][field], warmed_report["timing"]["firewall"][field],
            "{field}: {failed_report:#}"
        );
    }
    assert_eq!(failed_report["timing"]["firewall"]["warn_count"], 1);
}

#[tokio::test]
async fn monitor_install_reports_why_its_verdict_request_failed() {
    let project = FirewallProject::serve("monitor", "allow", 200, 503).await;

    let report = succeeded(&project.install());

    let firewall = &report["security"]["firewall"];
    assert_eq!(firewall["rpc_failed"], true, "{report:#}");
    let reason = firewall["monitor_error"]
        .as_str()
        .unwrap_or_else(|| panic!("the failure has no reason: {report:#}"));
    assert!(
        reason.contains("503") && reason.contains("npm_firewall_kv_error"),
        "{reason}"
    );
}

#[tokio::test]
async fn failed_firewall_warm_up_still_blocks_in_enforce_mode() {
    let project = FirewallProject::start("enforce", "block", 500).await;

    let output = project.install();

    assert!(
        !output.status.success(),
        "a block verdict must stop the install\nstdout:\n{}",
        String::from_utf8_lossy(&output.stdout),
    );
    assert!(
        !project
            .project
            .path()
            .join("node_modules")
            .join(PACKAGE)
            .exists(),
        "a blocked package must not be installed"
    );
    assert_eq!(project.take_requested_package_counts().first(), Some(&0));
}

#[tokio::test]
async fn install_of_only_linked_packages_sends_no_firewall_warm_up() {
    let project = FirewallProject::start("monitor", "allow", 200).await;
    project.project.write_file(
        "package.json",
        r#"{"name":"firewall-connection","version":"1.0.0","dependencies":{"local-tool":"link:./local-tool"}}"#,
    );
    project.project.write_file(
        "local-tool/package.json",
        r#"{"name":"local-tool","version":"1.0.0"}"#,
    );

    succeeded(&project.install());

    assert!(project.take_requested_package_counts().is_empty());
}
