//! How often LPM Firewall monitor mode asks for verdicts in a workspace.
//!
//! Every workspace member installs the packages it depends on, and members
//! share most of them. One command asks about each package once, whichever
//! member gets there first, and later commands within the cache lifetime reuse
//! the answers every member wrote.

#[allow(unused_imports)]
use crate::support;

use std::sync::{Arc, Mutex};

use support::mock_registry::{MockRegistry, make_tarball};
use support::{TempProject, lpm_with_registry, write_npm_firewall_global_config};
use wiremock::matchers::{method, path};
use wiremock::{Mock, Request, Respond, ResponseTemplate};

const SHARED: [&str; 3] = ["monitor-shared-a", "monitor-shared-b", "monitor-shared-c"];
const VERSION: &str = "1.0.0";
const MEMBERS: [&str; 4] = ["alpha", "beta", "gamma", "delta"];

fn own_package(member: &str) -> String {
    format!("monitor-only-{member}")
}

type Bodies = Arc<Mutex<Vec<String>>>;

#[derive(Clone)]
struct RecordVerdictRequest {
    bodies: Bodies,
}

impl Respond for RecordVerdictRequest {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: serde_json::Value =
            serde_json::from_slice(&request.body).expect("verdict request is JSON");
        let total = body["packages"].as_array().map_or(0, Vec::len);
        self.bodies
            .lock()
            .expect("record verdict request")
            .push(String::from_utf8_lossy(&request.body).into_owned());
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "requestId": "monitor-cache",
            "policyMode": "monitor",
            "summary": {
                "total": total, "allow": total, "warn": 0, "block": 0, "unknown": 0, "matched": total
            },
            "decisions": []
        }))
    }
}

struct MonitorWorkspace {
    project: TempProject,
    mock: MockRegistry,
    bodies: Bodies,
}

impl MonitorWorkspace {
    async fn start() -> Self {
        let project = TempProject::empty(
            r#"{"name":"monitor-cache-root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
        );
        let shared_dependencies = SHARED
            .iter()
            .map(|name| format!(r#""{name}":"{VERSION}""#))
            .collect::<Vec<_>>()
            .join(",");
        for member in MEMBERS {
            let dependencies = format!(
                r#"{shared_dependencies},"{}":"{VERSION}""#,
                own_package(member)
            );
            project.write_file(
                &format!("packages/{member}/package.json"),
                &format!(
                    r#"{{"name":"@monitor-cache/{member}","version":"1.0.0","private":true,"dependencies":{{{dependencies}}}}}"#
                ),
            );
        }
        write_npm_firewall_global_config(&project, "monitor");

        let mock = MockRegistry::start().await;
        for name in SHARED
            .iter()
            .map(|name| name.to_string())
            .chain(MEMBERS.iter().map(|member| own_package(member)))
        {
            mock.with_package(&name, VERSION, &make_tarball(&name, VERSION))
                .await;
        }
        let bodies = Bodies::default();
        Mock::given(method("POST"))
            .and(path("/api/registry/-/npm-firewall/verdicts"))
            .respond_with(RecordVerdictRequest {
                bodies: Arc::clone(&bodies),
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

    fn install(&self) {
        self.run(&["install"]);
    }

    fn run(&self, command: &[&str]) {
        let output = lpm_with_registry(&self.project, &self.mock.url())
            .env("LPM_TOKEN", "lpm_monitor_cache_test_token")
            .args(command)
            .args(["--policy", "deny", "--no-security-summary", "--no-skills"])
            .output()
            .expect("spawn lpm");
        assert!(
            output.status.success(),
            "{command:?} failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    fn remove_installed_trees(&self) {
        let _ = std::fs::remove_dir_all(self.project.path().join("node_modules"));
        for member in MEMBERS {
            let _ = std::fs::remove_dir_all(
                self.project
                    .path()
                    .join("packages")
                    .join(member)
                    .join("node_modules"),
            );
        }
    }

    /// How many verdict requests named each package since the last call.
    fn take_requests_per_package(&self) -> Vec<(String, usize)> {
        let bodies = std::mem::take(&mut *self.bodies.lock().unwrap());
        SHARED
            .iter()
            .map(|name| name.to_string())
            .chain(MEMBERS.iter().map(|member| own_package(member)))
            .map(|name| {
                let needle = format!("\"name\":\"{name}\"");
                let requests = bodies
                    .iter()
                    .map(|body| body.matches(&needle).count())
                    .sum();
                (name, requests)
            })
            .collect()
    }
}

#[tokio::test]
async fn recursive_monitor_lockfile_install_asks_once_for_each_package_its_members_share() {
    let workspace = MonitorWorkspace::start().await;
    workspace.install();
    workspace.remove_installed_trees();
    std::fs::remove_dir_all(workspace.project.cache_dir()).expect("drop cached verdicts");
    workspace.take_requests_per_package();

    workspace.install();

    for (name, requests) in workspace.take_requests_per_package() {
        assert_eq!(
            requests, 1,
            "a lockfile install should ask about {name} once, however many members share it"
        );
    }
}

#[tokio::test]
async fn recursive_monitor_rerun_within_the_cache_lifetime_asks_for_no_verdicts() {
    let workspace = MonitorWorkspace::start().await;
    workspace.install();
    workspace.remove_installed_trees();
    std::fs::remove_file(workspace.project.path().join("lpm.lock")).expect("remove lockfile");
    workspace.take_requests_per_package();

    workspace.install();

    for (name, requests) in workspace.take_requests_per_package() {
        assert_eq!(
            requests, 0,
            "every member's verdicts must survive in the cache, but {name} was asked again"
        );
    }
}

#[tokio::test]
async fn filtered_install_of_a_package_into_several_members_asks_once_for_each_package_they_share()
{
    let workspace = MonitorWorkspace::start().await;
    workspace.install();
    std::fs::remove_dir_all(workspace.project.cache_dir()).expect("drop cached verdicts");
    workspace
        .mock
        .with_package(
            "monitor-added",
            VERSION,
            &make_tarball("monitor-added", VERSION),
        )
        .await;
    workspace.take_requests_per_package();

    let filters: Vec<String> = MEMBERS
        .iter()
        .map(|member| format!("@monitor-cache/{member}"))
        .collect();
    let mut command = vec!["install", "monitor-added@1.0.0"];
    for filter in &filters {
        command.extend(["--filter", filter.as_str()]);
    }
    workspace.run(&command);

    for (name, requests) in workspace.take_requests_per_package() {
        if SHARED.contains(&name.as_str()) {
            assert_eq!(
                requests, 1,
                "members installing together should ask about {name} once"
            );
        }
    }
}
