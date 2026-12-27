//! Opt-in timeline artifacts preserve install output and failure behavior.
#[allow(unused_imports)]
use crate::support;

use support::mock_registry::{MockRegistry, make_tarball};
use support::{TempProject, lpm, lpm_with_registry};

fn artifacts(directory: &std::path::Path) -> Vec<serde_json::Value> {
    std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap()).unwrap()
        })
        .collect()
}

fn assert_link_materialization_timeline(records: &[serde_json::Value]) -> &serde_json::Value {
    let task_with_link = records.iter().find(|record| {
        record["kind"] == "span_open"
            && record["name"] == "v2_link_task"
            && records
                .iter()
                .any(|child| child["name"] == "link_one" && child["parent"] == record["id"])
    });
    let Some(task) = task_with_link else {
        // Scriptless Source-policy packages on direct-rename volumes or inline
        // cold project-local linking materialize directly inside `file_extract`
        // (either directly or nested under `link_one`), skipping a separate
        // blocking `v2_link_task`.
        let file_extract_ids: std::collections::HashSet<u64> = records
            .iter()
            .filter(|record| {
                record["kind"] == "span_open"
                    && (record["name"] == "file_extract" || record["name"] == "stream_extract")
            })
            .filter_map(|record| record["id"].as_u64())
            .collect();
        let inline_link_one_ids: std::collections::HashSet<u64> = records
            .iter()
            .filter(|record| {
                record["kind"] == "span_open"
                    && record["name"] == "link_one"
                    && record["parent"]
                        .as_u64()
                        .is_some_and(|parent| file_extract_ids.contains(&parent))
            })
            .filter_map(|record| record["id"].as_u64())
            .collect();
        let fused = records
            .iter()
            .find(|record| {
                record["kind"] == "span_open"
                    && record["name"] == "link_materialize"
                    && record["parent"].as_u64().is_some_and(|parent| {
                        file_extract_ids.contains(&parent) || inline_link_one_ids.contains(&parent)
                    })
            })
            .expect(
                "link materialization must expose either v2_link_task or fused/inline link_materialize under file_extract",
            );
        assert!(
            records
                .iter()
                .any(|record| record["kind"] == "span_close" && record["id"] == fused["id"])
        );
        return fused;
    };
    let events: Vec<_> = records
        .iter()
        .filter(|record| record["kind"] == "event" && record["parent"] == task["id"])
        .map(|record| record["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        events,
        [
            "admission_start",
            "admission_end",
            "enqueue",
            "work_start",
            "work_end"
        ]
    );
    let link = records
        .iter()
        .find(|record| record["name"] == "link_one" && record["parent"] == task["id"])
        .expect("link work must retain its task ancestry");
    let materialize = records
        .iter()
        .find(|record| record["name"] == "link_materialize" && record["parent"] == link["id"])
        .unwrap_or_else(|| adopted_copy_materialization(records, link));
    assert!(
        records
            .iter()
            .any(|record| record["kind"] == "span_close" && record["id"] == materialize["id"])
    );
    materialize
}

#[cfg(target_os = "macos")]
fn assert_clone_attempt(records: &[serde_json::Value], materialize: &serde_json::Value) {
    let clone = records
        .iter()
        .find(|record| record["name"] == "clonefile" && record["parent"] == materialize["id"])
        .expect("macOS materialization must expose the clone attempt");
    assert!(records.iter().any(|record| record["name"] == "clone_result"
        && record["parent"] == clone["id"]
        && record["fields"]["success"].as_u64().is_some()));
}

/// An entry that took a copy made when its object was published has no
/// materialization of its own; the copy's span, found by the sequence its
/// queueing, copying and adoption share, carries it.
fn adopted_copy_materialization<'a>(
    records: &'a [serde_json::Value],
    link: &serde_json::Value,
) -> &'a serde_json::Value {
    let adopt = records
        .iter()
        .find(|record| record["name"] == "link_preclone_adopt" && record["parent"] == link["id"])
        .expect("materialization must expose its wall-time span, or the copy the entry took");
    assert!(
        records.iter().any(|record| record["name"] == "adopt_result"
            && record["parent"] == adopt["id"]
            && record["fields"]["success"] == 1),
        "an entry without its own materialization took its copy"
    );
    let sequence = &adopt["fields"]["sequence"];
    assert!(sequence.is_u64(), "adoption names its copy: {adopt}");
    let spans: std::collections::HashMap<u64, &serde_json::Value> = records
        .iter()
        .filter(|record| record["kind"] == "span_open")
        .map(|record| (record["id"].as_u64().unwrap(), record))
        .collect();
    let queued = records
        .iter()
        .find(|record| {
            record["name"] == "link_preclone_queued" && record["fields"]["sequence"] == *sequence
        })
        .expect("the copy's queueing is on the timeline");
    let publish = spans[&queued["parent"].as_u64().expect("queued under a span")];
    assert_eq!(
        publish["name"], "publish_object",
        "a copy is queued by the publish of its object"
    );
    let copy = spans
        .values()
        .find(|span| span["name"] == "link_preclone" && span["fields"]["sequence"] == *sequence)
        .expect("the copy is on the timeline");
    records
        .iter()
        .find(|record| record["name"] == "link_materialize" && record["parent"] == copy["id"])
        .expect("the copy exposes its materialization")
}

/// Objects are copied early only on APFS and native btrfs, and only when an
/// entry can't take its object by renaming it; the fixture's temporary
/// directories are on APFS on macOS hosts.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_link_entry_that_takes_a_copy_made_while_resolving_traces_it_to_its_publish() {
    let FetchFixtureRun { stdout, records } = run_fetch_fixture("clone").await;
    assert_clone_attempt(&records, assert_link_materialization_timeline(&records));
    let spans: std::collections::HashMap<u64, &serde_json::Value> = records
        .iter()
        .filter(|record| record["kind"] == "span_open")
        .map(|record| (record["id"].as_u64().unwrap(), record))
        .collect();
    let closed_at: std::collections::HashMap<u64, u64> = records
        .iter()
        .filter(|record| record["kind"] == "span_close")
        .map(|record| {
            (
                record["id"].as_u64().unwrap(),
                record["at_us"].as_u64().unwrap(),
            )
        })
        .collect();
    let adopted: Vec<&serde_json::Value> = spans
        .values()
        .copied()
        .filter(|span| {
            span["name"] == "link_preclone_adopt"
                && records.iter().any(|record| {
                    record["name"] == "adopt_result"
                        && record["parent"] == span["id"]
                        && record["fields"]["success"] == 1
                })
        })
        .collect();
    assert_eq!(
        stdout["timing"]["detail"]["link"]["v2_one"]["preclone_adopted_count"],
        adopted.len(),
        "the JSON report counts every entry published from a copy"
    );
    for adopt in &adopted {
        let link = spans[&adopt["parent"].as_u64().expect("adoption is under a span")];
        assert_eq!(link["name"], "link_one");
        assert_clone_attempt(&records, adopted_copy_materialization(&records, link));
    }
    assert!(
        records
            .iter()
            .any(|record| record["name"] == "link_preclone_queued"),
        "objects published while the install resolves are queued for copying"
    );
    // On a busy machine every fetch can land after resolution, leaving no
    // copy ready in time; any copy that succeeded before linking began must
    // have been taken by its entry.
    let copied = |copy: &serde_json::Value| {
        records.iter().any(|record| {
            record["name"] == "copy_result"
                && record["parent"] == copy["id"]
                && record["fields"]["success"] == 1
        })
    };
    let first_link = spans
        .values()
        .filter(|span| span["name"] == "link_one")
        .map(|span| span["at_us"].as_u64().unwrap())
        .min()
        .expect("the install links its packages");
    let adopted_sequences: std::collections::HashSet<u64> = adopted
        .iter()
        .map(|adopt| adopt["fields"]["sequence"].as_u64().unwrap())
        .collect();
    for copy in spans
        .values()
        .filter(|span| span["name"] == "link_preclone")
    {
        if copied(copy)
            && closed_at
                .get(&copy["id"].as_u64().unwrap())
                .is_some_and(|closed| *closed < first_link)
        {
            assert!(
                adopted_sequences.contains(&copy["fields"]["sequence"].as_u64().unwrap()),
                "a copy ready before linking began is taken by its entry: {copy}"
            );
        }
    }
}

#[test]
fn global_install_startup_error_still_exports_an_incomplete_timeline() {
    let project = TempProject::empty(r#"{"name":"timeline","version":"1.0.0"}"#);
    project.write_file("not-a-directory", "file");
    let directory = project.path().join("timeline");
    let output = lpm(&project)
        .env("LPM_HOME", project.path().join("not-a-directory"))
        .env("LPM_INSTALL_TIMELINE_DIR", &directory)
        .args(["--json", "install", "--global", "missing"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let files = artifacts(&directory);
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["outcome"], "incomplete");
}

#[tokio::test]
async fn successful_install_exports_numeric_timeline_separately_from_json_stdout() {
    let project = TempProject::empty(
        r#"{"name":"timeline","version":"1.0.0","dependencies":{"timeline-package":"1.0.0"}}"#,
    );
    let registry = MockRegistry::start().await;
    registry
        .with_package(
            "timeline-package",
            "1.0.0",
            &make_tarball("timeline-package", "1.0.0"),
        )
        .await;
    project.write_file(".npmrc", &format!("registry={}/\n", registry.url()));
    let directory = project.path().join("timeline");
    let output = lpm_with_registry(&project, &registry.url())
        .env("LPM_INSTALL_TIMELINE_DIR", &directory)
        .env("RUST_LOG", "off")
        .args([
            "--json",
            "install",
            "--no-frozen-lockfile",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(stdout["success"], true);
    let files = artifacts(&directory);
    assert_eq!(files.len(), 1);
    let trace = &files[0];
    assert_eq!(trace["outcome"], "success");
    let records = trace["records"].as_array().unwrap();
    assert_link_materialization_timeline(records);
    assert!(records.iter().any(|r| r["name"] == "metadata_body"));
    assert!(records.iter().any(|r| r["name"] == "tree_walk_end"));
    assert!(
        records
            .iter()
            .all(|r| r["at_us"].as_u64().unwrap() <= trace["cutoff_us"].as_u64().unwrap())
    );
    let unparented_fetches = records
        .iter()
        .filter(|r| {
            matches!(
                r["name"].as_str(),
                Some("tarball_fetch" | "speculative_tarball")
            ) && r["parent"].is_null()
        })
        .count();
    let rename_starts = records
        .iter()
        .filter(|r| r["name"] == "rename_start")
        .count();
    let rename_ends = records.iter().filter(|r| r["name"] == "rename_end").count();
    assert!(
        unparented_fetches == 0 && rename_starts == rename_ends,
        "unparented fetches={unparented_fetches}; rename starts={rename_starts}, ends={rename_ends}"
    );
    let serialized = serde_json::to_string(trace).unwrap();
    for excluded in [
        "timeline-package",
        &registry.url(),
        &project.path().display().to_string(),
    ] {
        assert!(!serialized.contains(excluded));
    }
    insta::assert_json_snapshot!(serde_json::json!({
        "schema_version": trace["schema_version"], "origin": trace["origin"],
        "outcome": trace["outcome"], "record_limit": trace["record_limit"], "dropped_records": trace["dropped_records"]
    }), @r#"
    {
      "schema_version": 1,
      "origin": "subscriber_initialized",
      "outcome": "success",
      "record_limit": 50000,
      "dropped_records": 0
    }
    "#);
}

#[test]
fn failed_install_exports_error_timeline_without_replacing_json_error() {
    let project = TempProject::empty("{ malformed");
    let directory = project.path().join("timeline");
    let output = lpm(&project)
        .env("LPM_INSTALL_TIMELINE_DIR", &directory)
        .args(["--json", "install", "--no-skills"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stdout: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(stdout["success"], false);
    let files = artifacts(&directory);
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["outcome"], "error");
}

#[test]
fn timeline_export_failure_does_not_fail_install_or_corrupt_json() {
    let project = TempProject::empty(r#"{"name":"timeline","version":"1.0.0"}"#);
    project.write_file("not-a-directory", "file");
    let output = lpm(&project)
        .env(
            "LPM_INSTALL_TIMELINE_DIR",
            project.path().join("not-a-directory"),
        )
        .args(["--json", "install", "--no-frozen-lockfile", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(stdout["success"], true);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("could not write the install timeline")
    );
}

#[tokio::test]
async fn metadata_timeline_correlates_retries_blocking_parse_and_commits_the_fast_answer_first() {
    let commits = assert_metadata_timeline_correlation(None).await;
    assert_eq!(
        commits,
        [1, 0],
        "timeline-b answers first and commits before the retried timeline-a"
    );
}

#[tokio::test]
async fn metadata_timeline_commits_in_request_order_when_asked() {
    let commits = assert_metadata_timeline_correlation(Some("request")).await;
    assert_eq!(
        commits,
        [0, 1],
        "request order holds timeline-b behind the retried timeline-a"
    );
}

/// Installs `timeline-a` (a 503, then a slow, large packument) beside
/// `timeline-b`, checks the timeline ties each retry, blocking parse and graph
/// commit to its request, and returns the request sequences in commit order.
async fn assert_metadata_timeline_correlation(commit_order: Option<&str>) -> Vec<u64> {
    use support::mock_registry::compute_integrity;
    use wiremock::{
        Mock, ResponseTemplate,
        matchers::{method, path},
    };

    let project = TempProject::empty(
        r#"{"name":"timeline","version":"1.0.0","dependencies":{"timeline-a":"1.0.0","timeline-b":"1.0.0"}}"#,
    );
    let registry = MockRegistry::start().await;
    for name in ["timeline-a", "timeline-b"] {
        registry
            .with_package(name, "1.0.0", &make_tarball(name, "1.0.0"))
            .await;
    }
    let tarball = make_tarball("timeline-a", "1.0.0");
    Mock::given(method("GET"))
        .and(path("/timeline-a"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(registry.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/timeline-a"))
        .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_millis(100))
            .set_body_json(serde_json::json!({
                "name": "timeline-a", "dist-tags": {"latest": "1.0.0"},
                "versions": {"1.0.0": {"name": "timeline-a", "version": "1.0.0",
                    "dist": {"tarball": registry.tarball_url("timeline-a", "1.0.0"), "integrity": compute_integrity(&tarball)}}},
                "description": "x".repeat(96 * 1024)
            })))
        .with_priority(2)
        .mount(registry.server()).await;
    project.write_file(".npmrc", &format!("registry={}/\n", registry.url()));
    let directory = project.path().join("timeline");
    let mut command = lpm_with_registry(&project, &registry.url());
    if let Some(order) = commit_order {
        command.env("LPM_RESOLVER_COMMIT_ORDER", order);
    }
    let output = command
        .env("LPM_INSTALL_TIMELINE_DIR", &directory)
        .env("LPM_RETRY_BACKOFF_MS_OVERRIDE", "1")
        .env("RUST_LOG", "off")
        .args([
            "--json",
            "install",
            "--no-frozen-lockfile",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let files = artifacts(&directory);
    let records = files[0]["records"].as_array().unwrap();
    let retry = records
        .iter()
        .find(|r| r["name"] == "headers_observed" && r["fields"]["status"] == 503)
        .unwrap();
    let request_events: Vec<_> = records
        .iter()
        .filter(|r| r["kind"] == "event" && r["parent"] == retry["parent"])
        .collect();
    assert_eq!(
        request_events
            .iter()
            .map(|r| r["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "request_attempt",
            "headers_observed",
            "backoff_start",
            "backoff_end",
            "request_attempt",
            "headers_observed"
        ]
    );
    assert_eq!(request_events[4]["fields"]["attempt"], 1);
    assert_eq!(request_events[5]["fields"]["status"], 200);
    let parse = records
        .iter()
        .find(|r| r["name"] == "metadata_parse" && r["fields"]["blocking"] == 1)
        .unwrap();
    let parse_events: Vec<_> = records
        .iter()
        .filter(|r| r["kind"] == "event" && r["parent"] == parse["id"])
        .collect();
    assert_eq!(
        parse_events
            .iter()
            .map(|r| r["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["enqueue", "work_start", "work_end", "await_resume"]
    );
    assert!(
        parse_events
            .windows(2)
            .all(|pair| pair[0]["at_us"].as_u64() <= pair[1]["at_us"].as_u64())
    );
    let operations: std::collections::HashMap<_, _> = records
        .iter()
        .filter(|r| r["name"] == "resolver_metadata")
        .map(|r| {
            (
                r["id"].as_u64().unwrap(),
                r["fields"]["sequence"].as_u64().unwrap(),
            )
        })
        .collect();
    let commits: Vec<_> = records
        .iter()
        .filter(|r| r["name"] == "graph_commit_start")
        .map(|r| operations[&r["parent"].as_u64().unwrap()])
        .collect();
    assert_eq!(
        commits.len(),
        2,
        "one graph commit per package: {commits:?}"
    );
    for id in operations.keys() {
        let events: Vec<_> = records
            .iter()
            .filter(|r| r["kind"] == "event" && r["parent"].as_u64() == Some(*id))
            .collect();
        let finished = events
            .iter()
            .position(|r| r["name"] == "metadata_task_finished")
            .unwrap();
        let observed = events
            .iter()
            .position(|r| r["name"] == "resolver_observed")
            .unwrap();
        let committed = events
            .iter()
            .position(|r| r["name"] == "graph_commit_start")
            .unwrap();
        assert!(finished < observed && observed < committed);
    }
    commits
}

struct FetchFixtureRun {
    stdout: serde_json::Value,
    records: Vec<serde_json::Value>,
}

async fn run_fetch_fixture(route: &str) -> FetchFixtureRun {
    let workspace = route == "workspace";
    let policy = matches!(route, "policy" | "policy-foreground");
    use wiremock::{
        Mock, ResponseTemplate,
        matchers::{method, path},
    };

    let registry = MockRegistry::start().await;
    let mut dependencies = serde_json::Map::new();
    let packages = if policy || route == "experimental" {
        1
    } else {
        8
    };
    for index in 0..packages {
        let name = format!("timeline-overlap-{index}");
        let tarball = make_tarball(&name, "1.0.0");
        registry.with_package(&name, "1.0.0", &tarball).await;
        // The fetch phase starts when resolution ends and fetches whatever
        // the dispatcher hasn't started on by then, which on a busy machine
        // can be every package. The last package's metadata comes late, so
        // the dispatcher fetches the others while resolution waits for it.
        if packages > 1 && index == packages - 1 {
            let metadata = registry.package_metadata(&name, "1.0.0", &tarball);
            for metadata_path in [format!("/api/registry/{name}"), format!("/{name}")] {
                Mock::given(method("GET"))
                    .and(path(metadata_path))
                    .respond_with(
                        ResponseTemplate::new(200)
                            .set_body_json(metadata.clone())
                            .set_delay(std::time::Duration::from_millis(500)),
                    )
                    .with_priority(1)
                    .mount(registry.server())
                    .await;
            }
        }
        Mock::given(method("GET"))
            .and(path(MockRegistry::tarball_path(&name, "1.0.0")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(tarball)
                    .set_delay(std::time::Duration::from_millis(100)),
            )
            .with_priority(1)
            .mount(registry.server())
            .await;
        dependencies.insert(name, serde_json::json!("1.0.0"));
    }
    let manifest = serde_json::json!({"name":"timeline-overlap","version":"1.0.0","private":true,"dependencies":dependencies});
    let project = TempProject::empty(&manifest.to_string());
    if workspace {
        project.write_file("package.json", &serde_json::json!({"name":"timeline-workspace","version":"1.0.0","private":true,"workspaces":["packages/*"]}).to_string());
        project.write_file("packages/member/package.json", &manifest.to_string());
    }
    if !matches!(route, "workspace" | "experimental") {
        project.write_file(".npmrc", &format!("registry={}/\n", registry.url()));
    }
    if policy {
        let config = serde_json::json!({"policy":{"extensions":{"timeline":{"command":[assert_cmd::cargo::cargo_bin("workflows-policy-extension").display().to_string(), "--action", "allow", "--name", "timeline-overlap-0", "--version", "1.0.0"],"mode":"enforce"}}}});
        std::fs::create_dir_all(project.home().join(".lpm")).unwrap();
        std::fs::write(
            project.home().join(".lpm/config.toml"),
            toml::to_string(&config).unwrap(),
        )
        .unwrap();
    }
    let directory = project.path().join("timeline");
    let mut command = lpm_with_registry(&project, &registry.url());
    if route == "ready-files" {
        command.env("LPM_INTERNAL_READY_FILE_ADMISSION", "1");
    }
    if route == "serial" {
        command.env("LPM_SERIAL_LINK", "1");
    }
    if route == "clone" {
        command.env("LPM_DISABLE_MACOS_DIRECT_RENAME", "1");
    }
    if route == "policy-foreground" {
        command.env("LPM_FETCH_OVERLAP", "0");
    }
    command
        .env("LPM_INSTALL_TIMELINE_DIR", &directory)
        .env("LPM_FETCH_OVERLAP_MIN_SELECTED", "1")
        .env("LPM_FUSION_SPECULATION_PERMITS", "1")
        .env("LPM_TIMING_DETAIL", "1")
        .args([
            "--json",
            "install",
            "--timing",
            "--no-frozen-lockfile",
            "--no-skills",
            "--no-security-summary",
        ]);
    if workspace {
        command.arg("--recursive");
    }
    if route == "experimental" {
        command
            .env("LPM_EXPERIMENTAL_INSTALLER_SPIKE", "1")
            .env("LPM_INSTALLER_SPIKE_BENCHMARK_ONLY", "1")
            .env("LPM_INSTALLER_SPIKE_GRAPH", "resolve-worklist")
            .env("LPM_INSTALLER_SPIKE_PARITY", "deny");
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut files = artifacts(&directory);
    assert_eq!(files.len(), 1);
    let serde_json::Value::Array(records) = files.remove(0)["records"].take() else {
        panic!("the timeline artifact lists its records");
    };
    FetchFixtureRun {
        stdout: serde_json::from_slice(&output.stdout).unwrap(),
        records,
    }
}

async fn assert_install_fetch_ancestry(route: &str) {
    let policy = matches!(route, "policy" | "policy-foreground");
    let FetchFixtureRun { stdout, records } = run_fetch_fixture(route).await;
    let records = records.as_slice();
    if route == "ready-files" {
        assert!(
            records
                .iter()
                .any(|record| record["name"] == "ready_file_admission")
        );
    }
    if route == "serial" {
        assert!(
            !records
                .iter()
                .any(|record| record["name"] == "v2_link_task")
        );
        assert!(
            records
                .iter()
                .any(|record| record["name"] == "link_materialize")
        );
    } else {
        assert_link_materialization_timeline(records);
    }
    let spans: std::collections::HashMap<u64, &serde_json::Value> = records
        .iter()
        .filter(|r| r["kind"] == "span_open")
        .map(|r| (r["id"].as_u64().unwrap(), r))
        .collect();
    if policy {
        assert_eq!(stdout["timing"]["policy_extensions"]["ran_count"], 1);
        assert!(!spans.values().any(|r| r["name"] == "speculative_tarball"));
        assert_eq!(
            spans
                .values()
                .any(|r| r["name"] == "package_fetch_dispatch"),
            route == "policy",
        );
    }
    let fetches: Vec<_> = spans
        .values()
        .filter(|r| r["name"] == "tarball_fetch")
        .collect();
    assert!(
        !fetches.is_empty(),
        "fixture must exercise authoritative fetches"
    );
    let expected_marker = match route {
        "normal" | "serial" | "ready-files" => "selected_fetch_dispatch",
        "workspace" => "workspace_fetch_task",
        // Either the dispatcher or foreground fetch can acquire the package lock first.
        "policy" | "policy-foreground" => "install_pipeline",
        "experimental" => "resolver_fetch_task",
        _ => panic!("unknown fixture route"),
    };
    let mut route_exercised = false;
    for fetch in fetches {
        let mut current = Some(fetch["id"].as_u64().unwrap());
        let mut reached_install = false;
        while let Some(id) = current {
            let span = spans[&id];
            route_exercised |= span["name"] == expected_marker;
            if span["name"] == "install_pipeline" {
                reached_install = true;
                break;
            }
            current = span["parent"].as_u64();
        }
        assert!(reached_install, "fetch lacks install ancestry: {fetch}");
    }
    assert!(
        route_exercised,
        "fixture did not fetch through {expected_marker}"
    );
}

#[tokio::test]
async fn overlapping_resolution_fetches_retain_install_timeline_ancestry() {
    assert_install_fetch_ancestry("normal").await;
}

#[tokio::test]
async fn serial_linking_exports_materialization_without_async_link_tasks() {
    assert_install_fetch_ancestry("serial").await;
}

#[tokio::test]
async fn ready_file_admission_keeps_selected_fetch_and_link_ancestry() {
    assert_install_fetch_ancestry("ready-files").await;
}

#[tokio::test]
async fn workspace_shared_fetches_retain_install_timeline_ancestry() {
    assert_install_fetch_ancestry("workspace").await;
}

#[tokio::test]
async fn post_policy_fetches_retain_install_timeline_ancestry() {
    assert_install_fetch_ancestry("policy").await;
}

#[tokio::test]
async fn post_policy_foreground_fetches_retain_install_timeline_ancestry() {
    assert_install_fetch_ancestry("policy-foreground").await;
}

#[tokio::test]
async fn experimental_fetches_retain_install_timeline_ancestry() {
    assert_install_fetch_ancestry("experimental").await;
}

#[tokio::test]
async fn a_lockfile_replay_keeps_no_more_fetch_tasks_alive_than_its_download_and_extraction_slots()
{
    const PACKAGES: usize = 12;
    // One download slot and one extraction slot: twice the downloads plus
    // the extractions.
    const TASK_LIMIT: usize = 3;
    let registry = MockRegistry::start().await;
    let mut dependencies = serde_json::Map::new();
    for index in 0..PACKAGES {
        let name = format!("bounded-fetch-{index}");
        let tarball = make_tarball(&name, "1.0.0");
        registry.with_package(&name, "1.0.0", &tarball).await;
        dependencies.insert(name, serde_json::json!("1.0.0"));
    }
    let manifest = serde_json::json!({
        "name": "bounded-fetch",
        "version": "1.0.0",
        "private": true,
        "dependencies": dependencies,
    });
    let project = TempProject::empty(&manifest.to_string());
    let first = lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    // An empty store and no node_modules: the replay fetches every package,
    // all of them in the fetch phase.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    std::fs::remove_dir_all(project.home().join(".lpm").join("store")).unwrap();

    let directory = project.path().join("timeline");
    let replay = lpm_with_registry(&project, &registry.url())
        .env("LPM_INSTALL_TIMELINE_DIR", &directory)
        .env("LPM_CONCURRENT_DOWNLOADS", "1")
        .env("LPM_FETCH_EXTRACT_PERMITS", "1")
        .env("LPM_FETCH_OVERLAP", "0")
        // Link tasks a fetch task starts would keep its span open after the
        // task itself has finished.
        .env("LPM_SERIAL_LINK", "1")
        .args([
            "install",
            "--frozen-lockfile",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .unwrap();
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );

    let mut files = artifacts(&directory);
    assert_eq!(files.len(), 1);
    let serde_json::Value::Array(records) = files.remove(0)["records"].take() else {
        panic!("the timeline artifact lists its records");
    };
    let mut alive = std::collections::HashSet::new();
    let mut most_alive = 0;
    let mut started = 0;
    for record in &records {
        match record["kind"].as_str() {
            Some("span_open") if record["name"] == "authoritative_fetch_task" => {
                alive.insert(record["id"].as_u64().unwrap());
                started += 1;
                most_alive = most_alive.max(alive.len());
            }
            Some("span_close") => {
                alive.remove(&record["id"].as_u64().unwrap());
            }
            _ => {}
        }
    }
    assert_eq!(
        started, PACKAGES,
        "every package goes through the fetch phase"
    );
    assert!(
        most_alive <= TASK_LIMIT,
        "{most_alive} fetch tasks were alive at once; the limit is {TASK_LIMIT}"
    );
}
