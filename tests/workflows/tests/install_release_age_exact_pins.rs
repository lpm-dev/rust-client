mod support;

use support::mock_registry::{MockRegistry, PackumentRanges, make_tarball_from_pkg_json};
use support::{TempProject, lpm_with_registry};
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

const PARENT: &str = "release-age-pinned-parent";
const CHILD: &str = "release-age-pinned-child";
const VERSION: &str = "1.0.0";
const ABBREVIATED: &str = "application/vnd.npm.install-v1+json";
const PUBLISHED_LONG_AGO: &str = "2025-01-01T00:00:00.000Z";

fn iso8601_secs_ago(secs: i64) -> String {
    (lpm_common::Timestamp::now() - lpm_common::timestamp::Duration::seconds(secs))
        .to_rfc3339_milliseconds()
}

/// Mount `PARENT`, which pins `CHILD` exactly, both published at
/// `published_at` on an npm registry whose packuments last changed then.
async fn mount_pinned_pair(mock: &MockRegistry, published_at: &str, ranges: PackumentRanges) {
    for (name, dependencies) in [
        (PARENT, serde_json::json!({ CHILD: VERSION })),
        (CHILD, serde_json::json!({})),
    ] {
        let tarball = make_tarball_from_pkg_json(
            serde_json::json!({ "name": name, "version": VERSION, "dependencies": dependencies }),
            &[],
        );
        let mut metadata = mock.package_metadata(name, VERSION, &tarball);
        metadata["versions"][VERSION]["dependencies"] = dependencies;
        metadata["time"][VERSION] = serde_json::Value::from(published_at);
        mock.with_npm_package_documents(&metadata, published_at, ranges)
            .await;
        Mock::given(method("GET"))
            .and(path(MockRegistry::tarball_path(name, VERSION)))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(tarball)
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(mock.server())
            .await;
    }
}

fn pinned_project(release_age_policy: &str) -> TempProject {
    TempProject::empty(&format!(
        r#"{{"name":"release-age-pins","version":"1.0.0","dependencies":{{"{PARENT}":"{VERSION}"}},"lpm":{{"minimumReleaseAge":86400,"minimumReleaseAgePolicy":"{release_age_policy}"}}}}"#
    ))
}

fn install(project: &TempProject, mock: &MockRegistry) -> std::process::Output {
    lpm_with_registry(project, &mock.url())
        .env("LPM_TIMING_DETAIL", "trace")
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install")
}

fn version_documents_timing(output: &std::process::Output) -> serde_json::Value {
    assert!(
        output.status.success(),
        "install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("install --json emits JSON");
    envelope["timing"]["detail"]["resolve"]["metadata_fetch"]["npm_direct_version_documents"]
        .clone()
}

/// The packument requests the registry saw for `name`: (abbreviated with a
/// range, abbreviated without one, full).
async fn packument_requests(mock: &MockRegistry, name: &str) -> (usize, usize, usize) {
    let wanted = format!("/{name}");
    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    let mut counts = (0, 0, 0);
    for request in requests
        .iter()
        .filter(|request| request.url.path() == wanted)
    {
        let accept = request
            .headers
            .get("accept")
            .and_then(|value| value.to_str().ok());
        match (accept, request.headers.contains_key("range")) {
            (Some(ABBREVIATED), true) => counts.0 += 1,
            (Some(ABBREVIATED), false) => counts.1 += 1,
            _ => counts.2 += 1,
        }
    }
    counts
}

async fn version_document_requests(mock: &MockRegistry, name: &str) -> usize {
    let wanted = format!("/{name}/{VERSION}");
    mock.server()
        .received_requests()
        .await
        .expect("wiremock request log must be available")
        .iter()
        .filter(|request| request.url.path() == wanted)
        .count()
}

/// What one install asked the registry for one package: its packument reads
/// as in [`packument_requests`] and its version document reads.
struct ExpectedReads {
    name: &'static str,
    packument: (usize, usize, usize),
    version_documents: usize,
}

/// Install `PARENT` under `release_age_policy` from a registry that answers
/// suffix ranges and check `expected`, then from one that ignores them and
/// check that the probes fell back without changing the lockfile.
async fn assert_release_age_proven_from_packument_tails(
    release_age_policy: &str,
    expected: &[ExpectedReads],
) {
    let probed: Vec<&str> = expected
        .iter()
        .filter(|reads| reads.packument.0 > 0)
        .map(|reads| reads.name)
        .collect();
    let mock = MockRegistry::start().await;
    mount_pinned_pair(&mock, PUBLISHED_LONG_AGO, PackumentRanges::Suffix).await;
    let ranged = pinned_project(release_age_policy);
    let ranged_timing = version_documents_timing(&install(&ranged, &mock));

    for reads in expected {
        assert_eq!(
            packument_requests(&mock, reads.name).await,
            reads.packument,
            "{}: packument reads (ranged, whole abbreviated, full)",
            reads.name
        );
        assert_eq!(
            version_document_requests(&mock, reads.name).await,
            reads.version_documents,
            "{}: version document reads",
            reads.name
        );
    }
    assert_eq!(ranged_timing["policy_bypass_count"], 0, "{ranged_timing:#}");
    assert_eq!(
        ranged_timing["packument_modified"],
        serde_json::json!({ "probe_count": probed.len(), "unproven_count": 0, "cached_count": 0 }),
    );

    mock.server().reset().await;
    mount_pinned_pair(&mock, PUBLISHED_LONG_AGO, PackumentRanges::Ignored).await;
    let unranged = pinned_project(release_age_policy);
    let unranged_timing = version_documents_timing(&install(&unranged, &mock));

    for name in &probed {
        let (probes, _, _) = packument_requests(&mock, name).await;
        assert_eq!(probes, 1, "{name}: the probe is tried once");
    }
    assert_eq!(
        unranged_timing["policy_bypass_count"],
        probed.len(),
        "{unranged_timing:#}"
    );
    assert_eq!(
        unranged_timing["packument_modified"],
        serde_json::json!({ "probe_count": 0, "unproven_count": probed.len(), "cached_count": 0 }),
    );
    assert_eq!(
        ranged.read_file("lpm.lock"),
        unranged.read_file("lpm.lock"),
        "proving a packument's age must not change what the install locks"
    );
    for project in [&ranged, &unranged] {
        let installed: serde_json::Value = serde_json::from_str(
            &project.read_file(&format!("node_modules/{PARENT}/package.json")),
        )
        .expect("the pinned parent is installed");
        assert_eq!(installed["version"], VERSION);
    }
}

#[tokio::test]
async fn direct_release_age_exact_pin_reads_its_packument_tail_and_version_document_only() {
    assert_release_age_proven_from_packument_tails(
        "direct",
        &[
            ExpectedReads {
                name: PARENT,
                packument: (1, 0, 0),
                version_documents: 1,
            },
            // Outside the direct policy's scope.
            ExpectedReads {
                name: CHILD,
                packument: (0, 0, 0),
                version_documents: 1,
            },
        ],
    )
    .await;
}

#[tokio::test]
async fn strict_release_age_exact_pins_never_download_a_full_history_when_packument_ages_are_provable()
 {
    assert_release_age_proven_from_packument_tails(
        "strict",
        &[
            ExpectedReads {
                name: PARENT,
                packument: (1, 0, 0),
                version_documents: 1,
            },
            // The root edge's whole-tree release-age check reads the child's
            // abbreviated packument, whose `modified` proves its age.
            ExpectedReads {
                name: CHILD,
                packument: (0, 1, 0),
                version_documents: 0,
            },
        ],
    )
    .await;
}

#[tokio::test]
async fn release_age_still_blocks_an_exact_pin_published_inside_the_window_when_the_registry_answers_ranges()
 {
    let mock = MockRegistry::start().await;
    mount_pinned_pair(&mock, &iso8601_secs_ago(3600), PackumentRanges::Suffix).await;
    let project = pinned_project("direct");

    let output = install(&project, &mock);

    assert!(
        !output.status.success(),
        "an exact pin published an hour ago must not install under a one-day release age\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("blocked by minimumReleaseAge")
            || combined.contains("published too recently"),
        "the failure must name the release-age block; got:\n{combined}"
    );
    let (ranged_reads, unranged_reads, full_reads) = packument_requests(&mock, PARENT).await;
    assert_eq!(ranged_reads, 1, "the probe is tried once");
    assert!(
        unranged_reads + full_reads > 0,
        "a packument changed inside the window is read whole to decide the pin"
    );
    assert!(!project.path().join("node_modules").join(PARENT).exists());
}
