#[allow(unused_imports)]
use crate::support;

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

/// The packument requests the registry saw for `name`: (full with a range,
/// full without one, abbreviated).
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
            (Some(ABBREVIATED), _) => counts.2 += 1,
            (_, true) => counts.0 += 1,
            (_, false) => counts.1 += 1,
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

/// What one install asked the registry for one package.
struct ExpectedReads {
    name: &'static str,
    /// Whether its exact pin proved its release time from the full packument:
    /// two suffix reads (the README pushes `time` past the first) when the
    /// registry answers ranges, one whole-document answer when it doesn't.
    proven: bool,
    abbreviated: usize,
    version_documents: usize,
}

/// Install `PARENT` under `release_age_policy`, once from a registry that
/// answers suffix ranges and once from one that ignores them, and check that
/// each install read `expected`.
async fn assert_release_age_proven_from_release_times(
    release_age_policy: &str,
    expected: &[ExpectedReads],
) {
    let proven = expected.iter().filter(|reads| reads.proven).count();
    let mock = MockRegistry::start().await;
    let mut lockfiles = Vec::with_capacity(2);
    for (ranges, proof_reads) in [(PackumentRanges::Suffix, 2), (PackumentRanges::Ignored, 1)] {
        mock.server().reset().await;
        mount_pinned_pair(&mock, PUBLISHED_LONG_AGO, ranges).await;
        let project = pinned_project(release_age_policy);
        let timing = version_documents_timing(&install(&project, &mock));

        for reads in expected {
            let full_reads = if reads.proven { proof_reads } else { 0 };
            assert_eq!(
                packument_requests(&mock, reads.name).await,
                (full_reads, 0, reads.abbreviated),
                "{ranges:?}, {}: packument reads (full ranged, full whole, abbreviated)",
                reads.name
            );
            assert_eq!(
                version_document_requests(&mock, reads.name).await,
                reads.version_documents,
                "{ranges:?}, {}: version document reads",
                reads.name
            );
        }
        assert_eq!(timing["policy_bypass_count"], 0, "{timing:#}");
        assert_eq!(
            timing["release_time"],
            serde_json::json!({ "proven_count": proven, "unproven_count": 0 }),
        );
        let installed: serde_json::Value = serde_json::from_str(
            &project.read_file(&format!("node_modules/{PARENT}/package.json")),
        )
        .expect("the pinned parent is installed");
        assert_eq!(installed["version"], VERSION);
        let lockfile = project.read_file("lpm.lock");
        assert_eq!(
            lockfile
                .matches(&format!("registry-published-at = \"{PUBLISHED_LONG_AGO}\""))
                .count(),
            proven,
            "a proven pin locks the release time that proved it\n{lockfile}"
        );
        lockfiles.push(lockfile);
    }
    assert_eq!(
        lockfiles[0], lockfiles[1],
        "suffixes and a whole document prove the same release times"
    );
}

#[tokio::test]
async fn direct_release_age_exact_pin_reads_its_version_document_and_suffixes_of_its_packument() {
    assert_release_age_proven_from_release_times(
        "direct",
        &[
            ExpectedReads {
                name: PARENT,
                proven: true,
                abbreviated: 0,
                version_documents: 1,
            },
            // Outside the direct policy's scope.
            ExpectedReads {
                name: CHILD,
                proven: false,
                abbreviated: 0,
                version_documents: 1,
            },
        ],
    )
    .await;
}

#[tokio::test]
async fn strict_release_age_proves_the_direct_exact_pin_from_its_release_time() {
    assert_release_age_proven_from_release_times(
        "strict",
        &[
            ExpectedReads {
                name: PARENT,
                proven: true,
                abbreviated: 0,
                version_documents: 1,
            },
            // The root edge's whole-tree release-age check reads the child's
            // abbreviated packument, whose `modified` proves its age.
            ExpectedReads {
                name: CHILD,
                proven: false,
                abbreviated: 1,
                version_documents: 0,
            },
        ],
    )
    .await;
}

#[tokio::test]
async fn release_age_blocks_an_exact_pin_whose_listed_release_time_is_inside_the_window() {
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
    assert_eq!(
        packument_requests(&mock, PARENT).await,
        (2, 0, 0),
        "the release time that blocks the pin comes from suffix reads"
    );
    assert!(!project.path().join("node_modules").join(PARENT).exists());
}
