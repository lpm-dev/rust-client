mod support;

use support::mock_registry::{MockRegistry, make_tarball_from_pkg_json};
use support::{TempProject, lpm_with_registry};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, Request, ResponseTemplate};

const CHAIN: [(&str, Option<&str>); 3] = [
    ("stale-wave-parent", Some("stale-wave-child")),
    ("stale-wave-child", Some("stale-wave-leaf")),
    ("stale-wave-leaf", None),
];
const ABBREVIATED: &str = "application/vnd.npm.install-v1+json";

/// Serve each package of `CHAIN` the way npm does: an abbreviated packument
/// with an ETag that answers a matching `If-None-Match` with 304, and its
/// tarball.
async fn mount_chain(mock: &MockRegistry) {
    for (name, dependency) in CHAIN {
        let dependencies = dependency.map_or_else(
            || serde_json::json!({}),
            |dependency| serde_json::json!({ dependency: "^1.0.0" }),
        );
        let tarball = make_tarball_from_pkg_json(
            serde_json::json!({ "name": name, "version": "1.0.0", "dependencies": dependencies }),
            &[],
        );
        let mut packument = mock.package_metadata(name, "1.0.0", &tarball);
        packument["versions"]["1.0.0"]["dependencies"] = dependencies;
        let etag = format!("\"{name}-1\"");
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .and(header("accept", ABBREVIATED))
            .respond_with(move |request: &Request| {
                let revalidated = request
                    .headers
                    .get("if-none-match")
                    .and_then(|value| value.to_str().ok())
                    == Some(etag.as_str());
                let answer = if revalidated {
                    ResponseTemplate::new(304)
                } else {
                    ResponseTemplate::new(200).set_body_json(&packument)
                };
                answer
                    .insert_header("etag", etag.as_str())
                    .insert_header("cache-control", "public, max-age=300")
            })
            .mount(mock.server())
            .await;
        Mock::given(method("GET"))
            .and(path(MockRegistry::tarball_path(name, "1.0.0")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(tarball)
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(mock.server())
            .await;
    }
}

fn install(project: &TempProject, mock: &MockRegistry) -> serde_json::Value {
    let output = lpm_with_registry(project, &mock.url())
        .env("LPM_TIMING_DETAIL", "trace")
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install");
    assert!(
        output.status.success(),
        "install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    serde_json::from_slice(&output.stdout).expect("install --json emits JSON")
}

/// Move every file under `root` two hours past its expiry: metadata cache
/// entries keep their expiry in their mtime.
fn expire_cache(root: &std::path::Path) {
    let expired = std::fs::FileTimes::new()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600));
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                std::fs::File::options()
                    .write(true)
                    .open(&path)
                    .and_then(|file| file.set_times(expired))
                    .expect("age a cache entry");
            }
        }
    }
}

#[tokio::test]
async fn stale_cache_install_revalidates_each_packument_once_and_a_fresh_cache_starts_no_wave() {
    let mock = MockRegistry::start().await;
    mount_chain(&mock).await;
    let project = TempProject::empty(
        r#"{"name":"stale-cache","version":"1.0.0","dependencies":{"stale-wave-parent":"^1.0.0"}}"#,
    );
    install(&project, &mock);
    let cold_lockfile = project.read_file("lpm.lock");

    std::fs::remove_file(project.path().join("lpm.lock")).expect("remove the lockfile");
    std::fs::remove_dir_all(project.path().join("node_modules")).expect("remove node_modules");
    expire_cache(&project.cache_dir());
    mock.server().reset().await;
    mount_chain(&mock).await;
    let envelope = install(&project, &mock);

    assert_eq!(
        project.read_file("lpm.lock"),
        cold_lockfile,
        "revalidating a stale cache locks the same tree"
    );
    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    for (name, _) in CHAIN {
        let validators: Vec<_> = requests
            .iter()
            .filter(|request| {
                request.url.path() == format!("/{name}")
                    && request
                        .headers
                        .get("accept")
                        .is_some_and(|accept| accept == ABBREVIATED)
            })
            .map(|request| {
                request
                    .headers
                    .get("if-none-match")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned)
            })
            .collect();
        assert_eq!(
            validators,
            [Some(format!("\"{name}-1\""))],
            "{name} is revalidated exactly once, with its validator"
        );
    }
    let wave = &envelope["timing"]["detail"]["resolve"]["metadata_fetch"]["stale_revalidation"];
    assert!(
        wave["expired_view_count"]
            .as_u64()
            .is_some_and(|count| count >= 2),
        "the parent's and child's expired entries start the wave: {wave:#}"
    );
    assert!(
        wave["prefetch_count"]
            .as_u64()
            .is_some_and(|count| count >= 1),
        "the wave revalidates ahead of demand: {wave:#}"
    );

    // With the cache just revalidated, a reinstall finds nothing expired.
    std::fs::remove_file(project.path().join("lpm.lock")).expect("remove the lockfile");
    std::fs::remove_dir_all(project.path().join("node_modules")).expect("remove node_modules");
    let warm = install(&project, &mock);
    assert_eq!(
        warm["timing"]["detail"]["resolve"]["metadata_fetch"]["stale_revalidation"],
        serde_json::json!({ "expired_view_count": 0, "prefetch_count": 0 }),
        "a fresh cache starts no wave"
    );
}

#[tokio::test]
async fn release_age_install_reuses_its_direct_dependency_from_a_cache_validated_within_the_window()
{
    let mock = MockRegistry::start().await;
    mount_chain(&mock).await;
    let project = TempProject::empty(
        r#"{"name":"release-age-cache","version":"1.0.0","dependencies":{"stale-wave-parent":"^1.0.0"},"lpm":{"minimumReleaseAge":86400}}"#,
    );
    install(&project, &mock);
    let cold_lockfile = project.read_file("lpm.lock");

    std::fs::remove_file(project.path().join("lpm.lock")).expect("remove the lockfile");
    std::fs::remove_dir_all(project.path().join("node_modules")).expect("remove node_modules");
    lpm_registry::set_metadata_cache_validation_time(
        &project.cache_dir(),
        std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600),
    );
    mock.server().reset().await;
    mount_chain(&mock).await;
    let envelope = install(&project, &mock);

    assert_eq!(project.read_file("lpm.lock"), cold_lockfile);
    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    let packument_requests = |name: &str| {
        requests
            .iter()
            .filter(|request| request.url.path() == format!("/{name}"))
            .count()
    };
    assert_eq!(
        packument_requests("stale-wave-parent"),
        0,
        "a version missing from a document validated two hours ago is inside the one-day release age"
    );
    assert_eq!(
        packument_requests("stale-wave-child"),
        1,
        "the default direct scope leaves transitive packages on the registry's lifetime"
    );
    assert_eq!(
        envelope["timing"]["detail"]["resolve"]["metadata_fetch"]["release_age_cache_window"]["hit_count"],
        1,
    );
}
