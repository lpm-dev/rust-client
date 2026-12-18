#[allow(unused_imports)]
use crate::support;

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

#[tokio::test]
async fn prefer_offline_install_reuses_expired_cache_within_24h_and_revalidates_unsatisfied_range()
{
    let mock = MockRegistry::start().await;
    mount_chain(&mock).await;
    let project = TempProject::empty(
        r#"{"name":"prefer-offline-install","version":"1.0.0","dependencies":{"stale-wave-parent":"^1.0.0"}}"#,
    );
    install(&project, &mock);
    let cold_lockfile = project.read_file("lpm.lock");

    // Expire all cached packuments 2 hours ago (past max-age=300, within 24h cap).
    std::fs::remove_file(project.path().join("lpm.lock")).expect("remove the lockfile");
    std::fs::remove_dir_all(project.path().join("node_modules")).expect("remove node_modules");
    lpm_registry::set_metadata_cache_validation_time(
        &project.cache_dir(),
        std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600),
    );
    mock.server().reset().await;
    mount_chain(&mock).await;

    let prefer_out = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "--prefer-offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm install --prefer-offline");
    assert!(
        prefer_out.status.success(),
        "prefer-offline install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&prefer_out.stdout),
        String::from_utf8_lossy(&prefer_out.stderr),
    );
    assert_eq!(project.read_file("lpm.lock"), cold_lockfile);
    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log");
    let packument_requests = requests
        .iter()
        .filter(|request| {
            CHAIN
                .iter()
                .any(|(name, _)| request.url.path() == format!("/{name}"))
        })
        .count();
    assert_eq!(
        packument_requests, 0,
        "expired packuments within 24h must answer without HTTP requests under --prefer-offline"
    );

    // When a manifest asks for a version missing from the stale cache, `--prefer-offline`
    // must automatically revalidate over the network instead of failing.
    let v2_tarball = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "stale-wave-leaf", "version": "2.0.0" }),
        &[],
    );
    mock.server().reset().await;
    mock.with_full_package_metadata(
        "stale-wave-leaf",
        "2.0.0",
        &[("2.0.0", serde_json::json!({}), Some(v2_tarball))],
    )
    .await;
    project.write_file(
        "package.json",
        r#"{"name":"prefer-offline-install","version":"1.0.0","dependencies":{"stale-wave-leaf":"^2.0.0"}}"#,
    );
    std::fs::remove_file(project.path().join("lpm.lock")).expect("remove the lockfile");
    std::fs::remove_dir_all(project.path().join("node_modules")).expect("remove node_modules");

    let refresh_out = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "--prefer-offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm install --prefer-offline for missing range");
    assert!(
        refresh_out.status.success(),
        "unsatisfied range under --prefer-offline must revalidate and install 2.0.0\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&refresh_out.stdout),
        String::from_utf8_lossy(&refresh_out.stderr),
    );
    let lock = project.read_file("lpm.lock");
    assert!(
        lock.contains("version = \"2.0.0\""),
        "revalidated install must resolve 2.0.0:\n{lock}"
    );
}

#[tokio::test]
async fn prefer_offline_honors_lpm_toml_env_and_upgrade_cache_reuse() {
    let mock = MockRegistry::start().await;
    let v100 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "up-pkg", "version": "1.0.0" }),
        &[],
    );
    let v110 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "up-pkg", "version": "1.1.0" }),
        &[],
    );
    let mut packument = mock.package_metadata("up-pkg", "1.0.0", &v100);
    let v110_meta = mock.package_metadata("up-pkg", "1.1.0", &v110);
    packument["dist-tags"]["latest"] = serde_json::json!("1.1.0");
    packument["versions"]["1.1.0"] = v110_meta["versions"]["1.1.0"].clone();
    Mock::given(method("GET"))
        .and(path("/up-pkg"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&packument)
                .insert_header("etag", "\"up-pkg-1\"")
                .insert_header("cache-control", "public, max-age=300"),
        )
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("up-pkg", "1.0.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(v100)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;

    let project = TempProject::empty(
        r#"{"name":"prefer-offline-upgrade","version":"1.0.0","dependencies":{"up-pkg":"1.0.0"}}"#,
    );
    install(&project, &mock);

    // Age metadata cache 2h (expired past max-age=300, within 24h cap).
    lpm_registry::set_metadata_cache_validation_time(
        &project.cache_dir(),
        std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600),
    );
    let before = mock
        .server()
        .received_requests()
        .await
        .expect("requests")
        .iter()
        .filter(|r| r.url.path() == "/up-pkg")
        .count();

    // Configure via ./lpm.toml and verify `lpm upgrade --dry-run` reuses cached metadata.
    project.write_file("lpm.toml", "prefer-offline = true\n");
    let up_cached = lpm_with_registry(&project, &mock.url())
        .args(["upgrade", "--dry-run", "--json"])
        .output()
        .expect("run lpm upgrade --dry-run");
    assert!(
        up_cached.status.success(),
        "upgrade --dry-run with prefer-offline failed:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&up_cached.stdout),
        String::from_utf8_lossy(&up_cached.stderr),
    );
    let after_cached = mock
        .server()
        .received_requests()
        .await
        .expect("requests")
        .iter()
        .filter(|r| r.url.path() == "/up-pkg")
        .count();
    assert_eq!(
        after_cached, before,
        "upgrade under lpm.toml prefer-offline=true must reuse cached metadata without revalidating"
    );

    // `--no-prefer-offline` overrides lpm.toml and forces revalidation.
    let up_forced = lpm_with_registry(&project, &mock.url())
        .args(["upgrade", "--dry-run", "--no-prefer-offline", "--json"])
        .output()
        .expect("run lpm upgrade --dry-run --no-prefer-offline");
    assert!(up_forced.status.success());
    let after_forced = mock
        .server()
        .received_requests()
        .await
        .expect("requests")
        .iter()
        .filter(|r| r.url.path() == "/up-pkg")
        .count();
    assert!(
        after_forced > before,
        "--no-prefer-offline must override lpm.toml and hit the registry"
    );

    // `lpm config list --json` reports LPM_PREFER_OFFLINE > lpm.toml precedence.
    let cfg_env = lpm_with_registry(&project, &mock.url())
        .env("LPM_PREFER_OFFLINE", "false")
        .args(["config", "list", "--json"])
        .output()
        .expect("run config list --json with LPM_PREFER_OFFLINE");
    assert!(cfg_env.status.success());
    let cfg_json: serde_json::Value = serde_json::from_slice(&cfg_env.stdout).expect("valid JSON");
    let entry = cfg_json["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["key"] == "prefer-offline")
        .expect("prefer-offline entry present");
    assert_eq!(entry["value"], serde_json::json!(false));
    assert_eq!(entry["source"], serde_json::json!("LPM_PREFER_OFFLINE"));
}

#[tokio::test]
async fn prefer_offline_config_set_enabled_and_disabled_round_trips_for_install_and_config_list() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "cfg-pkg", "version": "1.0.0" }),
        &[],
    );
    mock.with_package("cfg-pkg", "1.0.0", &tarball).await;
    let project = TempProject::empty(
        r#"{"name":"prefer-offline-config-set","version":"1.0.0","dependencies":{"cfg-pkg":"^1.0.0"}}"#,
    );

    let set_enabled = lpm_with_registry(&project, &mock.url())
        .args(["config", "set", "prefer-offline", "enabled", "--json"])
        .output()
        .expect("config set prefer-offline enabled");
    assert!(
        set_enabled.status.success(),
        "config set prefer-offline enabled failed:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&set_enabled.stdout),
        String::from_utf8_lossy(&set_enabled.stderr),
    );
    let set_json: serde_json::Value = serde_json::from_slice(&set_enabled.stdout).unwrap();
    assert_eq!(set_json["value"], serde_json::json!(true));

    let list_out = lpm_with_registry(&project, &mock.url())
        .args(["config", "list", "--json"])
        .output()
        .expect("config list after set enabled");
    assert!(
        list_out.status.success(),
        "config list failed after set enabled:\nstderr:{}",
        String::from_utf8_lossy(&list_out.stderr),
    );
    let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    let entry = list_json["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["key"] == "prefer-offline")
        .unwrap();
    assert_eq!(entry["value"], serde_json::json!(true));

    let inst_out = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install with config prefer-offline=enabled");
    assert!(
        inst_out.status.success(),
        "install failed after config set prefer-offline enabled:\nstderr:{}",
        String::from_utf8_lossy(&inst_out.stderr),
    );

    // Up-to-date install with `--prefer-offline` must keep working (fast lane).
    let noop_out = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "--prefer-offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("up-to-date install --prefer-offline");
    assert!(noop_out.status.success());

    // `--force` and `--prefer-offline` conflict.
    let conflict_out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--force", "--prefer-offline"])
        .output()
        .expect("install --force --prefer-offline");
    assert!(!conflict_out.status.success());

    // Set disabled and delete round-trip.
    let set_disabled = lpm_with_registry(&project, &mock.url())
        .args(["config", "set", "prefer-offline", "disabled", "--json"])
        .output()
        .expect("config set prefer-offline disabled");
    assert!(set_disabled.status.success());
    let set_disabled_json: serde_json::Value =
        serde_json::from_slice(&set_disabled.stdout).unwrap();
    assert_eq!(set_disabled_json["value"], serde_json::json!(false));

    let del_out = lpm_with_registry(&project, &mock.url())
        .args(["config", "delete", "prefer-offline", "--json"])
        .output()
        .expect("config delete prefer-offline");
    assert!(del_out.status.success());
}

#[tokio::test]
async fn prefer_offline_upgrade_revalidates_when_stale_cache_lacks_manifest_range() {
    let mock = MockRegistry::start().await;
    let v140 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "rng-pkg", "version": "1.4.0" }),
        &[],
    );
    let v150 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "rng-pkg", "version": "1.5.0" }),
        &[],
    );
    let v160 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "rng-pkg", "version": "1.6.0" }),
        &[],
    );

    // Seed cache with only 1.4.0.
    let packument_old = mock.package_metadata("rng-pkg", "1.4.0", &v140);
    Mock::given(method("GET"))
        .and(path("/rng-pkg"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&packument_old)
                .insert_header("etag", "\"rng-1\"")
                .insert_header("cache-control", "public, max-age=300"),
        )
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("rng-pkg", "1.4.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(v140.clone())
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;

    let project = TempProject::empty(
        r#"{"name":"prefer-offline-upgrade-range","version":"1.0.0","dependencies":{"rng-pkg":"^1.4.0"}}"#,
    );
    install(&project, &mock);

    // Age cache by 2h (within 24h cap), raise manifest range to ^1.5.0,
    // and publish 1.5.0 + 1.6.0 on the mock registry.
    lpm_registry::set_metadata_cache_validation_time(
        &project.cache_dir(),
        std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600),
    );
    project.write_file(
        "package.json",
        r#"{"name":"prefer-offline-upgrade-range","version":"1.0.0","dependencies":{"rng-pkg":"^1.5.0"}}"#,
    );

    mock.server().reset().await;
    let mut packument_new = mock.package_metadata("rng-pkg", "1.4.0", &v140);
    let m150 = mock.package_metadata("rng-pkg", "1.5.0", &v150);
    let m160 = mock.package_metadata("rng-pkg", "1.6.0", &v160);
    packument_new["dist-tags"]["latest"] = serde_json::json!("1.6.0");
    packument_new["versions"]["1.5.0"] = m150["versions"]["1.5.0"].clone();
    packument_new["versions"]["1.6.0"] = m160["versions"]["1.6.0"].clone();
    Mock::given(method("GET"))
        .and(path("/rng-pkg"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&packument_new)
                .insert_header("etag", "\"rng-2\"")
                .insert_header("cache-control", "public, max-age=300"),
        )
        .mount(mock.server())
        .await;

    let up = lpm_with_registry(&project, &mock.url())
        .args(["upgrade", "--prefer-offline", "--dry-run", "--json"])
        .output()
        .expect("upgrade --prefer-offline --dry-run");
    assert!(
        up.status.success(),
        "upgrade --prefer-offline --dry-run failed:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&up.stdout),
        String::from_utf8_lossy(&up.stderr),
    );
    let json: serde_json::Value = serde_json::from_slice(&up.stdout).unwrap();
    let target = json["packages"]
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(|u| u["to"].as_str())
        .unwrap_or("");
    assert_eq!(
        target, "1.6.0",
        "upgrade must revalidate unsatisfied range ^1.5.0 rather than downgrading to cached 1.4.0: {json}"
    );
}

#[tokio::test]
async fn prefer_offline_resolve_reads_project_lpm_toml_from_subdirectory() {
    let mock = MockRegistry::start().await;
    let v100 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "sub-pkg", "version": "1.0.0" }),
        &[],
    );
    let packument = mock.package_metadata("sub-pkg", "1.0.0", &v100);
    Mock::given(method("GET"))
        .and(path("/sub-pkg"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&packument)
                .insert_header("etag", "\"sub-1\"")
                .insert_header("cache-control", "public, max-age=300"),
        )
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("sub-pkg", "1.0.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(v100)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;

    let project = TempProject::empty(
        r#"{"name":"prefer-offline-subdir","version":"1.0.0","dependencies":{"sub-pkg":"^1.0.0"}}"#,
    );
    // Seed the complete packument cache (`npm-direct:sub-pkg`) via `lpm resolve`.
    let seed = lpm_with_registry(&project, &mock.url())
        .args(["resolve", "sub-pkg@^1.0.0", "--json"])
        .output()
        .expect("seed lpm resolve");
    assert!(
        seed.status.success(),
        "seed lpm resolve failed:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&seed.stdout),
        String::from_utf8_lossy(&seed.stderr),
    );
    project.write_file("lpm.toml", "prefer-offline = true\n");
    let sub_dir = project.path().join("src");
    std::fs::create_dir_all(&sub_dir).unwrap();

    lpm_registry::set_metadata_cache_validation_time(
        &project.cache_dir(),
        std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600),
    );
    let before = mock
        .server()
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/sub-pkg")
        .count();

    let mut cmd = lpm_with_registry(&project, &mock.url());
    cmd.current_dir(&sub_dir);
    let out = cmd
        .args(["resolve", "sub-pkg@^1.0.0", "--json"])
        .output()
        .expect("lpm resolve from subdir");
    assert!(
        out.status.success(),
        "lpm resolve from subdir failed:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let after = mock
        .server()
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/sub-pkg")
        .count();
    assert_eq!(
        after, before,
        "lpm resolve run inside a subdirectory must honor project root lpm.toml prefer-offline=true"
    );

    // Passing `--no-prefer-offline` from the subdirectory overrides `lpm.toml`.
    let mut forced_cmd = lpm_with_registry(&project, &mock.url());
    forced_cmd.current_dir(&sub_dir);
    let forced = forced_cmd
        .args(["resolve", "sub-pkg@^1.0.0", "--no-prefer-offline", "--json"])
        .output()
        .expect("lpm resolve --no-prefer-offline from subdir");
    assert!(forced.status.success());
    let after_forced = mock
        .server()
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/sub-pkg")
        .count();
    assert!(
        after_forced > before,
        "--no-prefer-offline from subdir must override project root lpm.toml"
    );
}

#[tokio::test]
async fn prefer_offline_unmatched_required_peer_falls_back_to_cached_manifest_when_registry_errors()
{
    let mock = MockRegistry::start().await;
    let peer_tarball = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "probe-ghost-peer", "version": "1.0.0" }),
        &[],
    );
    let plugin_tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "probe-plugin",
            "version": "1.0.0",
            "peerDependencies": { "probe-ghost-peer": "^9.0.0" }
        }),
        &[],
    );
    let peer_doc = mock.package_metadata("probe-ghost-peer", "1.0.0", &peer_tarball);
    let mut plugin_doc = mock.package_metadata("probe-plugin", "1.0.0", &plugin_tarball);
    plugin_doc["versions"]["1.0.0"]["peerDependencies"] =
        serde_json::json!({ "probe-ghost-peer": "^9.0.0" });

    for (name, doc, tb) in [
        ("probe-ghost-peer", &peer_doc, peer_tarball),
        ("probe-plugin", &plugin_doc, plugin_tarball),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(doc)
                    .insert_header("etag", format!("\"{name}-1\""))
                    .insert_header("cache-control", "public, max-age=300"),
            )
            .mount(mock.server())
            .await;
        Mock::given(method("GET"))
            .and(path(MockRegistry::tarball_path(name, "1.0.0")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(tb)
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(mock.server())
            .await;
    }

    let project = TempProject::empty(
        r#"{"name":"prefer-offline-peer","version":"1.0.0","dependencies":{"probe-ghost-peer":"^1.0.0","probe-plugin":"^1.0.0"}}"#,
    );
    install(&project, &mock);

    // Replace mock registry responses with 503 while cached metadata is within 24h.
    lpm_registry::set_metadata_cache_validation_time(
        &project.cache_dir(),
        std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600),
    );
    std::fs::remove_file(project.path().join("lpm.lock")).unwrap();
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    mock.server().reset().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .mount(mock.server())
        .await;

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "--prefer-offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("lpm install --prefer-offline with 503 peer refresh");
    assert!(
        out.status.success(),
        "prefer-offline install must fall back to cached peer manifest when revalidation returns 503\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}
