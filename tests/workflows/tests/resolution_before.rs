#[allow(unused_imports)]
use crate::support;

use std::collections::BTreeMap;
use support::mock_registry::{MockRegistry, PackumentRanges, make_tarball_from_pkg_json};
use support::{TempProject, lpm_with_registry};
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

async fn mount_timed_npm_package(
    mock: &MockRegistry,
    name: &str,
    versions: &[(&str, Option<&str>, serde_json::Value)],
    modified: &str,
) {
    let mut versions_map = serde_json::Map::new();
    let mut time_map = serde_json::Map::new();
    let mut latest = versions
        .last()
        .expect("package needs at least one version")
        .0
        .to_string();

    for (version, published_at, deps) in versions {
        let tarball = make_tarball_from_pkg_json(
            serde_json::json!({
                "name": name,
                "version": version,
                "dependencies": deps,
            }),
            &[],
        );
        let single = mock.package_metadata(name, version, &tarball);
        let mut version_doc = single["versions"][*version].clone();
        version_doc["dependencies"] = deps.clone();
        versions_map.insert((*version).to_string(), version_doc);
        if let Some(ts) = published_at {
            time_map.insert((*version).to_string(), serde_json::Value::from(*ts));
        }
        latest = (*version).to_string();

        Mock::given(method("GET"))
            .and(path(MockRegistry::tarball_path(name, version)))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(tarball)
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(mock.server())
            .await;
    }

    let metadata = serde_json::json!({
        "name": name,
        "dist-tags": { "latest": latest },
        "versions": versions_map,
        "time": time_map,
    });
    mock.with_npm_package_documents(&metadata, modified, PackumentRanges::Ignored)
        .await;
}

fn locked_versions(project: &TempProject) -> BTreeMap<String, String> {
    let lock_text = std::fs::read_to_string(project.path().join("lpm.lock"))
        .expect("lpm.lock must exist after install");
    let lock = lpm_lockfile::Lockfile::from_toml(&lock_text).expect("lpm.lock must parse");
    lock.packages
        .into_iter()
        .chain(lock.workspace_packages.into_values())
        .map(|pkg| (pkg.name, pkg.version))
        .collect()
}

fn assert_ok(output: &std::process::Output, context: &str) {
    assert!(
        output.status.success(),
        "{context} failed (code {:?})\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[tokio::test]
async fn install_before_calendar_date_includes_exact_midnight_utc_and_excludes_later_versions() {
    let mock = MockRegistry::start().await;
    mount_timed_npm_package(
        &mock,
        "time-pkg",
        &[
            (
                "1.0.0",
                Some("2025-12-31T23:59:59.000Z"),
                serde_json::json!({}),
            ),
            (
                "1.1.0",
                Some("2026-01-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
            (
                "1.2.0",
                Some("2026-01-01T00:00:01.000Z"),
                serde_json::json!({}),
            ),
        ],
        "2026-01-01T00:00:01.000Z",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"before-date-app","version":"1.0.0","dependencies":{"time-pkg":"^1.0.0"}}"#,
    );
    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run lpm install --before");
    assert_ok(&out, "lpm install --before 2026-01-01");

    assert_eq!(
        locked_versions(&project)
            .get("time-pkg")
            .map(String::as_str),
        Some("1.1.0")
    );
}

#[tokio::test]
async fn cli_before_flag_overrides_lpm_before_env_and_accepts_rfc3339_offsets() {
    let mock = MockRegistry::start().await;
    mount_timed_npm_package(
        &mock,
        "offset-pkg",
        &[
            (
                "1.0.0",
                Some("2025-12-31T23:59:59.000Z"),
                serde_json::json!({}),
            ),
            (
                "1.1.0",
                Some("2026-01-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
            (
                "1.2.0",
                Some("2026-02-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
        ],
        "2026-02-01T00:00:00.000Z",
    )
    .await;

    let env_project = TempProject::empty(
        r#"{"name":"env-before-app","version":"1.0.0","dependencies":{"offset-pkg":"^1.0.0"}}"#,
    );
    let out = lpm_with_registry(&env_project, &mock.url())
        .env("LPM_BEFORE", "2026-01-01T02:00:00+02:00")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run lpm install with LPM_BEFORE");
    assert_ok(&out, "lpm install with LPM_BEFORE");
    assert_eq!(
        locked_versions(&env_project)
            .get("offset-pkg")
            .map(String::as_str),
        Some("1.1.0")
    );

    let cli_project = TempProject::empty(
        r#"{"name":"cli-before-app","version":"1.0.0","dependencies":{"offset-pkg":"^1.0.0"}}"#,
    );
    let out = lpm_with_registry(&cli_project, &mock.url())
        .env("LPM_BEFORE", "2026-03-01")
        .args([
            "install",
            "--before",
            "2025-12-31T23:59:59Z",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run lpm install with CLI --before overriding LPM_BEFORE");
    assert_ok(&out, "CLI --before overriding LPM_BEFORE");
    assert_eq!(
        locked_versions(&cli_project)
            .get("offset-pkg")
            .map(String::as_str),
        Some("1.0.0")
    );
}

#[tokio::test]
async fn before_rejects_naive_timestamps_invalid_dates_and_malformed_env_fail_closed() {
    let mock = MockRegistry::start().await;
    mount_timed_npm_package(
        &mock,
        "valid-pkg",
        &[(
            "1.0.0",
            Some("2025-01-01T00:00:00.000Z"),
            serde_json::json!({}),
        )],
        "2025-01-01T00:00:00.000Z",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"bad-before-app","version":"1.0.0","dependencies":{"valid-pkg":"^1.0.0"}}"#,
    );

    for bad_arg in [
        "2026-01-01T12:00:00",
        "2026-02-30",
        "2026-01-01 00:00:00Z",
        "",
    ] {
        let out = lpm_with_registry(&project, &mock.url())
            .args([
                "install",
                "--before",
                bad_arg,
                "--no-security-summary",
                "--no-skills",
            ])
            .output()
            .expect("spawn lpm install with invalid --before");
        assert!(
            !out.status.success(),
            "expected --before={bad_arg:?} to fail closed"
        );
    }

    // Install cleanly first so sync_noop state is warm, then confirm malformed
    // LPM_BEFORE still fails closed rather than hitting sync_noop.
    let clean = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("initial clean install");
    assert_ok(&clean, "initial clean install");

    let bad_env = lpm_with_registry(&project, &mock.url())
        .env("LPM_BEFORE", "2026-01-01T12:00:00")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run lpm install with malformed LPM_BEFORE");
    assert!(
        !bad_env.status.success(),
        "malformed LPM_BEFORE must fail closed even on an otherwise up-to-date project"
    );
}

#[tokio::test]
async fn before_fails_closed_when_publish_time_is_missing_for_recent_packument() {
    let mock = MockRegistry::start().await;
    mount_timed_npm_package(
        &mock,
        "undated-pkg",
        &[
            (
                "1.0.0",
                Some("2025-01-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
            ("2.0.0", None, serde_json::json!({})),
        ],
        "2026-06-01T00:00:00.000Z",
    )
    .await;

    let pinned_undated = TempProject::empty(
        r#"{"name":"undated-app","version":"1.0.0","dependencies":{"undated-pkg":"^2.0.0"}}"#,
    );
    let out = lpm_with_registry(&pinned_undated, &mock.url())
        .args([
            "install",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run lpm install on undated version");
    assert!(
        !out.status.success(),
        "missing time[version] on a recent packument must fail closed under --before"
    );

    let wildcard = TempProject::empty(
        r#"{"name":"wildcard-app","version":"1.0.0","dependencies":{"undated-pkg":"*"}}"#,
    );
    let out = lpm_with_registry(&wildcard, &mock.url())
        .args([
            "install",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run lpm install wildcard fallback");
    assert_ok(&out, "wildcard install falling back past undated 2.0.0");
    assert_eq!(
        locked_versions(&wildcard)
            .get("undated-pkg")
            .map(String::as_str),
        Some("1.0.0")
    );
}

#[tokio::test]
async fn before_round_trips_through_ci_frozen_and_offline_recording_real_publish_time_not_modified()
{
    let mock = MockRegistry::start().await;
    // Version 1.0.0 was published in Jan 2025, while packument `modified` was
    // updated in Mar 2025 (both before the Apr 2025 cutoff). Lockfile must
    // record the real Jan publish time, never the Mar packument modified time.
    mount_timed_npm_package(
        &mock,
        "old-pkg",
        &[(
            "1.0.0",
            Some("2025-01-15T00:00:00.000Z"),
            serde_json::json!({}),
        )],
        "2025-03-15T00:00:00.000Z",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"old-pkg-app","version":"1.0.0","dependencies":{"old-pkg":"^1.0.0"}}"#,
    );
    let install = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--before",
            "2025-04-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("initial install --before");
    assert_ok(&install, "initial install --before on old packument");

    let lock_text = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(
        lock_text.contains("2025-01-15T00:00:00.000Z"),
        "lpm.lock must record the real version publish time (Jan 2025), not modified (Mar 2025):\n{lock_text}"
    );
    assert!(
        !lock_text.contains("2025-03-15T00:00:00.000Z"),
        "lpm.lock must NOT record packument modified as registry-published-at:\n{lock_text}"
    );

    // Tightening to Feb 2025 must STILL pass because the real publish time was Jan 2025.
    let ci_feb = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--before",
            "2025-02-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("lpm ci --before 2025-02-01");
    assert_ok(
        &ci_feb,
        "lpm ci --before 2025-02-01 against real Jan publish time",
    );

    let offline_ok = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--frozen-lockfile",
            "--offline",
            "--before",
            "2025-02-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("lpm install --frozen-lockfile --offline --before");
    assert_ok(
        &offline_ok,
        "lpm install --frozen-lockfile --offline --before",
    );

    let ci_tighter = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--before",
            "2025-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("lpm ci --before tighter cutoff");
    assert!(
        !ci_tighter.status.success(),
        "lpm ci --before 2025-01-01 must reject locked 2025-01-15 package"
    );
}

#[tokio::test]
async fn before_invalidates_stale_lockfile_on_mutable_install_and_blocks_ci_until_refreshed() {
    let mock = MockRegistry::start().await;
    mount_timed_npm_package(
        &mock,
        "drift-pkg",
        &[
            (
                "1.0.0",
                Some("2025-06-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
            (
                "1.5.0",
                Some("2026-06-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
        ],
        "2026-06-01T00:00:00.000Z",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"drift-app","version":"1.0.0","dependencies":{"drift-pkg":"^1.0.0"}}"#,
    );

    // 1. Plain install picks 1.5.0 (published 2026-06-01).
    let plain = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("plain install");
    assert_ok(&plain, "plain install");
    assert_eq!(
        locked_versions(&project)
            .get("drift-pkg")
            .map(String::as_str),
        Some("1.5.0")
    );

    // 2. `lpm ci --before 2026-01-01` must reject the lockfile.
    let ci_blocked = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("lpm ci --before on stale lockfile");
    assert!(
        !ci_blocked.status.success(),
        "lpm ci --before must fail when lockfile holds newer or undated packages"
    );

    // 3. Mutable `lpm install --before 2026-01-01` invalidates sync_noop and
    //    stale lockfile, re-resolving down to 1.0.0.
    let re_resolved = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("mutable install --before");
    assert_ok(&re_resolved, "mutable install --before 2026-01-01");
    assert_eq!(
        locked_versions(&project)
            .get("drift-pkg")
            .map(String::as_str),
        Some("1.0.0")
    );

    // 4. Now `lpm ci --before 2026-01-01` succeeds.
    let ci_ok = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("lpm ci --before after refresh");
    assert_ok(&ci_ok, "lpm ci --before after refresh");
}

#[tokio::test]
async fn before_cannot_be_bypassed_by_allow_new_or_minimum_release_age_exclude() {
    let mock = MockRegistry::start().await;
    mount_timed_npm_package(
        &mock,
        "exempt-pkg",
        &[
            (
                "1.0.0",
                Some("2025-06-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
            (
                "1.5.0",
                Some("2026-06-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
        ],
        "2026-06-01T00:00:00.000Z",
    )
    .await;

    let excluded_project = TempProject::empty(
        r#"{
            "name": "no-bypass-exclude-app",
            "version": "1.0.0",
            "dependencies": { "exempt-pkg": "^1.0.0" },
            "lpm": {
                "minimumReleaseAge": 86400,
                "minimumReleaseAgeExclude": ["exempt-pkg"]
            }
        }"#,
    );

    let out = lpm_with_registry(&excluded_project, &mock.url())
        .args([
            "install",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("install with minimumReleaseAgeExclude and --before");
    assert_ok(&out, "install with minimumReleaseAgeExclude and --before");
    assert_eq!(
        locked_versions(&excluded_project)
            .get("exempt-pkg")
            .map(String::as_str),
        Some("1.0.0"),
        "minimumReleaseAgeExclude must never bypass --before"
    );

    let allow_new_project = TempProject::empty(
        r#"{
            "name": "no-bypass-allow-new-app",
            "version": "1.0.0",
            "dependencies": { "exempt-pkg": "^1.0.0" }
        }"#,
    );
    let out = lpm_with_registry(&allow_new_project, &mock.url())
        .args([
            "install",
            "--allow-new",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("install with --allow-new and --before");
    assert_ok(&out, "install --allow-new --before 2026-01-01");
    assert_eq!(
        locked_versions(&allow_new_project)
            .get("exempt-pkg")
            .map(String::as_str),
        Some("1.0.0"),
        "--allow-new must never bypass --before"
    );
}

#[tokio::test]
async fn resolve_and_upgrade_respect_before_cutoff() {
    let mock = MockRegistry::start().await;
    mount_timed_npm_package(
        &mock,
        "upgrade-pkg",
        &[
            (
                "1.0.0",
                Some("2025-01-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
            (
                "1.1.0",
                Some("2025-12-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
            (
                "1.2.0",
                Some("2026-03-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
        ],
        "2026-03-01T00:00:00.000Z",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"resolve-upgrade-app","version":"1.0.0","dependencies":{"upgrade-pkg":"^1.0.0"}}"#,
    );

    // `lpm resolve --before 2026-01-01`
    let resolve_out = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "resolve",
            "upgrade-pkg@^1.0.0",
            "--before",
            "2026-01-01",
        ])
        .output()
        .expect("run lpm resolve --before");
    assert_ok(&resolve_out, "lpm resolve --before 2026-01-01");
    let resolve_json: serde_json::Value =
        serde_json::from_slice(&resolve_out.stdout).expect("valid resolve JSON");
    let resolved_versions: Vec<&str> = resolve_json["packages"]
        .as_array()
        .expect("packages array")
        .iter()
        .filter(|p| p["package"] == "upgrade-pkg")
        .filter_map(|p| p["version"].as_str())
        .collect();
    assert_eq!(resolved_versions, vec!["1.1.0"]);

    // Install 1.0.0 first, then `lpm upgrade --before 2026-01-01 --yes`.
    let initial = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--before",
            "2025-06-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("initial install at 2025-06-01");
    assert_ok(&initial, "initial install at 2025-06-01");
    assert_eq!(
        locked_versions(&project)
            .get("upgrade-pkg")
            .map(String::as_str),
        Some("1.0.0")
    );

    let upgrade_out = lpm_with_registry(&project, &mock.url())
        .args(["upgrade", "--before", "2026-01-01", "--yes"])
        .output()
        .expect("run lpm upgrade --before");
    assert_ok(&upgrade_out, "lpm upgrade --before 2026-01-01 --yes");
    assert_eq!(
        locked_versions(&project)
            .get("upgrade-pkg")
            .map(String::as_str),
        Some("1.1.0")
    );
}

#[tokio::test]
async fn workspace_recursive_install_and_ci_enforce_before_cutoff() {
    let mock = MockRegistry::start().await;
    mount_timed_npm_package(
        &mock,
        "ws-dep",
        &[
            (
                "1.0.0",
                Some("2025-05-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
            (
                "1.5.0",
                Some("2026-05-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
        ],
        "2026-05-01T00:00:00.000Z",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"ws-before-root","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"ws-dep":"^1.0.0"}}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"@ws/b","version":"1.0.0","dependencies":{"ws-dep":"^1.0.0"}}"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("workspace install --before");
    assert_ok(&install, "workspace install --before 2026-01-01");
    assert_eq!(
        locked_versions(&project).get("ws-dep").map(String::as_str),
        Some("1.0.0")
    );

    let ci_ok = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("workspace ci --before 2026-01-01");
    assert_ok(&ci_ok, "workspace ci --before 2026-01-01");

    let ci_tighter = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--before",
            "2025-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("workspace ci --before 2025-01-01");
    assert!(
        !ci_tighter.status.success(),
        "workspace lpm ci --before 2025-01-01 must reject locked 2025-05-01 ws-dep"
    );
}

#[tokio::test]
async fn before_enforces_subsecond_precision_on_resolution_lockfile_replay_and_freshness() {
    let mock = MockRegistry::start().await;
    mount_timed_npm_package(
        &mock,
        "subsec-pkg",
        &[
            (
                "1.0.0",
                Some("2026-01-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
            (
                "1.1.0",
                Some("2026-01-01T00:00:00.500Z"),
                serde_json::json!({}),
            ),
            (
                "1.2.0",
                Some("2026-01-01T00:00:00.900Z"),
                serde_json::json!({}),
            ),
        ],
        "2026-01-01T00:00:00.900Z",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"subsec-app","version":"1.0.0","dependencies":{"subsec-pkg":"^1.0.0"}}"#,
    );

    // Calendar date 2026-01-01 is exact 00:00:00.000Z: .500Z and .900Z must NOT leak past it.
    let midnight = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("install --before 2026-01-01");
    assert_ok(&midnight, "install --before 2026-01-01");
    assert_eq!(
        locked_versions(&project)
            .get("subsec-pkg")
            .map(String::as_str),
        Some("1.0.0")
    );

    // Install at .600Z picks 1.1.0 (.500Z) and excludes 1.2.0 (.900Z).
    let half_sec = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--before",
            "2026-01-01T00:00:00.600Z",
            "--force",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("install --before .600Z");
    assert_ok(&half_sec, "install --before .600Z");
    assert_eq!(
        locked_versions(&project)
            .get("subsec-pkg")
            .map(String::as_str),
        Some("1.1.0")
    );

    // Tightening within the SAME second (.200Z < .500Z) must fail lpm ci and
    // invalidate sync_noop on mutable install.
    let ci_tight = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--before",
            "2026-01-01T00:00:00.200Z",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("ci --before .200Z");
    assert!(
        !ci_tight.status.success(),
        "lpm ci --before .200Z must reject 1.1.0 published at .500Z"
    );

    let re_resolved = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--before",
            "2026-01-01T00:00:00.200Z",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("install --before .200Z");
    assert_ok(&re_resolved, "install --before .200Z");
    assert_eq!(
        locked_versions(&project)
            .get("subsec-pkg")
            .map(String::as_str),
        Some("1.0.0")
    );
}

#[tokio::test]
async fn before_transitive_undated_candidate_falls_back_to_older_dated_version() {
    let mock = MockRegistry::start().await;
    mount_timed_npm_package(
        &mock,
        "trans-child",
        &[
            (
                "1.0.0",
                Some("2025-06-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
            ("2.0.0", None, serde_json::json!({})),
        ],
        "2026-06-01T00:00:00.000Z",
    )
    .await;
    mount_timed_npm_package(
        &mock,
        "trans-parent",
        &[(
            "1.0.0",
            Some("2025-07-01T00:00:00.000Z"),
            serde_json::json!({ "trans-child": "*" }),
        )],
        "2025-07-01T00:00:00.000Z",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"trans-app","version":"1.0.0","dependencies":{"trans-parent":"^1.0.0"}}"#,
    );
    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("install with transitive undated candidate");
    assert_ok(&out, "install with transitive undated candidate");
    assert_eq!(
        locked_versions(&project)
            .get("trans-child")
            .map(String::as_str),
        Some("1.0.0")
    );
}

#[tokio::test]
async fn global_install_hydrates_npm_release_times_and_honors_before_cutoff() {
    let mock = MockRegistry::start().await;
    let name = "global-cli-tool";
    let mut versions_map = serde_json::Map::new();
    let mut time_map = serde_json::Map::new();
    for (version, published_at) in [
        ("1.0.0", "2025-06-01T00:00:00.000Z"),
        ("2.0.0", "2026-06-01T00:00:00.000Z"),
    ] {
        let tarball = make_tarball_from_pkg_json(
            serde_json::json!({
                "name": name,
                "version": version,
                "bin": { "global-cli-tool": "cli.js" },
            }),
            &[("cli.js", b"#!/usr/bin/env node\nconsole.log('ok');\n")],
        );
        let single = mock.package_metadata(name, version, &tarball);
        let mut version_doc = single["versions"][version].clone();
        version_doc["bin"] = serde_json::json!({ "global-cli-tool": "cli.js" });
        versions_map.insert(version.to_string(), version_doc);
        time_map.insert(version.to_string(), serde_json::Value::from(published_at));
        Mock::given(method("GET"))
            .and(path(MockRegistry::tarball_path(name, version)))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(tarball)
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(mock.server())
            .await;
    }
    let metadata = serde_json::json!({
        "name": name,
        "dist-tags": { "latest": "2.0.0" },
        "versions": versions_map,
        "time": time_map,
    });
    mock.with_npm_package_documents(
        &metadata,
        "2026-06-01T00:00:00.000Z",
        PackumentRanges::Ignored,
    )
    .await;

    let project = TempProject::empty(r#"{"name":"global-host","version":"1.0.0"}"#);
    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "-g",
            "global-cli-tool",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run lpm install -g --before");
    assert_ok(&out, "lpm install -g global-cli-tool --before 2026-01-01");
    let json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("install -g --json output");
    assert_eq!(json["version"].as_str(), Some("1.0.0"));
}

#[tokio::test]
async fn resolve_with_pubgrub_and_before_honors_cutoff() {
    let mock = MockRegistry::start().await;
    mount_timed_npm_package(
        &mock,
        "pubgrub-pkg",
        &[
            (
                "1.0.0",
                Some("2025-06-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
            (
                "1.5.0",
                Some("2026-06-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
        ],
        "2026-06-01T00:00:00.000Z",
    )
    .await;

    let project = TempProject::empty(r#"{"name":"pg-app","version":"1.0.0"}"#);
    let out = lpm_with_registry(&project, &mock.url())
        .env("LPM_RESOLVER", "pubgrub")
        .args([
            "--json",
            "resolve",
            "pubgrub-pkg@^1.0.0",
            "--before",
            "2026-01-01",
        ])
        .output()
        .expect("run lpm resolve --before under pubgrub");
    assert_ok(&out, "lpm resolve --before under LPM_RESOLVER=pubgrub");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid resolve JSON");
    let versions: Vec<&str> = json["packages"]
        .as_array()
        .expect("packages array")
        .iter()
        .filter(|p| p["package"] == "pubgrub-pkg")
        .filter_map(|p| p["version"].as_str())
        .collect();
    assert_eq!(versions, vec!["1.0.0"]);
}

#[tokio::test]
async fn global_update_honors_lpm_before_env_without_upgrading_past_cutoff() {
    let mock = MockRegistry::start().await;
    let name = "global-update-tool";
    let mut versions_map = serde_json::Map::new();
    let mut time_map = serde_json::Map::new();
    for (version, published_at) in [
        ("1.0.0", "2025-01-01T00:00:00.000Z"),
        ("1.1.0", "2025-06-01T00:00:00.000Z"),
        ("1.2.0", "2026-06-01T00:00:00.000Z"),
    ] {
        let tarball = make_tarball_from_pkg_json(
            serde_json::json!({
                "name": name,
                "version": version,
                "bin": { "global-update-tool": "cli.js" },
            }),
            &[("cli.js", b"#!/usr/bin/env node\nconsole.log('ok');\n")],
        );
        let single = mock.package_metadata(name, version, &tarball);
        let mut version_doc = single["versions"][version].clone();
        version_doc["bin"] = serde_json::json!({ "global-update-tool": "cli.js" });
        versions_map.insert(version.to_string(), version_doc);
        time_map.insert(version.to_string(), serde_json::Value::from(published_at));
        Mock::given(method("GET"))
            .and(path(MockRegistry::tarball_path(name, version)))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(tarball)
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(mock.server())
            .await;
    }
    let metadata = serde_json::json!({
        "name": name,
        "dist-tags": { "latest": "1.2.0" },
        "versions": versions_map,
        "time": time_map,
    });
    mock.with_npm_package_documents(
        &metadata,
        "2026-06-01T00:00:00.000Z",
        PackumentRanges::Ignored,
    )
    .await;

    let project = TempProject::empty(r#"{"name":"global-update-host","version":"1.0.0"}"#);
    let initial = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "-g",
            "global-update-tool",
            "--before",
            "2025-03-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("install -g 1.0.0");
    assert_ok(&initial, "initial install -g --before 2025-03-01");

    let updated = lpm_with_registry(&project, &mock.url())
        .env("LPM_BEFORE", "2026-01-01")
        .args(["--json", "global", "update", "global-update-tool"])
        .output()
        .expect("global update under LPM_BEFORE");
    assert_ok(&updated, "lpm global update under LPM_BEFORE=2026-01-01");
    let json: serde_json::Value =
        serde_json::from_slice(&updated.stdout).expect("global update JSON");
    assert_eq!(json["results"][0]["action"].as_str(), Some("upgraded"));
    assert_eq!(json["results"][0]["from"].as_str(), Some("1.0.0"));
    assert_eq!(json["results"][0]["to"].as_str(), Some("1.1.0"));
}

#[tokio::test]
async fn global_install_with_incomplete_time_map_selects_eligible_dated_version() {
    let mock = MockRegistry::start().await;
    let name = "global-partial-time";
    let mut versions_map = serde_json::Map::new();
    let mut time_map = serde_json::Map::new();
    for (version, published_at) in [("1.0.0", Some("2025-06-01T00:00:00.000Z")), ("2.0.0", None)] {
        let tarball = make_tarball_from_pkg_json(
            serde_json::json!({
                "name": name,
                "version": version,
                "bin": { "global-partial-time": "cli.js" },
            }),
            &[("cli.js", b"#!/usr/bin/env node\nconsole.log('ok');\n")],
        );
        let single = mock.package_metadata(name, version, &tarball);
        let mut version_doc = single["versions"][version].clone();
        version_doc["bin"] = serde_json::json!({ "global-partial-time": "cli.js" });
        versions_map.insert(version.to_string(), version_doc);
        if let Some(ts) = published_at {
            time_map.insert(version.to_string(), serde_json::Value::from(ts));
        }
        Mock::given(method("GET"))
            .and(path(MockRegistry::tarball_path(name, version)))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(tarball)
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(mock.server())
            .await;
    }
    let metadata = serde_json::json!({
        "name": name,
        "dist-tags": { "latest": "2.0.0" },
        "versions": versions_map,
        "time": time_map,
    });
    mock.with_npm_package_documents(
        &metadata,
        "2026-06-01T00:00:00.000Z",
        PackumentRanges::Ignored,
    )
    .await;

    let project = TempProject::empty(r#"{"name":"global-partial-host","version":"1.0.0"}"#);
    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "-g",
            "global-partial-time",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("install -g with incomplete time map");
    assert_ok(&out, "install -g with incomplete time map under --before");
    let json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("install -g --json output");
    assert_eq!(json["version"].as_str(), Some("1.0.0"));
}

#[tokio::test]
async fn strict_catalog_install_preflight_honors_before_cutoff() {
    let mock = MockRegistry::start().await;
    mount_timed_npm_package(
        &mock,
        "cat-pkg",
        &[
            (
                "1.5.0",
                Some("2025-06-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
            (
                "2.0.0",
                Some("2026-06-01T00:00:00.000Z"),
                serde_json::json!({}),
            ),
        ],
        "2026-06-01T00:00:00.000Z",
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "cat-ws",
  "private": true,
  "workspaces": ["packages/*"],
  "catalogs": { "default": { "cat-pkg": "^1.0.0" } },
  "lpm": { "catalogMode": "strict" }
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0"}"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "cat-pkg",
            "--filter",
            "@ws/app",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("catalog install with --before");
    assert_ok(&out, "workspace install strict catalog --before 2026-01-01");
    assert_eq!(
        locked_versions(&project).get("cat-pkg").map(String::as_str),
        Some("1.5.0")
    );
    let app_manifest: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(project.path().join("packages/app/package.json"))
            .expect("app package.json"),
    )
    .expect("parse app package.json");
    assert_eq!(
        app_manifest["dependencies"]["cat-pkg"].as_str(),
        Some("catalog:")
    );
}

#[tokio::test]
async fn same_second_before_cutoff_error_reports_subsecond_publish_timestamp() {
    let mock = MockRegistry::start().await;
    mount_timed_npm_package(
        &mock,
        "subsec-diag-pkg",
        &[(
            "1.0.0",
            Some("2026-01-01T00:00:00.900Z"),
            serde_json::json!({}),
        )],
        "2026-01-01T00:00:00.900Z",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"subsec-diag-app","version":"1.0.0","dependencies":{"subsec-diag-pkg":"^1.0.0"}}"#,
    );
    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--before",
            "2026-01-01T00:00:00.200Z",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("install blocked on same-second subsecond cutoff");
    assert!(
        !out.status.success(),
        "same-second post-cutoff version must be blocked"
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("2026-01-01T00:00:00.9Z"),
        "expected subsecond publish timestamp in diagnostic, got:\n{combined}"
    );
    assert!(
        combined.contains("2026-01-01T00:00:00.2Z"),
        "expected subsecond cutoff timestamp in diagnostic, got:\n{combined}"
    );
}

#[tokio::test]
async fn ci_before_fetches_missing_publish_times_without_changing_the_lockfile() {
    let mock = MockRegistry::start().await;
    mount_timed_npm_package(
        &mock,
        "ci-hydrate-old",
        &[(
            "1.0.0",
            Some("2025-06-01T00:00:00.000Z"),
            serde_json::json!({}),
        )],
        "2025-06-01T00:00:00.000Z",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"ci-hydrate-app","version":"1.0.0","dependencies":{"ci-hydrate-old":"1.0.0"}}"#,
    );
    // Ordinary install does not write incidental `registry-published-at` into lpm.lock.
    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run ordinary lpm install");
    assert_ok(&install, "ordinary install");
    let lockfile_bytes = std::fs::read(project.path().join("lpm.lock")).unwrap();
    let lockfile_text = String::from_utf8_lossy(&lockfile_bytes);
    assert!(
        !lockfile_text.contains("registry-published-at"),
        "ordinary install must not write incidental publish times into lpm.lock:\n{lockfile_text}"
    );

    // Clear cache so hydration actually fetches the publish time on demand.
    let metadata_cache = project.cache_dir().join("metadata");
    if metadata_cache.exists() {
        std::fs::remove_dir_all(&metadata_cache).unwrap();
    }

    // `lpm ci --before 2026-01-01` hydrates the missing publish time in memory, succeeds, and does not touch lpm.lock.
    let ci_pass = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run lpm ci --before 2026-01-01");
    assert_ok(&ci_pass, "lpm ci --before 2026-01-01");
    assert_eq!(
        std::fs::read(project.path().join("lpm.lock")).unwrap(),
        lockfile_bytes,
        "lpm ci --before must never rewrite the frozen lockfile"
    );

    // `lpm ci --before 2025-01-01` rejects the hydrated 2025-06-01 package and still does not touch lpm.lock.
    let ci_fail = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--before",
            "2025-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run lpm ci --before 2025-01-01");
    assert!(
        !ci_fail.status.success(),
        "lpm ci --before must reject a hydrated package published after the cutoff"
    );
    assert_eq!(
        std::fs::read(project.path().join("lpm.lock")).unwrap(),
        lockfile_bytes,
        "failed lpm ci --before must not rewrite the frozen lockfile"
    );
}

#[tokio::test]
async fn ci_before_sends_no_requests_when_every_time_is_recorded() {
    let mock = MockRegistry::start().await;
    mount_timed_npm_package(
        &mock,
        "ci-recorded-pkg",
        &[(
            "1.0.0",
            Some("2025-06-01T00:00:00.000Z"),
            serde_json::json!({}),
        )],
        "2025-06-01T00:00:00.000Z",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"ci-recorded-app","version":"1.0.0","dependencies":{"ci-recorded-pkg":"1.0.0"}}"#,
    );
    // Policy install records registry-published-at in lpm.lock.
    let install = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run policy install");
    assert_ok(&install, "policy install");
    assert!(
        project
            .read_file("lpm.lock")
            .contains("registry-published-at"),
        "install --before must record registry-published-at"
    );

    let before_count = mock.server().received_requests().await.unwrap().len();
    let ci_out = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--before",
            "2026-01-01",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run lpm ci --before with recorded times");
    assert_ok(&ci_out, "lpm ci --before with recorded times");

    let after = mock.server().received_requests().await.unwrap();
    let metadata_requests: Vec<_> = after[before_count..]
        .iter()
        .filter(|req| req.url.path() == "/ci-recorded-pkg")
        .collect();
    assert!(
        metadata_requests.is_empty(),
        "lpm ci --before must send zero packument requests when every publish time is recorded: {metadata_requests:#?}"
    );
}

#[tokio::test]
async fn a_lockfile_does_not_depend_on_cached_publish_times() {
    let mock = MockRegistry::start().await;
    mount_timed_npm_package(
        &mock,
        "det-lock-pkg",
        &[(
            "1.0.0",
            Some("2025-06-01T00:00:00.000Z"),
            serde_json::json!({}),
        )],
        "2025-06-01T00:00:00.000Z",
    )
    .await;

    let project_a = TempProject::empty(
        r#"{"name":"det-app","version":"1.0.0","dependencies":{"det-lock-pkg":"1.0.0"}}"#,
    );
    let out_a = lpm_with_registry(&project_a, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert_ok(&out_a, "cold ordinary install");
    let lock_a = project_a.read_file("lpm.lock");

    // Warm the metadata cache via an explicit --before resolve in the same HOME, then reinstall fresh.
    let project_b = TempProject::empty(
        r#"{"name":"det-app","version":"1.0.0","dependencies":{"det-lock-pkg":"1.0.0"}}"#,
    );
    let warm = lpm_with_registry(&project_b, &mock.url())
        .args(["resolve", "det-lock-pkg@1.0.0", "--before", "2026-01-01"])
        .output()
        .unwrap();
    assert_ok(&warm, "warm cache via resolve --before");
    let out_b = lpm_with_registry(&project_b, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert_ok(&out_b, "warm ordinary install");
    let lock_b = project_b.read_file("lpm.lock");

    assert!(
        !lock_a.contains("registry-published-at") && !lock_b.contains("registry-published-at"),
        "ordinary installs must not record incidental publish times"
    );
    assert_eq!(
        lock_a, lock_b,
        "cold and warm ordinary installs must emit identical lpm.lock files"
    );
}
