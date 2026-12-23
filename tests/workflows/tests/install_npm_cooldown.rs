//! Workflow coverage for a minimum release age configured for npm or pnpm.

#[allow(unused_imports)]
use crate::support;

use support::mock_registry::{MockRegistry, PackumentRanges, make_tarball_from_pkg_json};
use support::{TempProject, lpm_with_registry};
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

const SETTLED: &str = "1.0.0";
const NEW: &str = "1.1.0";
const DAY_SECS: u64 = 86_400;

/// Writes a file into the LPM folder of the project's home.
fn write_home_file(project: &TempProject, name: &str, content: &str) {
    let folder = project.home().join(".lpm");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join(name), content).unwrap();
}

fn published_days_ago(days: i64) -> String {
    (lpm_common::Timestamp::now() - lpm_common::timestamp::Duration::days(days))
        .to_rfc3339_milliseconds()
}

/// `parent`, which depends on `child`, and `other`. Each has a version
/// published a year ago and one published five days ago.
async fn registry() -> MockRegistry {
    registry_settled_for(365).await
}

async fn registry_settled_for(days: i64) -> MockRegistry {
    let mock = MockRegistry::start().await;
    for (name, dependencies) in [
        ("parent", serde_json::json!({ "child": "^1.0.0" })),
        ("child", serde_json::json!({})),
        ("other", serde_json::json!({})),
    ] {
        let mut document = serde_json::Value::Null;
        for (version, published) in [
            (SETTLED, published_days_ago(days)),
            (NEW, published_days_ago(5)),
        ] {
            let tarball = make_tarball_from_pkg_json(
                serde_json::json!({ "name": name, "version": version, "dependencies": dependencies }),
                &[],
            );
            let mut metadata = mock.package_metadata(name, version, &tarball);
            metadata["versions"][version]["dependencies"] = dependencies.clone();
            if document.is_null() {
                document = metadata;
            } else {
                document["versions"][version] = metadata["versions"][version].clone();
                document["dist-tags"]["latest"] = version.into();
            }
            document["time"][version] = published.into();
            Mock::given(method("GET"))
                .and(path(MockRegistry::tarball_path(name, version)))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(tarball))
                .mount(mock.server())
                .await;
        }
        mock.with_npm_package_documents(
            &document,
            &published_days_ago(0),
            PackumentRanges::Ignored,
        )
        .await;
    }
    mock
}

fn project(lpm: serde_json::Value) -> TempProject {
    TempProject::empty(
        &serde_json::json!({
            "name": "app",
            "version": "1.0.0",
            "dependencies": { "parent": "^1.0.0" },
            "lpm": lpm,
        })
        .to_string(),
    )
}

fn install(project: &TempProject, mock: &MockRegistry, options: &[&str]) -> std::process::Output {
    lpm_with_registry(project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .args(options)
        .output()
        .unwrap()
}

/// The versions of `parent` and `child` an install locked.
fn installed(project: &TempProject, mock: &MockRegistry, options: &[&str]) -> [String; 2] {
    let output = install(project, mock, options);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    locked(&project.path().join("lpm.lock"))
}

fn locked(lockfile: &std::path::Path) -> [String; 2] {
    let lockfile = lpm_lockfile::Lockfile::read_from_file(lockfile).unwrap();
    ["parent", "child"].map(|name| {
        lockfile
            .packages
            .iter()
            .find(|package| package.name == name)
            .unwrap()
            .version
            .clone()
    })
}

#[tokio::test]
async fn an_npm_or_pnpm_minimum_release_age_holds_back_new_versions_of_every_dependency() {
    let mock = registry().await;
    for (file, content) in [
        (".npmrc", "min-release-age=30\n"),
        (".npmrc", "minimum-release-age=43200\n"),
        ("pnpm-workspace.yaml", "minimumReleaseAge: 43200\n"),
    ] {
        let project = project(serde_json::json!({}));
        project.write_file(file, content);

        assert_eq!(
            installed(&project, &mock, &[]),
            [SETTLED, SETTLED],
            "{content}"
        );
    }
}

#[tokio::test]
async fn new_versions_install_when_no_minimum_release_age_is_configured() {
    let mock = registry().await;
    let project = project(serde_json::json!({}));
    project.write_file(".npmrc", "fund=false\n");

    assert_eq!(installed(&project, &mock, &[]), [NEW, NEW]);
}

#[tokio::test]
async fn packages_npm_or_pnpm_excludes_from_its_release_age_install_their_newest_version() {
    let mock = registry().await;
    for (file, content) in [
        (
            ".npmrc",
            "min-release-age=30\nmin-release-age-exclude[]=other\nmin-release-age-exclude[]=parent\n",
        ),
        (
            ".npmrc",
            "min-release-age=30\nmin-release-age-exclude=other, parent\n",
        ),
        (
            "pnpm-workspace.yaml",
            "minimumReleaseAge: 43200\nminimumReleaseAgeExclude:\n  - other\n  - parent@1.0.5 || 1.1.0\n",
        ),
    ] {
        let project = project(serde_json::json!({}));
        project.write_file(file, content);

        assert_eq!(installed(&project, &mock, &[]), [NEW, SETTLED], "{content}");
    }
}

#[tokio::test]
async fn a_release_age_set_for_lpm_decides_over_npms() {
    let mock = registry().await;

    let manifest = project(serde_json::json!({ "minimumReleaseAge": 0 }));
    manifest.write_file(".npmrc", "min-release-age=30\n");
    assert_eq!(installed(&manifest, &mock, &[]), [NEW, NEW]);

    let command_line = project(serde_json::json!({}));
    command_line.write_file(".npmrc", "min-release-age=30\n");
    assert_eq!(
        installed(&command_line, &mock, &["--min-release-age=0"]),
        [NEW, NEW]
    );

    let global = project(serde_json::json!({}));
    global.write_file(".npmrc", "min-release-age=30\n");
    write_home_file(
        &global,
        "config.toml",
        &format!("minimum-release-age-secs = {DAY_SECS}\n"),
    );
    assert_eq!(installed(&global, &mock, &[]), [NEW, NEW]);
}

#[tokio::test]
async fn a_managed_minimum_release_age_applies_without_any_other_setting_and_over_a_shorter_one() {
    let mock = registry().await;
    for npmrc in ["", "min-release-age=1\nmin-release-age-exclude[]=parent\n"] {
        let project = project(serde_json::json!({}));
        project.write_file(".npmrc", npmrc);
        write_home_file(
            &project,
            "security-policy.toml",
            &format!(
                "minimum-release-age-secs = {}\nrelease-age-policy = \"strict\"\n",
                30 * DAY_SECS
            ),
        );

        assert_eq!(
            installed(&project, &mock, &[]),
            [SETTLED, SETTLED],
            "{npmrc:?}"
        );
    }
}

#[tokio::test]
async fn a_workspace_member_waits_for_its_roots_pnpm_release_age() {
    let mock = registry().await;
    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "pnpm-workspace.yaml",
        "packages:\n  - packages/*\nminimumReleaseAge: 43200\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"parent":"^1.0.0"}}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/app"))
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{output:?}");
    let parent: serde_json::Value =
        serde_json::from_str(&project.read_file("packages/app/node_modules/parent/package.json"))
            .unwrap();
    assert_eq!(parent["version"], SETTLED);
}

#[tokio::test]
async fn a_package_skips_the_wait_only_when_npm_and_pnpm_both_exclude_it() {
    let mock = registry().await;
    for (pnpm_exclude, parent) in [
        ("", SETTLED),
        ("minimum-release-age-exclude[]=other\n", SETTLED),
        ("minimum-release-age-exclude[]=parent\n", NEW),
        ("minimum-release-age-exclude[]=parent@1.1.0\n", NEW),
    ] {
        let project = project(serde_json::json!({}));
        project.write_file(
            ".npmrc",
            &format!(
                "min-release-age=30\nmin-release-age-exclude[]=parent\nminimum-release-age=14400\n{pnpm_exclude}"
            ),
        );

        assert_eq!(
            installed(&project, &mock, &[]),
            [parent, SETTLED],
            "{pnpm_exclude:?}"
        );
    }
}

#[tokio::test]
async fn versions_already_locked_install_though_npms_release_age_would_hold_them_back() {
    let mock = registry().await;
    let project = project(serde_json::json!({}));
    project.write_file(".npmrc", "min-release-age=1\n");
    assert_eq!(installed(&project, &mock, &[]), [NEW, NEW]);
    project.write_file(".npmrc", "min-release-age=30\n");

    for options in [&["--frozen-lockfile"][..], &[][..]] {
        std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
        let output = install(&project, &mock, options);

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{options:?}: {stderr}");
        assert!(
            !stderr.contains("New releases wait"),
            "nothing is picked: {options:?}: {stderr}"
        );
        assert_eq!(locked(&project.path().join("lpm.lock")), [NEW, NEW]);
    }

    project.write_file(
        "package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"parent":"^1.0.0"},"lpm":{"minimumReleaseAgePolicy":"strict"}}"#,
    );
    let output = install(&project, &mock, &["--frozen-lockfile"]);
    assert!(
        !output.status.success(),
        "LPM's own strict policy checks locked versions too: {output:?}"
    );
}

#[tokio::test]
async fn a_shorter_npm_release_age_does_not_shorten_the_one_in_lpms_global_config() {
    let mock = registry().await;
    let project = project(serde_json::json!({}));
    project.write_file(
        ".npmrc",
        "min-release-age=1\nmin-release-age-exclude[]=parent\n",
    );
    write_home_file(
        &project,
        "config.toml",
        "minimum-release-age-secs = 2592000\nrelease-age-policy = \"strict\"\n",
    );

    assert_eq!(installed(&project, &mock, &[]), [SETTLED, SETTLED]);
}

#[tokio::test]
async fn adding_a_dependency_keeps_the_versions_locked_before_npms_release_age() {
    let mock = registry().await;
    for range in ["^1.0.0", NEW] {
        let project = TempProject::empty(
            &serde_json::json!({
                "name": "app",
                "version": "1.0.0",
                "dependencies": { "parent": range },
            })
            .to_string(),
        );
        assert_eq!(installed(&project, &mock, &[]), [NEW, NEW]);
        project.write_file(".npmrc", "min-release-age=30\n");

        assert_eq!(
            installed(&project, &mock, &["other"]),
            [NEW, NEW],
            "{range}"
        );
        let lockfile =
            lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
        assert!(
            lockfile
                .packages
                .iter()
                .any(|package| package.name == "other" && package.version == SETTLED),
            "{range}: the added package waits"
        );
    }
}

#[tokio::test]
async fn a_version_locked_from_a_folder_does_not_let_the_registrys_skip_the_wait() {
    let mock = registry().await;
    let project = TempProject::empty(
        r#"{"name":"app","version":"1.0.0","dependencies":{"other":"file:./local"}}"#,
    );
    project.write_file(
        "local/package.json",
        &serde_json::json!({ "name": "other", "version": NEW }).to_string(),
    );
    project.write_file(".npmrc", "min-release-age=30\n");
    let output = install(&project, &mock, &[]);
    assert!(output.status.success(), "{output:?}");

    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "app",
            "version": "1.0.0",
            "dependencies": { "other": NEW },
        })
        .to_string(),
    );
    let output = install(&project, &mock, &[]);

    assert!(!output.status.success(), "{output:?}");
}

#[tokio::test]
async fn a_version_locked_from_another_registry_does_not_let_npms_skip_the_wait() {
    let (other, npm) = (registry().await, registry_settled_for(3).await);
    let manifest = |dependencies: serde_json::Value| {
        serde_json::json!({ "name": "app", "version": "1.0.0", "dependencies": dependencies })
            .to_string()
    };
    let project = TempProject::empty(&manifest(
        serde_json::json!({ "parent": SETTLED, "child": "^1.0.0" }),
    ));
    project.write_file(
        ".npmrc",
        &format!("registry={}/\nmin-release-age=30\n", other.url()),
    );
    assert_eq!(installed(&project, &other, &[]), [SETTLED, SETTLED]);

    project.write_file(".npmrc", "min-release-age=30\n");
    project.write_file(
        "package.json",
        &manifest(serde_json::json!({ "parent": SETTLED, "child": SETTLED })),
    );
    let output = lpm_with_registry(&project, &other.url())
        .env("LPM_INTERNAL_TEST_NPM_REGISTRY_URL", npm.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();

    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("published too recently"),
        "{output:?}"
    );
}

#[tokio::test]
async fn a_release_age_that_is_no_number_is_reported_without_its_value_and_not_applied() {
    let mock = registry().await;
    let project = project(serde_json::json!({}));
    project.write_file(
        ".npmrc",
        "min-release-age=${LPM_TEST_AGE}\nminimum-release-age=1\nminimum-release-age-exclude=${LPM_TEST_EXCLUDED}\n",
    );

    for options in [&[][..], &["--force", "--json"][..]] {
        let output = lpm_with_registry(&project, &mock.url())
            .env("LPM_TEST_AGE", "value-from-the-environment")
            .env("LPM_TEST_EXCLUDED", "other from the environment")
            .args(["install", "--no-security-summary", "--no-skills"])
            .args(options)
            .output()
            .unwrap();

        assert!(output.status.success(), "{output:?}");
        let printed = [output.stdout, output.stderr]
            .map(|text| String::from_utf8(text).unwrap())
            .concat();
        assert!(!printed.contains("from-the-environment"), "{printed}");
        assert!(!printed.contains("from the environment"), "{printed}");
        if options.is_empty() {
            assert!(
                printed.contains("min-release-age") && printed.contains("number of days"),
                "{printed}"
            );
            assert!(
                printed.contains("minimumReleaseAge") && printed.contains("exclu"),
                "{printed}"
            );
        }
    }
}

#[tokio::test]
async fn an_install_that_npms_release_age_blocks_names_the_setting() {
    let mock = registry().await;
    let project = TempProject::empty(&format!(
        r#"{{"name":"app","version":"1.0.0","dependencies":{{"child":"{NEW}"}}}}"#
    ));
    project.write_file(".npmrc", "min-release-age=30\n");

    let output = install(&project, &mock, &[]);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("New releases wait 30d before they install (npm's min-release-age)"),
        "{stderr}"
    );
}
