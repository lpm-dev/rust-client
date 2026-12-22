//! Workflow tests for `lpm tidy`.

#[allow(unused_imports)]
use crate::support;
#[path = "tidy_contract/mod.rs"]
mod tidy_contract;

use support::mock_registry::{MockRegistry, make_tarball};
use support::{TempProject, lpm, lpm_with_registry};

const REPORT_PACKAGE_JSON: &str = r#"{
  "name": "tidy-report",
  "version": "1.0.0",
  "scripts": {
    "build": "tsc -p tsconfig.json"
  },
  "dependencies": {
    "lodash": "^4.17.21",
    "react": "^18.2.0"
  },
  "devDependencies": {
    "typescript": "^5.4.0"
  }
}"#;

fn write_report_sources(project: &TempProject) {
    project.write_file(
        "src/index.js",
        r#"import React from "react";
import leftPad from "left-pad";
console.log(React, leftPad);
"#,
    );
}

fn manifest(project: &TempProject) -> serde_json::Value {
    serde_json::from_str(&project.read_file("package.json")).expect("package.json parses")
}

async fn mount_basic_packages(mock: &MockRegistry) {
    for (name, version) in [("react", "18.2.0"), ("lodash", "4.17.21")] {
        mock.with_package(name, version, &make_tarball(name, version))
            .await;
    }
}

#[test]
fn tidy_reports_unused_and_phantom_without_mutating_manifest() {
    let project = TempProject::empty(REPORT_PACKAGE_JSON);
    write_report_sources(&project);
    let before = project.read_file("package.json");

    let output = lpm(&project)
        .args(["tidy"])
        .output()
        .expect("failed to run lpm tidy");

    assert_eq!(
        output.status.code(),
        Some(1),
        "tidy must exit 1 when findings remain\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        project.read_file("package.json"),
        before,
        "report-only tidy must not rewrite package.json"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("lodash") && stderr.contains("unused"),
        "stderr must report unused lodash dependency:\n{stderr}"
    );
    assert!(
        stderr.contains("left-pad") && stderr.contains("phantom"),
        "stderr must report phantom left-pad import:\n{stderr}"
    );
    assert!(
        !stderr.contains("typescript"),
        "script-used TypeScript must not be reported unused:\n{stderr}"
    );
}

#[test]
fn tidy_reports_an_npm_subpath_of_a_builtin_name_as_a_phantom() {
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    project.write_file(
        "src/index.js",
        "import shim from \"process/browser\";\nimport fs from \"fs\";\nexport { shim, fs };\n",
    );

    let output = lpm(&project)
        .args(["tidy", "--json"])
        .output()
        .expect("failed to run lpm tidy --json");
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("tidy --json must be valid JSON");
    let phantoms: Vec<&str> = envelope["phantoms"]
        .as_array()
        .expect("phantoms must be an array")
        .iter()
        .filter_map(|phantom| phantom["name"].as_str())
        .collect();
    assert_eq!(phantoms, ["process"], "{envelope}");
}

#[test]
fn tidy_json_envelope_reports_unused_and_phantom_findings() {
    let project = TempProject::empty(REPORT_PACKAGE_JSON);
    write_report_sources(&project);

    let output = lpm(&project)
        .args(["tidy", "--json"])
        .output()
        .expect("failed to run lpm tidy --json");
    assert_eq!(
        output.status.code(),
        Some(1),
        "tidy --json must exit 1 when findings remain\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("tidy --json must be valid JSON");
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert_eq!(envelope["counts"]["unused"], serde_json::json!(1));
    assert_eq!(envelope["counts"]["phantoms"], serde_json::json!(1));

    insta::with_settings!({
        filters => vec![
            (r#""elapsed_ms": \d+"#, r#""elapsed_ms": "[ELAPSED]""#),
        ],
    }, {
        insta::assert_json_snapshot!("tidy_json_envelope_reports_unused_and_phantom_findings", envelope);
    });
}

#[test]
fn tidy_recognizes_multiline_and_repeated_same_line_imports() {
    let project = TempProject::empty(
        r#"{
  "name": "tidy-import-shapes",
  "version": "1.0.0",
  "dependencies": {
    "multiline-package": "1.0.0",
    "first-package": "1.0.0",
    "second-package": "1.0.0"
  }
}"#,
    );
    project.write_file(
        "src/index.js",
        r#"import {
  value
} from "multiline-package";
import "first-package"; import "second-package";
console.log(value);
"#,
    );

    let output = lpm(&project)
        .args(["tidy", "--json"])
        .output()
        .expect("failed to run lpm tidy --json");

    assert!(
        output.status.success(),
        "every imported dependency must be retained\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn tidy_ignores_import_syntax_inside_comments_and_strings() {
    let project = TempProject::empty(
        r#"{
  "name": "tidy-comment-imports",
  "version": "1.0.0"
}"#,
    );
    project.write_file(
        "src/index.js",
        r#"const value = 1; // require("line-comment-package")
const text = "import('string-package')";
/* import "block-comment-package"; */
console.log(value, text);
"#,
    );

    let output = lpm(&project)
        .args(["tidy", "--json"])
        .output()
        .expect("failed to run lpm tidy --json");

    assert!(
        output.status.success(),
        "comments and strings must not create phantom dependencies\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[test]
fn tidy_fix_preserves_manifest_when_a_source_file_cannot_be_read() {
    use std::os::unix::fs::PermissionsExt as _;

    let project = TempProject::empty(
        r#"{
  "name": "tidy-unreadable-source",
  "version": "1.0.0",
  "dependencies": {
    "possibly-used": "1.0.0"
  }
}"#,
    );
    project.write_file("src/index.js", r#"import "possibly-used";"#);
    let source_path = project.path().join("src/index.js");
    let mut permissions = std::fs::metadata(&source_path).unwrap().permissions();
    permissions.set_mode(0o000);
    std::fs::set_permissions(&source_path, permissions).unwrap();
    let before = project.read_file("package.json");

    let output = lpm(&project)
        .args(["tidy", "--fix"])
        .output()
        .expect("failed to run lpm tidy --fix");

    assert!(
        !output.status.success(),
        "tidy --fix must fail closed when source evidence cannot be read"
    );
    assert_eq!(
        project.read_file("package.json"),
        before,
        "tidy --fix must not mutate the manifest after incomplete analysis"
    );
}

#[tokio::test]
async fn tidy_fix_removes_unused_dependency_and_reconciles_lockfile() {
    let mock = MockRegistry::start().await;
    mount_basic_packages(&mock).await;
    let project = TempProject::empty(
        r#"{
  "name": "tidy-fix",
  "version": "1.0.0",
  "dependencies": {
    "lodash": "^4.17.21",
    "react": "^18.2.0"
  }
}"#,
    );
    project.write_file(
        "src/index.js",
        r#"import React from "react";
console.log(React);
"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to seed install before tidy");
    assert!(
        install.status.success(),
        "seed install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );
    assert!(
        project.read_file("lpm.lock").contains("lodash"),
        "seed lockfile must include lodash before tidy"
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["tidy", "--fix"])
        .output()
        .expect("failed to run lpm tidy --fix");
    assert!(
        output.status.success(),
        "tidy --fix failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let after = manifest(&project);
    assert!(after["dependencies"].get("lodash").is_none());
    assert_eq!(after["dependencies"]["react"], "^18.2.0");
    assert!(
        !project.read_file("lpm.lock").contains("lodash"),
        "tidy --fix must reconcile lpm.lock after pruning"
    );
    assert!(
        !project.path().join("node_modules").join("lodash").exists(),
        "tidy --fix must reconcile node_modules after pruning"
    );
}

#[tokio::test]
async fn workspace_member_tidy_fix_preserves_the_sibling_root_lockfile_projection() {
    let mock = MockRegistry::start().await;
    mount_basic_packages(&mock).await;
    mock.with_package(
        "sibling-pkg",
        "1.0.0",
        &make_tarball("sibling-pkg", "1.0.0"),
    )
    .await;
    let project = TempProject::empty(
        r#"{
  "name": "tidy-workspace",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "tidy-app",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "lodash": "^4.17.21",
    "react": "^18.2.0"
  }
}"#,
    );
    project.write_file(
        "packages/app/src/index.js",
        "import React from \"react\";\nconsole.log(React);\n",
    );
    project.write_file(
        "packages/sibling/package.json",
        r#"{"name":"tidy-sibling","version":"1.0.0","private":true,"dependencies":{"sibling-pkg":"1.0.0"}}"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("seed recursive workspace install before tidy");
    assert!(
        install.status.success(),
        "workspace seed install failed: stdout={} stderr={}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );
    let lockfile_path = project.path().join("lpm.lock");
    let before = lpm_lockfile::Lockfile::read_fast(&lockfile_path).unwrap();
    let sibling_before = before.project_importer("packages/sibling").unwrap();
    let app_dir = project.path().join("packages/app");

    let output = lpm_with_registry(&project, &mock.url())
        .current_dir(&app_dir)
        .args(["tidy", "--fix"])
        .output()
        .expect("run tidy --fix from workspace member");
    assert!(
        output.status.success(),
        "workspace tidy --fix failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let updated = lpm_lockfile::Lockfile::read_fast(&lockfile_path).unwrap();
    let app_projection = updated.project_importer("packages/app").unwrap();
    assert!(app_projection.find_package("lodash").is_none());
    assert!(app_projection.find_package("react").is_some());
    assert_eq!(
        updated.project_importer("packages/sibling").unwrap(),
        sibling_before
    );
    assert!(!app_dir.join("lpm.lock").exists());
    assert!(!app_dir.join("lpm.lockb").exists());
}

#[test]
fn tidy_fix_reports_peer_dependencies_without_removing_them() {
    let project = TempProject::empty(
        r#"{
  "name": "tidy-peer",
  "version": "1.0.0",
  "peerDependencies": {
    "react": "^18.0.0"
  }
}"#,
    );
    project.write_file("src/index.js", "console.log('peer library');\n");

    let output = lpm(&project)
        .args(["tidy", "--fix"])
        .output()
        .expect("failed to run lpm tidy --fix");

    assert_eq!(
        output.status.code(),
        Some(1),
        "report-only peer finding must remain after --fix\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let after = manifest(&project);
    assert_eq!(after["peerDependencies"]["react"], "^18.0.0");
}

#[test]
fn tidy_lpm_toml_ignores_unused_and_phantom_packages() {
    let project = TempProject::empty(REPORT_PACKAGE_JSON);
    write_report_sources(&project);
    project.write_file(
        "lpm.toml",
        r#"[tidy]
ignore-unused = ["lodash"]
ignore-phantom = ["left-pad"]
"#,
    );

    let output = lpm(&project)
        .args(["tidy"])
        .output()
        .expect("failed to run lpm tidy");

    assert!(
        output.status.success(),
        "ignored tidy findings should exit cleanly\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn tidy_retains_dependencies_imported_via_spread_and_post_comment_require() {
    let project = TempProject::empty(
        r#"{
  "name": "tidy-spread-require",
  "version": "1.0.0",
  "dependencies": {
    "arr-dep": "^1.0.0",
    "obj-dep": "^1.0.0",
    "arg-dep": "^1.0.0",
    "env-dep": "^1.0.0"
  }
}"#,
    );
    project.write_file("src/arr.cjs", "const items = [...require(\"arr-dep\")];\n");
    project.write_file(
        "src/obj.cjs",
        "module.exports = { ...require(\"obj-dep\") };\n",
    );
    project.write_file("src/arg.cjs", "console.log(...require(\"arg-dep\"));\n");
    project.write_file(
        "src/env.cjs",
        "// Load environment variables.\nrequire(\"env-dep\").config();\n",
    );

    let output = lpm(&project)
        .args(["tidy", "--json"])
        .output()
        .expect("failed to run lpm tidy --json");

    assert!(
        output.status.success(),
        "tidy must retain dependencies imported through spread or after a comment ending in a period\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn tidy_report(project: &TempProject, dir: &str) -> serde_json::Value {
    let output = lpm(project)
        .current_dir(project.path().join(dir))
        .args(["tidy", "--json"])
        .output()
        .expect("run lpm tidy --json");
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|error| panic!("{error}: {output:?}"))
}

fn names(report: &serde_json::Value, list: &str) -> Vec<String> {
    report[list]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn tidy_counts_packages_used_outside_scripts_and_js_modules() {
    for (case, package, files) in [
        (
            "a Vue component",
            "dayjs",
            vec![(
                "src/App.vue",
                "<script setup lang=\"ts\">\nimport dayjs from \"dayjs\"\n</script>\n<template>{{ dayjs() }}</template>",
            )],
        ),
        (
            "a Svelte component",
            "svelte-chartjs",
            vec![(
                "src/Chart.svelte",
                "<script>\n  import { Line } from 'svelte-chartjs'\n</script>",
            )],
        ),
        (
            "an Astro page",
            "@astrojs/image",
            vec![(
                "src/pages/index.astro",
                "---\nimport { Image } from '@astrojs/image/components'\n---",
            )],
        ),
        (
            "an MDX document",
            "remotion",
            vec![(
                "docs/intro.mdx",
                "import { Player } from 'remotion'\n\n# Hi",
            )],
        ),
        (
            "a stylesheet",
            "@fontsource/inter",
            vec![("src/app.css", "@import \"@fontsource/inter/400.css\";")],
        ),
        (
            "a Tailwind plugin",
            "@tailwindcss/typography",
            vec![("src/app.css", "@plugin '@tailwindcss/typography';")],
        ),
        (
            "a Sass source",
            "sass",
            vec![("src/app.scss", "$color: red;")],
        ),
        (
            "a component's Sass block",
            "sass-embedded",
            vec![("src/A.vue", "<style lang=\"scss\">a{}</style>")],
        ),
        (
            "a page's module script",
            "htmx.org",
            vec![(
                "index.html",
                "<script type=\"module\">import 'htmx.org'</script>",
            )],
        ),
        (
            "a hidden tool folder",
            "@storybook/addon-a11y",
            vec![(
                ".storybook/main.ts",
                "export default { addons: ['@storybook/addon-a11y'] }",
            )],
        ),
        (
            "a tool's own settings file",
            "@commitlint/config-conventional",
            vec![(
                "commitlint.config.js",
                "module.exports = { extends: ['@commitlint/config-conventional'] }",
            )],
        ),
        (
            "YAML settings",
            "stylelint-config-standard",
            vec![(
                ".stylelintrc.yml",
                "extends:\n  - stylelint-config-standard\n",
            )],
        ),
        (
            "a workflow",
            "zx",
            vec![(".github/workflows/ci.yml", "run: zx scripts/release.mjs")],
        ),
        (
            "a Git hook",
            "@commitlint/cli",
            vec![(".husky/commit-msg", "npx --no -- commitlint --edit $1\n")],
        ),
        (
            "a bare key in a tool's settings file",
            "autoprefixer",
            vec![(
                "postcss.config.mjs",
                "export default { plugins: { autoprefixer: {} } }",
            )],
        ),
        (
            "Sass's own spelling of a package",
            "@material/web",
            vec![("src/theme.scss", "@use 'pkg:@material/web/tokens';")],
        ),
        (
            "a folder whose package.json only sets the module type",
            "nanoid",
            vec![
                ("src/ui/package.json", r#"{"type":"module"}"#),
                ("src/ui/id.js", "import { nanoid } from 'nanoid'"),
            ],
        ),
        (
            "types a tsconfig for one tool lists",
            "@types/jest",
            vec![
                (
                    "tsconfig.json",
                    r#"{"compilerOptions":{"types":[]},"references":[{"path":"./tsconfig.jest.json"}]}"#,
                ),
                (
                    "tsconfig.jest.json",
                    r#"{"compilerOptions":{"types":["jest"]}}"#,
                ),
            ],
        ),
    ] {
        let project = TempProject::empty(
            &serde_json::json!({"name": "tidy-evidence", "version": "1.0.0", "devDependencies": {package: "1.0.0", "really-unused": "1.0.0"}})
                .to_string(),
        );
        project.write_file("src/index.ts", "export {};");
        for (path, content) in files {
            project.write_file(path, content);
        }

        let report = tidy_report(&project, ".");

        assert_eq!(names(&report, "unused"), ["really-unused"], "{case}");
    }
}

#[test]
fn tidy_counts_packages_that_package_json_uses_by_itself() {
    for (case, package, fields) in [
        (
            "a subpath import",
            "real-fetch",
            serde_json::json!({"imports": {"#fetch": {"node": "real-fetch", "default": "./src/fetch.js"}}}),
        ),
        (
            "a tool's settings",
            "lint-staged",
            serde_json::json!({"lint-staged": {"*.ts": "eslint --fix"}}),
        ),
        (
            "a command another name provides",
            "@changesets/cli",
            serde_json::json!({"scripts": {"release": "changeset publish"}}),
        ),
    ] {
        let mut manifest = serde_json::json!({
            "name": "tidy-manifest",
            "version": "1.0.0",
            "dependencies": {package: "1.0.0", "really-unused": "1.0.0"},
        });
        for (field, value) in fields.as_object().unwrap() {
            manifest[field] = value.clone();
        }
        let project = TempProject::empty(&manifest.to_string());
        project.write_file("src/index.ts", "export {};");

        let report = tidy_report(&project, ".");

        assert_eq!(names(&report, "unused"), ["really-unused"], "{case}");
    }
}

#[test]
fn tidy_counts_packages_that_another_declared_package_loads_by_itself() {
    for (host, companion) in [
        ("next", "react-dom"),
        ("vitest", "@vitest/coverage-v8"),
        ("jest", "jest-environment-jsdom"),
        ("webpack", "webpack-dev-server"),
        ("typescript", "tslib"),
        ("knex", "pg"),
    ] {
        let unused = |dependencies: serde_json::Value| {
            let project = TempProject::empty(
                &serde_json::json!({"name": "tidy-companions", "version": "1.0.0", "scripts": {"x": host}, "dependencies": dependencies})
                    .to_string(),
            );
            project.write_file("src/index.ts", "export {};");
            names(&tidy_report(&project, "."), "unused")
        };

        assert_eq!(
            unused(serde_json::json!({host: "1.0.0", companion: "1.0.0"})),
            Vec::<String>::new(),
            "{companion}"
        );
        assert_eq!(
            unused(serde_json::json!({companion: "1.0.0"})),
            [companion],
            "{companion} without {host}"
        );
    }
}

#[test]
fn tidy_keeps_types_for_a_package_that_only_a_component_imports() {
    let project = TempProject::empty(
        r#"{"name":"tidy-component-types","version":"1.0.0","dependencies":{"foo":"1.0.0"},"devDependencies":{"@types/foo":"1.0.0","@types/bar":"1.0.0"}}"#,
    );
    project.write_file("src/index.ts", "export {};");
    project.write_file(
        "src/App.vue",
        "<script setup lang=\"ts\">\nimport foo from 'foo'\n</script>",
    );

    let report = tidy_report(&project, ".");

    assert_eq!(names(&report, "unused"), ["@types/bar"], "{report:#}");
}

#[test]
fn tidy_keeps_root_packages_that_only_workspace_members_use() {
    let project = TempProject::empty(
        r#"{"name":"root","private":true,"workspaces":["packages/*"],"devDependencies":{"vitest":"1.0.0","dayjs":"1.0.0","lodash":"1.0.0","really-unused":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","scripts":{"test":"vitest run"},"dependencies":{"lodash":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/app/src/index.ts",
        "import dayjs from 'dayjs';\nimport get from 'lodash';\ndayjs(get);\n",
    );

    let report = tidy_report(&project, ".");

    assert_eq!(
        names(&report, "unused"),
        ["lodash", "really-unused"],
        "the member uses its own lodash: {report:#}"
    );
}

#[test]
fn tidy_keeps_root_packages_that_a_members_settings_name() {
    let project = TempProject::empty(
        r#"{"name":"root","private":true,"workspaces":["packages/*"],"devDependencies":{"real-fetch":"1.0.0","some-plugin":"1.0.0","autoprefixer":"1.0.0","react-dom":"1.0.0","tsx":"1.0.0","eslint-config-airbnb-base":"1.0.0","really-unused":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r##"{"name":"app","version":"1.0.0","imports":{"#fetch":"real-fetch"},"prettier":{"plugins":["some-plugin"]},"eslintConfig":{"extends":"airbnb-base"},"dependencies":{"next":"1.0.0"}}"##,
    );
    project.write_file(
        "packages/app/postcss.config.mjs",
        "export default { plugins: { autoprefixer: {} } };\n",
    );
    project.write_file(
        "packages/app/lpm.json",
        r#"{"tasks":{"seed":{"command":"tsx seed.ts"}}}"#,
    );
    project.write_file("packages/app/src/index.js", "import '#fetch';\n");

    let report = tidy_report(&project, ".");

    assert_eq!(names(&report, "unused"), ["really-unused"], "{report:#}");
}

#[test]
fn tidy_keeps_types_that_a_config_outside_the_member_asks_for() {
    let project = TempProject::empty(
        r#"{"name":"root","private":true,"workspaces":["apps/*"],"devDependencies":{"@types/interesting":"1.0.0","really-unused":"1.0.0"}}"#,
    );
    project.write_file(
        "apps/web/package.json",
        r#"{"name":"web","version":"1.0.0","devDependencies":{"@types/other":"1.0.0"}}"#,
    );
    project.write_file(
        "apps/web/tsconfig.json",
        r#"{"extends":"../../settings/base.json"}"#,
    );
    project.write_file("settings/base.json", r#"{"extends":"./more"}"#);
    project.write_file(
        "settings/more.json",
        r#"{"compilerOptions":{"types":["interesting","other"]}}"#,
    );

    let report = tidy_report(&project, ".");
    assert_eq!(names(&report, "unused"), ["really-unused"], "{report:#}");

    let report = tidy_report(&project, "apps/web");
    assert_eq!(names(&report, "unused"), Vec::<String>::new(), "{report:#}");

    for size in [17, 33] {
        let padding = " ".repeat(size * 1024 * 1024);
        project.write_file(
            "settings/base.json",
            &format!(r#"{{"extends":"./more"}}{padding}"#),
        );
        let report = tidy_report(&project, ".");
        assert!(
            !names(&report, "unused").contains(&"@types/interesting".to_string()),
            "a config of {size} MiB: {report:#}"
        );
    }
}

#[test]
fn tidy_keeps_packages_of_browser_replacements_and_wrapped_commands() {
    let project = TempProject::empty(
        r#"{"name":"tidy-kept","version":"1.0.0","browser":{"./thing.js":"example-dep","./other.js":"./shim.js"},"scripts":{"a":"dotenv -e .env -- sh -c 'prisma generate && echo ok'","b":"env -u FOO bash -c \"rimraf dist\""},"dependencies":{"example-dep":"1.0.0"},"devDependencies":{"dotenv-cli":"1.0.0","prisma":"1.0.0","rimraf":"1.0.0","really-unused":"1.0.0"}}"#,
    );
    project.write_file("index.js", "require('./thing.js');\n");

    let report = tidy_report(&project, ".");

    assert_eq!(names(&report, "unused"), ["really-unused"], "{report:#}");
}

#[test]
fn tidy_reads_components_git_tracks_though_its_rules_ignore_them() {
    let project = TempProject::empty(
        r#"{"name":"tidy-tracked","version":"1.0.0","dependencies":{"example-dep":"1.0.0","only-vendored":"1.0.0"}}"#,
    );
    project.write_file(".gitignore", "views/\nvendor/\n");
    project.write_file(
        "views/file.svelte",
        "<script>import x from 'example-dep'</script>\n",
    );
    project.write_file("vendor/lib/package.json", r#"{"name":"lib"}"#);
    project.write_file(
        "vendor/lib/file.svelte",
        "<script>import x from 'only-vendored'</script>\n",
    );
    for args in [
        &["init", "-q"][..],
        &["add", "-f", "views", "vendor", ".gitignore"][..],
    ] {
        let status = std::process::Command::new("git")
            .current_dir(project.path())
            .args(args)
            .status()
            .unwrap();
        assert!(status.success());
    }

    let report = tidy_report(&project, ".");

    assert_eq!(names(&report, "unused"), ["only-vendored"], "{report:#}");
}

#[test]
fn tidy_reads_a_large_component_before_it_calls_a_package_unused() {
    let project = TempProject::empty(
        r#"{"name":"tidy-large","version":"1.0.0","dependencies":{"foo":"1.0.0"}}"#,
    );
    project.write_file("src/index.ts", "export {};");
    project.write_file(
        "src/Large.vue",
        &format!(
            "<script setup>\nimport foo from 'foo'\n</script>\n<!-- {} -->",
            "x".repeat(3 * 1024 * 1024)
        ),
    );

    let report = tidy_report(&project, ".");

    assert_eq!(names(&report, "unused"), Vec::<String>::new());
}

#[test]
fn tidy_counts_packages_that_tool_settings_in_package_json_name() {
    let project = TempProject::empty(
        r#"{"name":"tidy-settings","version":"1.0.0","prettier":"@company/prettier-config","stylelint":{"extends":["stylelint-config-recess-order"]},"overrides":{"only-overridden":"1.0.0"},"devDependencies":{"@company/prettier-config":"1.0.0","stylelint-config-recess-order":"1.0.0","only-overridden":"1.0.0"}}"#,
    );
    project.write_file("src/index.ts", "export {};");

    let report = tidy_report(&project, ".");

    assert_eq!(names(&report, "unused"), ["only-overridden"], "{report:#}");
}

#[tokio::test]
async fn tidy_fix_keeps_a_package_that_only_a_component_imports() {
    let mock = MockRegistry::start().await;
    mount_basic_packages(&mock).await;
    let project = TempProject::empty(
        r#"{"name":"tidy-component","version":"1.0.0","dependencies":{"lodash":"4.17.21"}}"#,
    );
    project.write_file("src/index.ts", "export {};");
    project.write_file(
        "src/App.vue",
        "<script setup>\nimport get from 'lodash/get'\n</script>",
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["tidy", "--fix"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{output:?}");
    assert_eq!(manifest(&project)["dependencies"]["lodash"], "4.17.21");
}

#[test]
fn tidy_does_not_take_a_name_inside_a_longer_one_as_use() {
    let project = TempProject::empty(
        r#"{"name":"tidy-names","version":"1.0.0","dependencies":{"@x/ui":"1.0.0","foo":"1.0.0"},"devDependencies":{"@types/node":"24.0.0"}}"#,
    );
    project.write_file("src/index.ts", "export {};");
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"types":[]},"exclude":["node_modules","build","foo-bar"]}"#,
    );

    let report = tidy_report(&project, ".");

    assert_eq!(
        names(&report, "unused"),
        ["@x/ui", "foo", "@types/node"],
        "{report:#}"
    );
}

#[test]
fn tidy_keeps_types_typescript_loads_without_an_import() {
    for (tsconfig, unused) in [
        ("{}", vec![]),
        (r#"{"extends":"./base.json"}"#, vec![]),
        (
            r#"{"compilerOptions":{"types":["node", "jest"]}} // c"#,
            vec!["@types/mocha"],
        ),
    ] {
        let project = TempProject::empty(
            r#"{"name":"tidy-ambient","version":"1.0.0","devDependencies":{"@types/node":"24.0.0","@types/mocha":"10.0.0"}}"#,
        );
        project.write_file("src/index.ts", "process.exitCode = 0;");
        project.write_file("tsconfig.json", tsconfig);

        let report = tidy_report(&project, ".");

        assert_eq!(names(&report, "unused"), unused, "{tsconfig}: {report:#}");
    }
}

#[test]
fn tidy_keeps_types_that_a_config_of_any_name_asks_for() {
    for (case, referenced) in [
        ("a referenced config", "./configs/test.json"),
        ("one it extends", "./configs/unit.json"),
        ("a referenced folder", "./configs/e2e"),
    ] {
        let project = TempProject::empty(
            r#"{"name":"tidy-references","version":"1.0.0","devDependencies":{"@types/jest":"30.0.0","@types/mocha":"10.0.0"}}"#,
        );
        project.write_file("src/index.ts", "export {};");
        project.write_file(
            "tsconfig.json",
            &format!(
                r#"{{"files":[],"compilerOptions":{{"types":[]}},"references":[{{"path":"{referenced}"}}]}}"#
            ),
        );
        project.write_file(
            "configs/test.json",
            r#"{"extends":"./unit.json","compilerOptions":{"types":["jest"]}, /* c */ }"#,
        );
        project.write_file("configs/unit.json", r#"{"extends":["./test"]}"#);
        project.write_file(
            "configs/e2e/tsconfig.json",
            r#"{"extends":"../test","include":["."]}"#,
        );

        let report = tidy_report(&project, ".");

        assert_eq!(
            names(&report, "unused"),
            ["@types/mocha"],
            "{case}: {report:#}"
        );
    }
}

#[test]
fn tidy_reports_the_rest_of_a_package_when_one_file_cannot_be_parsed() {
    let project = TempProject::empty(
        r#"{"name":"tidy-template","version":"1.0.0","dependencies":{"named-in-template":"1.0.0","unused-package":"1.0.0"}}"#,
    );
    project.write_file("src/index.ts", "import 'undeclared-package';");
    project.write_file(
        "templates/page.ts",
        "import x from 'named-in-template';\nconst y = {{ name }};",
    );

    let report = tidy_report(&project, ".");

    assert_eq!(names(&report, "unused"), ["unused-package"], "{report:#}");
    assert_eq!(
        names(&report, "phantoms"),
        ["undeclared-package"],
        "{report:#}"
    );
    assert!(
        report["warnings"][0]
            .as_str()
            .unwrap()
            .starts_with("templates/page.ts "),
        "{report:#}"
    );

    let before = project.read_file("package.json");
    let output = lpm(&project).args(["tidy", "--fix"]).output().unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(
        project.read_file("package.json"),
        before,
        "nothing may be removed on the word of a file the parser rejects"
    );
}

#[test]
fn tidy_reports_a_known_command_scripts_run_without_declaring_its_package() {
    let project = TempProject::empty(
        r#"{
  "name": "tidy-commands",
  "version": "1.0.0",
  "scripts": {
    "lint": "eslint . && docker ps",
    "types": "tsc -p .",
    "once": "npx rimraf dist",
    "test": "cross-env CI=1 vitest run"
  },
  "devDependencies": {
    "typescript": "5.0.0"
  }
}"#,
    );
    project.write_file("src/index.ts", "export {};");

    let report = tidy_report(&project, ".");

    assert_eq!(
        report["phantoms"],
        serde_json::json!([
            {"name": "cross-env", "file": "package.json", "line": 8, "import_count": 1, "command": "cross-env"},
            {"name": "eslint", "file": "package.json", "line": 5, "import_count": 1, "command": "eslint"},
            {"name": "vitest", "file": "package.json", "line": 8, "import_count": 1, "command": "vitest"},
        ]),
        "{report:#}"
    );
}

#[test]
fn tidy_accepts_a_command_whose_package_the_workspace_root_declares() {
    let project = TempProject::empty(
        r#"{"name":"root","private":true,"workspaces":["packages/*"],"devDependencies":{"eslint":"9.0.0"}}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","scripts":{"lint":"eslint ."}}"#,
    );
    project.write_file("packages/app/src/index.ts", "export {};");

    let report = tidy_report(&project, "packages/app");

    assert_eq!(
        names(&report, "phantoms"),
        Vec::<String>::new(),
        "{report:#}"
    );
}

#[test]
fn tidy_reads_the_commands_that_another_command_starts() {
    let project = TempProject::empty(
        r#"{"name":"tidy-nested","version":"1.0.0","scripts":{"dev":"concurrently -n a,b \"tsx src\" \"NODE_ENV=x esbuild --watch\"","ci":"sh -c 'vitest run && eslint .'"},"devDependencies":{"concurrently":"9.1.0","tsx":"4.20.0","esbuild":"0.25.0","vitest":"5.0.0"}}"#,
    );
    project.write_file("src/index.ts", "export {};");

    let report = tidy_report(&project, ".");

    assert_eq!(names(&report, "unused"), Vec::<String>::new(), "{report:#}");
    assert_eq!(names(&report, "phantoms"), ["eslint"], "{report:#}");
}

#[test]
fn tidy_does_not_take_quoted_text_as_a_command() {
    let project = TempProject::empty(
        r#"{"name":"tidy-quoted","version":"1.0.0","scripts":{"hint":"echo 'done; next step && vitest run'"}}"#,
    );
    project.write_file("src/index.ts", "export {};");

    let report = tidy_report(&project, ".");

    assert_eq!(names(&report, "phantoms"), Vec::<String>::new());
}

#[test]
fn tidy_fix_refuses_while_a_file_is_too_large_to_read() {
    let project = TempProject::empty(
        r#"{"name":"tidy-unread","version":"1.0.0","dependencies":{"foo":"1.0.0"}}"#,
    );
    project.write_file("src/index.ts", "export {};");
    std::fs::File::create(project.path().join("src/Huge.vue"))
        .unwrap()
        .set_len(33 * 1024 * 1024)
        .unwrap();
    let before = project.read_file("package.json");

    let output = lpm(&project).args(["tidy", "--fix"]).output().unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("src/Huge.vue is too large"), "{stderr}");
    assert_eq!(project.read_file("package.json"), before);
    assert_eq!(names(&tidy_report(&project, "."), "unused"), ["foo"]);
}
