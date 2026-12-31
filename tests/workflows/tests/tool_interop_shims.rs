#[allow(unused_imports)]
use crate::support;

use support::assertions::parse_json_output;
use support::mock_registry::{MockRegistry, make_tarball_from_pkg_json};
use support::{TempProject, lpm, lpm_with_registry};
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

async fn mount_npm_pkg(
    mock: &MockRegistry,
    name: &str,
    version: &str,
    dependencies: serde_json::Value,
    bin: Option<serde_json::Value>,
    extra_files: &[(&str, &[u8])],
) {
    let mut manifest = serde_json::json!({
        "name": name,
        "version": version,
        "main": "index.js",
        "dependencies": dependencies,
    });
    if let Some(bin_val) = bin {
        manifest["bin"] = bin_val;
    }
    let tarball = make_tarball_from_pkg_json(manifest.clone(), extra_files);
    let mut packument = mock.package_metadata(name, version, &tarball);
    packument["versions"][version]["dependencies"] = dependencies;
    if let Some(bin_val) = manifest.get("bin") {
        packument["versions"][version]["bin"] = bin_val.clone();
    }
    mock.with_npm_documents(&packument).await;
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

#[tokio::test]
async fn run_script_tool_loads_undeclared_package_from_hidden_folder() {
    let mock = MockRegistry::start().await;
    mount_npm_pkg(
        &mock,
        "hidden-plugin",
        "1.0.0",
        serde_json::json!({}),
        None,
        &[(
            "index.js",
            b"module.exports = { origin: 'hidden-fallback' };\n",
        )],
    )
    .await;
    mount_npm_pkg(
        &mock,
        "config-host",
        "1.0.0",
        serde_json::json!({ "hidden-plugin": "^1.0.0" }),
        None,
        &[("index.js", b"module.exports = {};\n")],
    )
    .await;
    mount_npm_pkg(
        &mock,
        "lint-tool",
        "1.0.0",
        serde_json::json!({}),
        Some(serde_json::json!({ "lint-tool": "bin/cli.js" })),
        &[(
            "bin/cli.js",
            b"#!/usr/bin/env node\nconst path = require('node:path');\nconst { createRequire } = require('node:module');\nconst projectRequire = createRequire(path.join(process.cwd(), 'package.json'));\nconst p = projectRequire('hidden-plugin');\nconsole.log('LOADED:' + p.origin);\n",
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "standalone-app",
  "version": "1.0.0",
  "scripts": { "lint": "lint-tool" },
  "dependencies": {
    "config-host": "^1.0.0",
    "lint-tool": "^1.0.0"
  }
}"#,
    );

    let install_out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run lpm install");
    assert!(
        install_out.status.success(),
        "install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install_out.stdout),
        String::from_utf8_lossy(&install_out.stderr),
    );

    // Standalone Unix `.bin` entries stay symlinks so `node node_modules/.bin/<tool>` works.
    #[cfg(unix)]
    {
        let meta = std::fs::symlink_metadata(project.path().join("node_modules/.bin/lint-tool"))
            .expect("lint-tool bin entry");
        assert!(
            meta.file_type().is_symlink(),
            "standalone Unix .bin entry must remain a symlink"
        );
    }

    // `lpm run` exposes the hidden fallback folder on NODE_PATH.
    let run_out = lpm(&project)
        .args(["run", "lint"])
        .output()
        .expect("run lpm run lint");
    assert!(
        run_out.status.success(),
        "lpm run lint failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr),
    );
    assert!(
        String::from_utf8_lossy(&run_out.stdout).contains("LOADED:hidden-fallback"),
        "expected hidden-plugin loaded via NODE_PATH, got: {}",
        String::from_utf8_lossy(&run_out.stdout)
    );

    // `lpm exec` also exposes the hidden fallback folder on NODE_PATH and preserves user NODE_PATH first.
    let custom_dir = tempfile::tempdir().unwrap();
    let custom_plugin = custom_dir.path().join("hidden-plugin");
    std::fs::create_dir_all(&custom_plugin).unwrap();
    std::fs::write(
        custom_plugin.join("index.js"),
        "module.exports = { origin: 'user-node-path' };\n",
    )
    .unwrap();
    let exec_out = lpm(&project)
        .env("NODE_PATH", custom_dir.path())
        .args(["exec", "lint-tool"])
        .output()
        .expect("run lpm exec lint-tool");
    assert!(
        exec_out.status.success(),
        "lpm exec failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&exec_out.stdout),
        String::from_utf8_lossy(&exec_out.stderr),
    );
    assert!(
        String::from_utf8_lossy(&exec_out.stdout).contains("LOADED:user-node-path"),
        "user NODE_PATH must precede hidden fallback, got: {}",
        String::from_utf8_lossy(&exec_out.stdout)
    );
}

#[tokio::test]
async fn member_bin_wrapper_puts_shared_hidden_folder_on_node_path() {
    let mock = MockRegistry::start().await;
    mount_npm_pkg(
        &mock,
        "shared-preset",
        "1.0.0",
        serde_json::json!({}),
        None,
        &[("index.js", b"module.exports = { ok: 'from-ws-hidden' };\n")],
    )
    .await;
    mount_npm_pkg(
        &mock,
        "member-b-host",
        "1.0.0",
        serde_json::json!({ "shared-preset": "^1.0.0" }),
        None,
        &[("index.js", b"module.exports = {};\n")],
    )
    .await;
    mount_npm_pkg(
        &mock,
        "member-cli",
        "1.0.0",
        serde_json::json!({}),
        Some(serde_json::json!({ "member-cli": "bin/cli.js" })),
        &[(
            "bin/cli.js",
            b"#!/usr/bin/env node\nconst path = require('node:path');\nconst { createRequire } = require('node:module');\nconst projectRequire = createRequire(path.join(process.cwd(), 'package.json'));\nconst p = projectRequire('shared-preset');\nconsole.log('PRESET:' + p.ok);\n",
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "mono-root",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "pkg-a",
  "version": "1.0.0",
  "scripts": { "check": "member-cli" },
  "dependencies": { "member-cli": "^1.0.0" }
}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "pkg-b",
  "version": "1.0.0",
  "dependencies": { "member-b-host": "^1.0.0" }
}"#,
    );

    let install_out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("workspace install");
    assert!(
        install_out.status.success(),
        "workspace install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install_out.stdout),
        String::from_utf8_lossy(&install_out.stderr),
    );

    let bin_name = if cfg!(windows) {
        "member-cli.cmd"
    } else {
        "member-cli"
    };
    let shim_path = project
        .path()
        .join("packages/a/node_modules/.bin")
        .join(bin_name);
    let shim_text = std::fs::read_to_string(&shim_path).expect("member bin wrapper");
    assert!(
        shim_text.contains(".lpm"),
        "linked member bin wrapper must reference shared hidden folder on NODE_PATH:\n{shim_text}"
    );

    // Invoking the member wrapper directly (without `lpm run`) resolves from the shared hidden folder.
    let direct_out = std::process::Command::new(&shim_path)
        .current_dir(project.path().join("packages/a"))
        .env_remove("NODE_PATH")
        .output()
        .expect("run member wrapper directly");
    assert!(
        direct_out.status.success(),
        "member wrapper failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&direct_out.stdout),
        String::from_utf8_lossy(&direct_out.stderr),
    );
    assert!(
        String::from_utf8_lossy(&direct_out.stdout).contains("PRESET:from-ws-hidden"),
        "expected preset loaded via wrapper NODE_PATH, got: {}",
        String::from_utf8_lossy(&direct_out.stdout)
    );

    // Re-installing with `--linker=isolated` omits the hidden folder from the wrapper.
    let isolated_out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--linker=isolated",
            "--force",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("isolated workspace install");
    assert!(
        isolated_out.status.success(),
        "isolated workspace install failed:\nstderr: {}",
        String::from_utf8_lossy(&isolated_out.stderr),
    );
    let isolated_shim_text = std::fs::read_to_string(&shim_path).expect("isolated wrapper");
    assert!(
        !isolated_shim_text.contains("node_modules/.lpm/node_modules")
            && !isolated_shim_text.contains(r"node_modules\.lpm\node_modules"),
        "isolated member bin wrapper must not add hidden folder to NODE_PATH:\n{isolated_shim_text}"
    );
}

#[test]
fn tool_that_prepends_local_bins_and_node_folder_still_reaches_lpm_shim() {
    let project = TempProject::empty(
        r#"{
  "name": "tinyexec-fixture",
  "version": "1.0.0"
}"#,
    );
    let bin_dir = project.path().join("node_modules/.bin");
    std::fs::create_dir_all(&bin_dir).unwrap();

    // Place a decoy `npm` in a fake directory that mimics both local `.bin`
    // and `path.dirname(process.execPath)` being prepended ahead of `PATH`.
    let decoy_dir = tempfile::tempdir().unwrap();
    let decoy_marker = project.path().join("decoy-npm-ran");
    let real_npm_dir = tempfile::tempdir().unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let decoy_npm = decoy_dir.path().join("npm");
        std::fs::write(
            &decoy_npm,
            format!(
                "#!/bin/sh\necho DECOY > '{}'\nexit 42\n",
                decoy_marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&decoy_npm, std::fs::Permissions::from_mode(0o755)).unwrap();

        let real_npm = real_npm_dir.path().join("npm");
        std::fs::write(&real_npm, "#!/bin/sh\necho 10.9.0\n").unwrap();
        std::fs::set_permissions(&real_npm, std::fs::Permissions::from_mode(0o755)).unwrap();

        let fake_tool = bin_dir.join("tinyexec-tool");
        let tool_script = format!(
            r#"#!/usr/bin/env node
const path = require("path");
const cp = require("child_process");

const sep = path.delimiter;
const decoyDir = {decoy_dir};
const localBin = path.join(process.cwd(), "node_modules", ".bin");
const nodeDir = path.dirname(process.execPath);
const prependedPath = [localBin, nodeDir, decoyDir, process.env.PATH].join(sep);

// 1. Async spawn (as tinyexec / execa do)
const child = cp.spawn("npm", ["--version"], {{
  env: Object.assign({{}}, process.env, {{ PATH: prependedPath }}),
  stdio: "pipe",
}});
let spawnDone = new Promise((resolve, reject) => {{
  child.on("error", reject);
  child.on("close", (code) => resolve(code));
}});

// 2. Sync spawnSync (with PATH prepended)
const syncRes = cp.spawnSync("npm", ["--version"], {{
  env: Object.assign({{}}, process.env, {{ PATH: prependedPath }}),
  encoding: "utf8",
}});

// 3. Also test calling `npm install` (translated to `lpm install`)
const installRes = cp.spawnSync("npm", ["install", "--help"], {{
  env: Object.assign({{}}, process.env, {{ PATH: prependedPath }}),
  encoding: "utf8",
}});

spawnDone.then((code) => {{
  if (code !== 0 || syncRes.status !== 0) {{
    console.error("spawn failed", code, syncRes.status, syncRes.stderr);
    process.exit(1);
  }}
  console.log("PRELOAD_OK", installRes.status);
}});
"#,
            decoy_dir = serde_json::to_string(&decoy_dir.path().to_string_lossy()).unwrap(),
        );
        std::fs::write(&fake_tool, tool_script).unwrap();
        std::fs::set_permissions(&fake_tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(windows)]
    {
        let decoy_npm = decoy_dir.path().join("npm.cmd");
        std::fs::write(
            &decoy_npm,
            format!(
                "@echo off\r\necho DECOY > \"{}\"\r\nexit /b 42\r\n",
                decoy_marker.display()
            ),
        )
        .unwrap();

        let real_npm = real_npm_dir.path().join("npm.cmd");
        std::fs::write(&real_npm, "@echo off\r\necho 10.9.0\r\n").unwrap();

        let js_tool = project.path().join("tinyexec-tool.cjs");
        let tool_script = format!(
            r#"const path = require("path");
const cp = require("child_process");

const sep = path.delimiter;
const decoyDir = {decoy_dir};
const localBin = path.join(process.cwd(), "node_modules", ".bin");
const nodeDir = path.dirname(process.execPath);
const prependedPath = [localBin, nodeDir, decoyDir, process.env.PATH || process.env.Path || ""].join(sep);

const syncRes = cp.spawnSync("npm", ["--version"], {{
  env: Object.assign({{}}, process.env, {{ PATH: prependedPath, Path: prependedPath }}),
  encoding: "utf8",
}});
if (syncRes.status !== 0) {{
  console.error("spawnSync failed", syncRes.status, syncRes.stderr);
  process.exit(1);
}}
console.log("PRELOAD_OK");
"#,
            decoy_dir = serde_json::to_string(&decoy_dir.path().to_string_lossy()).unwrap(),
        );
        std::fs::write(&js_tool, tool_script).unwrap();
        let cmd_shim = bin_dir.join("tinyexec-tool.cmd");
        std::fs::write(
            &cmd_shim,
            format!("@echo off\r\nnode \"{}\" %*\r\n", js_tool.display()),
        )
        .unwrap();
    }

    let base_path = std::env::var_os("PATH").unwrap_or_default();
    let test_path = std::env::join_paths(
        std::env::split_paths(&base_path).chain(std::iter::once(real_npm_dir.path().to_path_buf())),
    )
    .unwrap();

    let output = lpm(&project)
        .env("PATH", &test_path)
        .args(["exec", "tinyexec-tool"])
        .output()
        .expect("run lpm exec tinyexec-tool");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "tinyexec-tool failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("PRELOAD_OK"),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        !decoy_marker.exists(),
        "decoy npm ahead of shim dir must never execute"
    );
    assert!(
        stderr.contains("tinyexec-tool ran") && stderr.contains("npm --version"),
        "expected nested PM report confirming shim interception, got stderr:\n{stderr}"
    );
    // Preload must write nothing into the project directory.
    assert!(!project.file_exists("preload.cjs"));
    assert!(!project.path().join("node_modules/.bin/npm").exists());
}

#[tokio::test]
async fn react_native_project_with_jest_defaults_to_hoisted_layout_and_announces_it() {
    let mock = MockRegistry::start().await;
    mount_npm_pkg(
        &mock,
        "rn-leaf",
        "1.0.0",
        serde_json::json!({}),
        None,
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    mount_npm_pkg(
        &mock,
        "react-native",
        "0.79.0",
        serde_json::json!({ "rn-leaf": "^1.0.0" }),
        None,
        &[("index.js", b"module.exports = 'rn';\n")],
    )
    .await;

    mount_npm_pkg(
        &mock,
        "jest",
        "29.7.0",
        serde_json::json!({}),
        None,
        &[("index.js", b"module.exports = {};\n")],
    )
    .await;

    // 1. Unconfigured React Native project WITH Jest defaults to hoisted and announces it in human mode.
    let human_project = TempProject::empty(
        r#"{
  "name": "rn-app",
  "version": "1.0.0",
  "dependencies": { "react-native": "0.79.0" },
  "devDependencies": { "jest": "29.7.0" }
}"#,
    );
    let human_out = lpm_with_registry(&human_project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run react-native human install");
    let human_stderr = String::from_utf8_lossy(&human_out.stderr);
    assert!(
        human_out.status.success(),
        "react-native install failed:\nstdout: {}\nstderr: {human_stderr}",
        String::from_utf8_lossy(&human_out.stdout),
    );
    assert!(
        human_stderr.contains("hoisted") && human_stderr.contains("react-native"),
        "expected hoisted default notice on stderr, got:\n{human_stderr}"
    );
    assert!(
        human_project.path().join("node_modules/rn-leaf").is_dir(),
        "hoisted layout must materialize transitive dependency at top-level node_modules"
    );
    assert!(
        !human_project.path().join("node_modules/.lpm").exists(),
        "hoisted layout must not create a virtual-store node_modules/.lpm directory"
    );

    // 2. `--json` emits structured warning for the hoisted auto-default when Jest is present.
    let json_project = TempProject::empty(
        r#"{
  "name": "rn-app-json",
  "version": "1.0.0",
  "dependencies": { "react-native": "0.79.0" },
  "devDependencies": { "jest": "29.7.0" }
}"#,
    );
    let json_out = lpm_with_registry(&json_project, &mock.url())
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run react-native json install");
    assert!(
        json_out.status.success(),
        "json install failed:\nstderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let report = parse_json_output(&json_out.stdout);
    let rn_warning = report["warning_details"]
        .as_array()
        .expect("warning_details must be present")
        .iter()
        .find(|w| w["code"] == "react_native_hoisted_default")
        .cloned()
        .expect("react_native_hoisted_default structured warning must be emitted");
    assert_eq!(rn_warning["framework"], "react-native");
    assert_eq!(rn_warning["linker"], "hoisted");
    insta::assert_json_snapshot!(rn_warning, @r#"
    {
      "code": "react_native_hoisted_default",
      "framework": "react-native",
      "linker": "hoisted",
      "message": "Using hoisted linker mode because this project depends on react-native (React Native and Expo Jest presets do not recognize .lpm/ paths). Set `lpm.linker` in package.json or pass `--linker` to override."
    }
    "#);

    // 3. Explicit `--linker=linked` on a Jest-using RN project prints the exact `transformIgnorePatterns` guidance line.
    let explicit_project = TempProject::empty(
        r#"{
  "name": "rn-app-linked",
  "version": "1.0.0",
  "dependencies": { "react-native": "0.79.0" },
  "devDependencies": { "jest": "29.7.0" }
}"#,
    );
    let explicit_out = lpm_with_registry(&explicit_project, &mock.url())
        .args([
            "install",
            "--linker=linked",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run explicit linked install");
    let explicit_stderr = String::from_utf8_lossy(&explicit_out.stderr);
    assert!(
        explicit_out.status.success(),
        "explicit linked install failed:\nstderr: {explicit_stderr}"
    );
    let expected_pattern = r#"transformIgnorePatterns: ["node_modules/(?!(\\.lpm/([^/]+/)?node_modules/)?((jest-)?react-native|@react-native(-community)?)/)"]"#;
    assert!(
        explicit_stderr.contains(expected_pattern),
        "expected exact transformIgnorePatterns line on stderr, got:\n{explicit_stderr}"
    );
    assert!(
        !explicit_stderr.contains("jest.config.js:?"),
        "human warning must not collapse newline into `?`, got:\n{explicit_stderr}"
    );

    // And in `--json` mode, explicit `--linker=linked` emits the structured guidance warning.
    let explicit_json_project = TempProject::empty(
        r#"{
  "name": "rn-app-linked-json",
  "version": "1.0.0",
  "dependencies": { "react-native": "0.79.0" },
  "devDependencies": { "jest": "29.7.0" }
}"#,
    );
    let explicit_json_out = lpm_with_registry(&explicit_json_project, &mock.url())
        .args([
            "--json",
            "install",
            "--linker=linked",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run explicit linked json install");
    assert!(explicit_json_out.status.success());
    let explicit_report = parse_json_output(&explicit_json_out.stdout);
    let guidance_warning = explicit_report["warning_details"]
        .as_array()
        .expect("warning_details must be present")
        .iter()
        .find(|w| w["code"] == "react_native_jest_transform_ignore_patterns")
        .cloned()
        .expect("react_native_jest_transform_ignore_patterns warning must be emitted");
    assert_eq!(
        guidance_warning["transform_ignore_patterns"],
        expected_pattern
    );
    insta::assert_json_snapshot!(guidance_warning, @r#"
    {
      "code": "react_native_jest_transform_ignore_patterns",
      "framework": "react-native",
      "linker": "linked",
      "transform_ignore_patterns": "transformIgnorePatterns: [\"node_modules/(?!(\\\\.lpm/([^/]+/)?node_modules/)?((jest-)?react-native|@react-native(-community)?)/)\"]",
      "message": "This react-native project uses `linked` linker mode. React Native and Expo Jest presets do not recognize `.lpm/` paths by default; add to jest.config.js:\n  transformIgnorePatterns: [\"node_modules/(?!(\\\\.lpm/([^/]+/)?node_modules/)?((jest-)?react-native|@react-native(-community)?)/)\"]"
    }
    "#);

    // 4. Non-Jest React Native project stays in linked mode (virtual store), does not auto-hoist,
    // and does NOT emit the Jest transformIgnorePatterns hint.
    let non_jest_project = TempProject::empty(
        r#"{
  "name": "rn-app-no-jest",
  "version": "1.0.0",
  "dependencies": { "react-native": "0.79.0" }
}"#,
    );
    let non_jest_out = lpm_with_registry(&non_jest_project, &mock.url())
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run non-jest react-native install");
    assert!(
        non_jest_out.status.success(),
        "non-jest react-native install failed:\nstderr: {}",
        String::from_utf8_lossy(&non_jest_out.stderr)
    );
    assert!(
        non_jest_project.path().join("node_modules/.lpm").is_dir(),
        "non-Jest React Native project must stay in linked virtual-store layout"
    );
    assert!(
        !non_jest_project
            .path()
            .join("node_modules/rn-leaf")
            .exists(),
        "non-Jest React Native project must not hoist transitive dependencies to top-level node_modules"
    );
    let non_jest_report = parse_json_output(&non_jest_out.stdout);
    let non_jest_warnings = non_jest_report
        .get("warning_details")
        .and_then(serde_json::Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    assert!(
        !non_jest_warnings
            .iter()
            .any(|w| w["code"] == "react_native_hoisted_default"),
        "non-Jest React Native project must not emit react_native_hoisted_default warning"
    );
    assert!(
        !non_jest_warnings
            .iter()
            .any(|w| w["code"] == "react_native_jest_transform_ignore_patterns"),
        "non-Jest React Native project must not emit the Jest transformIgnorePatterns hint"
    );
}

#[tokio::test]
async fn mixed_linker_expo_workspace_hits_sync_noop_for_jest_and_non_jest_members() {
    let mock = MockRegistry::start().await;
    mount_npm_pkg(
        &mock,
        "expo-leaf",
        "1.0.0",
        serde_json::json!({}),
        None,
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    mount_npm_pkg(
        &mock,
        "expo",
        "53.0.0",
        serde_json::json!({ "expo-leaf": "^1.0.0" }),
        None,
        &[("index.js", b"module.exports = 'expo';\n")],
    )
    .await;
    mount_npm_pkg(
        &mock,
        "jest-expo",
        "53.0.0",
        serde_json::json!({}),
        None,
        &[("index.js", b"module.exports = {};\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "mixed-expo-ws",
  "private": true,
  "workspaces": ["apps/*"]
}"#,
    );
    project.write_file(
        "apps/expo-jest/package.json",
        r#"{
  "name": "expo-jest",
  "version": "1.0.0",
  "dependencies": { "expo": "53.0.0" },
  "devDependencies": { "jest-expo": "53.0.0" }
}"#,
    );
    project.write_file(
        "apps/expo-no-jest/package.json",
        r#"{
  "name": "expo-no-jest",
  "version": "1.0.0",
  "dependencies": { "expo": "53.0.0" }
}"#,
    );
    project.write_file(
        "apps/expo-no-jest-strict/package.json",
        r#"{
  "name": "expo-no-jest-strict",
  "version": "1.0.0",
  "dependencies": { "expo": "53.0.0" },
  "lpm": { "strictHoist": true }
}"#,
    );
    project.write_file(
        "apps/plain/package.json",
        r#"{
  "name": "plain",
  "version": "1.0.0",
  "dependencies": { "expo-leaf": "1.0.0" }
}"#,
    );

    let first = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run first mixed-linker workspace install");
    assert!(
        first.status.success(),
        "first mixed-linker workspace install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );

    assert!(
        project
            .path()
            .join("apps/expo-jest/node_modules/expo-leaf")
            .is_dir(),
        "Expo+Jest member must auto-hoist transitive deps"
    );
    assert!(
        !project
            .path()
            .join("apps/expo-jest/node_modules/.lpm")
            .exists(),
        "Expo+Jest member must not use virtual-store layout"
    );
    assert!(
        !project
            .path()
            .join("apps/expo-no-jest/node_modules/expo-leaf")
            .exists(),
        "Expo-without-Jest member must stay in linked layout"
    );
    assert!(
        !project
            .path()
            .join("apps/expo-no-jest-strict/node_modules/expo-leaf")
            .exists(),
        "Expo-without-Jest + strictHoist member must stay in linked layout"
    );

    let sync_noop_raw = project.read_file(".lpm/workspace-sync-noop.json");
    let sync_noop: serde_json::Value =
        serde_json::from_str(&sync_noop_raw).expect("parse workspace-sync-noop.json");
    let targets = sync_noop["targets"].as_array().expect("sync-noop targets");
    let target_flag = |rel: &str| {
        targets
            .iter()
            .find(|t| t["rel_path"] == rel)
            .and_then(|t| t.get("react_native_auto_hoisted"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    };
    assert!(target_flag("apps/expo-jest"));
    assert!(!target_flag("apps/expo-no-jest"));
    assert!(!target_flag("apps/expo-no-jest-strict"));
    assert!(!target_flag("apps/plain"));

    let second = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run second mixed-linker workspace install");
    assert!(
        second.status.success(),
        "second mixed-linker workspace install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
    let second_report = parse_json_output(&second.stdout);
    assert_eq!(
        second_report["up_to_date"],
        serde_json::json!(true),
        "second install of mixed Expo/Jest workspace must hit sync-noop fast path: {second_report}"
    );
}

#[tokio::test]
async fn consolidated_workspace_warm_replay_emits_engines_node_warnings_in_human_and_json_mode() {
    let mock = MockRegistry::start().await;
    let engine_manifest = serde_json::json!({
        "name": "engine-warn-dep",
        "version": "1.0.0",
        "main": "index.js",
        "engines": { "node": ">=99.0.0" },
    });
    let engine_tarball = make_tarball_from_pkg_json(
        engine_manifest,
        &[("index.js", b"module.exports = 'future';\n")],
    );
    let mut engine_packument = mock.package_metadata("engine-warn-dep", "1.0.0", &engine_tarball);
    engine_packument["versions"]["1.0.0"]["engines"] = serde_json::json!({ "node": ">=99.0.0" });
    mock.with_npm_documents(&engine_packument).await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("engine-warn-dep", "1.0.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(engine_tarball)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "engine-warn-ws",
  "private": true,
  "workspaces": ["apps/*"],
  "lpm": { "engineStrict": false }
}"#,
    );
    project.write_file(
        "apps/a/package.json",
        r#"{
  "name": "app-a",
  "version": "1.0.0",
  "dependencies": { "engine-warn-dep": "1.0.0" }
}"#,
    );
    project.write_file(
        "apps/b/package.json",
        r#"{
  "name": "app-b",
  "version": "1.0.0",
  "dependencies": { "engine-warn-dep": "1.0.0" }
}"#,
    );

    // 1. Seed store and lpm.lock via initial install.
    let seed = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run initial workspace install");
    assert!(
        seed.status.success(),
        "initial install failed:\nstderr: {}",
        String::from_utf8_lossy(&seed.stderr)
    );
    let seed_report = parse_json_output(&seed.stdout);

    let clear_for_warm_replay = || {
        for rel in [
            "node_modules",
            "apps/a/node_modules",
            "apps/b/node_modules",
            ".lpm/install-hash",
            "apps/a/.lpm/install-hash",
            "apps/b/.lpm/install-hash",
            ".lpm/workspace-sync-noop.json",
        ] {
            let p = project.path().join(rel);
            if p.is_dir() {
                let _ = std::fs::remove_dir_all(&p);
            } else if p.exists() {
                let _ = std::fs::remove_file(&p);
            }
        }
    };

    // 2. Warm replay in human mode emits engines.node warning on stderr.
    clear_for_warm_replay();
    let human_replay = lpm_with_registry(&project, &mock.url())
        .env("RUST_LOG", "lpm_workspace_replay=debug")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run human warm replay");
    let human_stderr = String::from_utf8_lossy(&human_replay.stderr);
    assert!(
        human_replay.status.success(),
        "human warm replay failed:\nstderr: {human_stderr}"
    );
    assert!(
        human_stderr.contains("consolidated_workspace_warm_replay_used"),
        "human warm replay must use consolidated workspace replay, got:\n{human_stderr}"
    );
    assert!(
        human_stderr.contains("engine-warn-dep@1.0.0") && human_stderr.contains(">=99.0.0"),
        "consolidated human warm replay must emit engines.node warning, got:\n{human_stderr}"
    );

    // 3. Warm replay in --json mode emits identical structured engine_mismatch warnings per target.
    clear_for_warm_replay();
    let json_replay = lpm_with_registry(&project, &mock.url())
        .env("RUST_LOG", "lpm_workspace_replay=debug")
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run json warm replay");
    let json_stderr = String::from_utf8_lossy(&json_replay.stderr);
    assert!(
        json_replay.status.success(),
        "json warm replay failed:\nstderr: {json_stderr}"
    );
    assert!(
        json_stderr.contains("consolidated_workspace_warm_replay_used"),
        "json warm replay must use consolidated workspace replay, got:\n{json_stderr}"
    );
    let replay_report = parse_json_output(&json_replay.stdout);

    let extract_target_engine_warnings =
        |report: &serde_json::Value| -> Vec<(String, Vec<String>)> {
            let mut out: Vec<(String, Vec<String>)> = report["targets"]
                .as_array()
                .expect("workspace report must contain targets")
                .iter()
                .map(|t| {
                    let name = t["name"].as_str().unwrap_or("").to_string();
                    let details: Vec<String> = t
                        .get("warning_details")
                        .and_then(serde_json::Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter(|w| w["code"] == "engine_mismatch")
                                .filter_map(|w| w["message"].as_str().map(ToString::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    (name, details)
                })
                .collect();
            out.sort_by(|a, b| a.0.cmp(&b.0));
            out
        };

    let seed_warnings = extract_target_engine_warnings(&seed_report);
    let replay_warnings = extract_target_engine_warnings(&replay_report);
    assert_eq!(
        replay_warnings, seed_warnings,
        "consolidated warm replay must emit identical engine_mismatch warnings to serial install"
    );
    for member in ["app-a", "app-b"] {
        let member_warnings = replay_warnings
            .iter()
            .find(|(name, _)| name == member)
            .map_or(&[][..], |(_, w)| w.as_slice());
        assert!(
            member_warnings
                .iter()
                .any(|m| m.contains("engine-warn-dep@1.0.0") && m.contains(">=99.0.0")),
            "target {member} must include structured engine_mismatch warning, got: {member_warnings:?}"
        );
    }
}

#[tokio::test]
async fn consolidated_workspace_warm_replay_matches_serial_root_engines_warnings_across_filters_and_strict_hoist()
 {
    let mock = MockRegistry::start().await;
    mount_npm_pkg(
        &mock,
        "plain-leaf",
        "1.0.0",
        serde_json::json!({}),
        None,
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;

    let extract_target_engine_warnings =
        |report: &serde_json::Value| -> Vec<(String, Vec<String>)> {
            let mut out: Vec<(String, Vec<String>)> = report["targets"]
                .as_array()
                .expect("workspace report must contain targets")
                .iter()
                .map(|t| {
                    let name = t["name"].as_str().unwrap_or("").to_string();
                    let details: Vec<String> = t
                        .get("warning_details")
                        .and_then(serde_json::Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter(|w| w["code"] == "engine_mismatch")
                                .filter_map(|w| w["message"].as_str().map(ToString::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    (name, details)
                })
                .collect();
            out.sort_by(|a, b| a.0.cmp(&b.0));
            out
        };

    for strict_hoist in [false, true] {
        let project = TempProject::empty(&format!(
            r#"{{
  "name": "root-engine-ws",
  "private": true,
  "workspaces": ["apps/*"],
  "engines": {{ "node": ">=99.0.0" }},
  "lpm": {{ "engineStrict": false, "strictHoist": {strict_hoist} }}
}}"#
        ));
        project.write_file(
            "apps/a/package.json",
            r#"{
  "name": "app-a",
  "version": "1.0.0",
  "dependencies": { "plain-leaf": "1.0.0" }
}"#,
        );
        project.write_file(
            "apps/b/package.json",
            r#"{
  "name": "app-b",
  "version": "1.0.0",
  "dependencies": { "plain-leaf": "1.0.0" }
}"#,
        );

        let clear_for_warm_replay = || {
            for rel in [
                "node_modules",
                "apps/a/node_modules",
                "apps/b/node_modules",
                ".lpm/install-hash",
                "apps/a/.lpm/install-hash",
                "apps/b/.lpm/install-hash",
                ".lpm/workspace-sync-noop.json",
            ] {
                let p = project.path().join(rel);
                if p.is_dir() {
                    let _ = std::fs::remove_dir_all(&p);
                } else if p.exists() {
                    let _ = std::fs::remove_file(&p);
                }
            }
        };

        // Seed lockfile and store via serial baseline.
        let seed_json = lpm_with_registry(&project, &mock.url())
            .env("LPM_SERIAL_LINK", "1")
            .args(["--json", "install", "--no-security-summary", "--no-skills"])
            .output()
            .expect("seed workspace install");
        assert!(
            seed_json.status.success(),
            "seed install failed (strictHoist={strict_hoist}):\nstderr: {}",
            String::from_utf8_lossy(&seed_json.stderr)
        );
        let serial_all_warnings =
            extract_target_engine_warnings(&parse_json_output(&seed_json.stdout));
        assert_eq!(serial_all_warnings.len(), 3);
        for (name, warnings) in &serial_all_warnings {
            assert!(
                warnings
                    .iter()
                    .any(|m| m.contains(">=99.0.0") && m.contains("engine-strict disabled")),
                "serial target {name} must carry root engines warning"
            );
        }

        // 1. Consolidated JSON warm replay (all targets) matches serial on EVERY target.
        clear_for_warm_replay();
        let replay_all_json = lpm_with_registry(&project, &mock.url())
            .env("RUST_LOG", "lpm_workspace_replay=debug")
            .args(["--json", "install", "--no-security-summary", "--no-skills"])
            .output()
            .expect("consolidated all-target json replay");
        assert!(replay_all_json.status.success());
        let replay_all_json_stderr = String::from_utf8_lossy(&replay_all_json.stderr);
        assert!(
            replay_all_json_stderr.contains("consolidated_workspace_warm_replay_used"),
            "all-target JSON replay must use consolidated workspace replay (strictHoist={strict_hoist}), got:\n{replay_all_json_stderr}"
        );
        let replay_all_warnings =
            extract_target_engine_warnings(&parse_json_output(&replay_all_json.stdout));
        assert_eq!(
            replay_all_warnings, serial_all_warnings,
            "consolidated JSON warm replay must attach root engines warning to every target (strictHoist={strict_hoist})"
        );

        // 2. Consolidated human warm replay (all targets) prints root engines warning ONCE.
        clear_for_warm_replay();
        let replay_all_human = lpm_with_registry(&project, &mock.url())
            .env("RUST_LOG", "lpm_workspace_replay=debug")
            .args(["install", "--no-security-summary", "--no-skills"])
            .output()
            .expect("consolidated all-target human replay");
        assert!(replay_all_human.status.success());
        let human_stderr = String::from_utf8_lossy(&replay_all_human.stderr);
        assert!(
            human_stderr.contains("consolidated_workspace_warm_replay_used"),
            "all-target human replay must use consolidated workspace replay (strictHoist={strict_hoist}), got:\n{human_stderr}"
        );
        let all_count = human_stderr.matches("package.json > engines.node").count();
        assert_eq!(
            all_count, 1,
            "consolidated human warm replay must emit root engines warning exactly once (strictHoist={strict_hoist}), got:\n{human_stderr}"
        );

        // 3. Filtered serial vs consolidated (excluding root) in JSON and human mode.
        clear_for_warm_replay();
        let serial_filtered_json = lpm_with_registry(&project, &mock.url())
            .env("LPM_SERIAL_LINK", "1")
            .args([
                "--json",
                "install",
                "--filter",
                "app-*",
                "--no-security-summary",
                "--no-skills",
            ])
            .output()
            .expect("serial filtered json replay");
        assert!(serial_filtered_json.status.success());
        let serial_filtered_warnings =
            extract_target_engine_warnings(&parse_json_output(&serial_filtered_json.stdout));

        clear_for_warm_replay();
        let replay_filtered_json = lpm_with_registry(&project, &mock.url())
            .env("RUST_LOG", "lpm_workspace_replay=debug")
            .args([
                "--json",
                "install",
                "--filter",
                "app-*",
                "--no-security-summary",
                "--no-skills",
            ])
            .output()
            .expect("consolidated filtered json replay");
        assert!(replay_filtered_json.status.success());
        let replay_filtered_json_stderr = String::from_utf8_lossy(&replay_filtered_json.stderr);
        assert!(
            replay_filtered_json_stderr.contains("consolidated_workspace_warm_replay_used"),
            "filtered JSON replay must use consolidated workspace replay (strictHoist={strict_hoist}), got:\n{replay_filtered_json_stderr}"
        );
        let replay_filtered_warnings =
            extract_target_engine_warnings(&parse_json_output(&replay_filtered_json.stdout));
        assert_eq!(
            replay_filtered_warnings, serial_filtered_warnings,
            "filtered consolidated JSON replay excluding root must attach root engines warning to every selected target (strictHoist={strict_hoist})"
        );
        assert_eq!(replay_filtered_warnings.len(), 2);

        clear_for_warm_replay();
        let replay_filtered_human = lpm_with_registry(&project, &mock.url())
            .env("RUST_LOG", "lpm_workspace_replay=debug")
            .args([
                "install",
                "--filter",
                "app-*",
                "--no-security-summary",
                "--no-skills",
            ])
            .output()
            .expect("consolidated filtered human replay");
        assert!(replay_filtered_human.status.success());
        let filtered_stderr = String::from_utf8_lossy(&replay_filtered_human.stderr);
        assert!(
            filtered_stderr.contains("consolidated_workspace_warm_replay_used"),
            "filtered human replay must use consolidated workspace replay (strictHoist={strict_hoist}), got:\n{filtered_stderr}"
        );
        let filtered_count = filtered_stderr
            .matches("package.json > engines.node")
            .count();
        assert_eq!(
            filtered_count, 1,
            "filtered consolidated human warm replay excluding root must emit root engines warning once (strictHoist={strict_hoist}), got:\n{filtered_stderr}"
        );
    }
}

#[tokio::test]
async fn consolidated_workspace_warm_replay_enforces_optional_workspace_peers_and_publish_config_directory_engines()
 {
    let mock = MockRegistry::start().await;
    mount_npm_pkg(
        &mock,
        "plain-leaf",
        "1.0.0",
        serde_json::json!({}),
        None,
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "member-engine-ws",
  "private": true,
  "workspaces": ["packages/*", "apps/*"]
}"#,
    );
    // Optional workspace peer with incompatible engines.node.
    project.write_file(
        "packages/peer-future/package.json",
        r#"{
  "name": "peer-future",
  "version": "1.0.0",
  "engines": { "node": ">=99.0.0" }
}"#,
    );
    // Workspace member whose publishConfig.directory manifest declares incompatible engines.node
    // while its outer package.json has no engines field.
    project.write_file(
        "packages/pub-future/package.json",
        r#"{
  "name": "pub-future",
  "version": "1.0.0",
  "publishConfig": { "directory": "dist" }
}"#,
    );
    project.write_file(
        "packages/pub-future/dist/package.json",
        r#"{
  "name": "pub-future",
  "version": "1.0.0",
  "engines": { "node": ">=99.0.0" }
}"#,
    );
    project.write_file(
        "apps/a/package.json",
        r#"{
  "name": "app-a",
  "version": "1.0.0",
  "dependencies": { "plain-leaf": "1.0.0" },
  "peerDependencies": { "peer-future": "workspace:*" },
  "peerDependenciesMeta": { "peer-future": { "optional": true } },
  "optionalDependencies": { "pub-future": "workspace:*" }
}"#,
    );
    project.write_file(
        "apps/b/package.json",
        r#"{
  "name": "app-b",
  "version": "1.0.0",
  "dependencies": { "plain-leaf": "1.0.0" },
  "peerDependencies": { "peer-future": "workspace:*" },
  "peerDependenciesMeta": { "peer-future": { "optional": true } },
  "optionalDependencies": { "pub-future": "workspace:*" }
}"#,
    );

    let clear_for_warm_replay = || {
        for rel in [
            "node_modules",
            "packages/peer-future/node_modules",
            "packages/pub-future/node_modules",
            "apps/a/node_modules",
            "apps/b/node_modules",
            ".lpm/install-hash",
            "packages/peer-future/.lpm/install-hash",
            "packages/pub-future/.lpm/install-hash",
            "apps/a/.lpm/install-hash",
            "apps/b/.lpm/install-hash",
            ".lpm/workspace-sync-noop.json",
        ] {
            let p = project.path().join(rel);
            if p.is_dir() {
                let _ = std::fs::remove_dir_all(&p);
            } else if p.exists() {
                let _ = std::fs::remove_file(&p);
            }
        }
    };

    // Seed store & lockfile via serial install, filtering to app-* so peer-future's
    // own target check doesn't abort the workspace install.
    let serial_json = lpm_with_registry(&project, &mock.url())
        .env("LPM_SERIAL_LINK", "1")
        .args([
            "--json",
            "install",
            "--filter",
            "app-*",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("serial filtered workspace install");
    assert!(
        serial_json.status.success(),
        "serial install failed:\nstderr: {}",
        String::from_utf8_lossy(&serial_json.stderr)
    );
    let serial_report = parse_json_output(&serial_json.stdout);

    let extract_target_engine_warnings =
        |report: &serde_json::Value| -> Vec<(String, Vec<String>)> {
            let mut out: Vec<(String, Vec<String>)> = report["targets"]
                .as_array()
                .expect("workspace report must contain targets")
                .iter()
                .map(|t| {
                    let name = t["name"].as_str().unwrap_or("").to_string();
                    let details: Vec<String> = t
                        .get("warning_details")
                        .and_then(serde_json::Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter(|w| w["code"] == "engine_mismatch")
                                .filter_map(|w| w["message"].as_str().map(ToString::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    (name, details)
                })
                .collect();
            out.sort_by(|a, b| a.0.cmp(&b.0));
            out
        };
    let serial_warnings = extract_target_engine_warnings(&serial_report);

    // Consolidated warm replay in --json mode must skip BOTH peer-future and pub-future
    // and emit identical engine_mismatch skip warnings to serial.
    clear_for_warm_replay();
    let replay_json = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "--filter",
            "app-*",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("consolidated warm replay json");
    assert!(
        replay_json.status.success(),
        "consolidated warm replay failed:\nstderr: {}",
        String::from_utf8_lossy(&replay_json.stderr)
    );
    let replay_report = parse_json_output(&replay_json.stdout);
    let replay_warnings = extract_target_engine_warnings(&replay_report);
    assert_eq!(
        replay_warnings, serial_warnings,
        "consolidated warm replay must match serial warnings for incompatible optional workspace peers and publishConfig.directory members"
    );
    for app in ["apps/a", "apps/b"] {
        assert!(
            !project
                .path()
                .join(app)
                .join("node_modules/peer-future")
                .exists(),
            "{app} must skip incompatible optional workspace peer `peer-future`"
        );
        assert!(
            !project
                .path()
                .join(app)
                .join("node_modules/pub-future")
                .exists(),
            "{app} must skip incompatible publishConfig.directory optional member `pub-future`"
        );
    }
    for member in ["app-a", "app-b"] {
        let warnings = replay_warnings
            .iter()
            .find(|(name, _)| name == member)
            .map_or(&[][..], |(_, w)| w.as_slice());
        assert!(
            warnings
                .iter()
                .any(|m| m.contains("peer-future@1.0.0") && m.contains("skipping")),
            "{member} must report skipping incompatible optional workspace peer `peer-future`, got: {warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|m| m.contains("pub-future@1.0.0") && m.contains("skipping")),
            "{member} must report skipping incompatible publishConfig.directory member `pub-future`, got: {warnings:?}"
        );
    }

    // Verify consolidated workspace warm replay genuinely runs (emitting
    // `consolidated_workspace_warm_replay_used`) when checking incompatible
    // optional workspace peers: deferring `peer-future` out of `selected_indices`
    // via `lpm.linker: "hoisted"` keeps `app-a` and `app-b` in consolidated replay
    // while `--filter app-*` still pulls linked dependencies into `targets`.
    let peer_project = TempProject::empty(
        r#"{
  "name": "deferred-peer-engine-ws",
  "private": true,
  "workspaces": ["packages/*", "apps/*"]
}"#,
    );
    peer_project.write_file(
        "packages/peer-future/package.json",
        r#"{
  "name": "peer-future",
  "version": "1.0.0",
  "engines": { "node": ">=99.0.0" },
  "lpm": { "linker": "hoisted", "engineStrict": false }
}"#,
    );
    peer_project.write_file(
        "apps/a/package.json",
        r#"{
  "name": "app-a",
  "version": "1.0.0",
  "dependencies": { "plain-leaf": "1.0.0" },
  "peerDependencies": { "peer-future": "workspace:*" },
  "peerDependenciesMeta": { "peer-future": { "optional": true } }
}"#,
    );
    peer_project.write_file(
        "apps/b/package.json",
        r#"{
  "name": "app-b",
  "version": "1.0.0",
  "dependencies": { "plain-leaf": "1.0.0" },
  "peerDependencies": { "peer-future": "workspace:*" },
  "peerDependenciesMeta": { "peer-future": { "optional": true } }
}"#,
    );

    let peer_serial = lpm_with_registry(&peer_project, &mock.url())
        .env("LPM_SERIAL_LINK", "1")
        .args([
            "--json",
            "install",
            "--filter",
            "app-*",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("serial deferred peer install");
    assert!(
        peer_serial.status.success(),
        "serial deferred peer install failed:\nstderr: {}",
        String::from_utf8_lossy(&peer_serial.stderr)
    );
    let peer_serial_warnings =
        extract_target_engine_warnings(&parse_json_output(&peer_serial.stdout));

    for rel in [
        "node_modules",
        "packages/peer-future/node_modules",
        "apps/a/node_modules",
        "apps/b/node_modules",
        ".lpm/install-hash",
        "packages/peer-future/.lpm/install-hash",
        "apps/a/.lpm/install-hash",
        "apps/b/.lpm/install-hash",
        ".lpm/workspace-sync-noop.json",
    ] {
        let p = peer_project.path().join(rel);
        if p.is_dir() {
            let _ = std::fs::remove_dir_all(&p);
        } else if p.exists() {
            let _ = std::fs::remove_file(&p);
        }
    }

    let peer_replay = lpm_with_registry(&peer_project, &mock.url())
        .env("RUST_LOG", "lpm_workspace_replay=debug")
        .args([
            "--json",
            "install",
            "--filter",
            "app-*",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("consolidated deferred peer warm replay");
    let peer_replay_stderr = String::from_utf8_lossy(&peer_replay.stderr);
    assert!(
        peer_replay.status.success(),
        "consolidated deferred peer warm replay failed:\nstderr: {peer_replay_stderr}"
    );
    assert!(
        peer_replay_stderr.contains("consolidated_workspace_warm_replay_used"),
        "deferred-peer warm replay must execute consolidated workspace replay, got:\n{peer_replay_stderr}"
    );
    let peer_replay_warnings =
        extract_target_engine_warnings(&parse_json_output(&peer_replay.stdout));
    assert_eq!(
        peer_replay_warnings, peer_serial_warnings,
        "consolidated warm replay must match serial warnings for deferred optional workspace peer"
    );
    for app in ["apps/a", "apps/b"] {
        assert!(
            !peer_project
                .path()
                .join(app)
                .join("node_modules/peer-future")
                .exists(),
            "{app} must skip incompatible optional workspace peer `peer-future` in consolidated replay"
        );
    }
    for member in ["app-a", "app-b"] {
        let warnings = peer_replay_warnings
            .iter()
            .find(|(name, _)| name == member)
            .map_or(&[][..], |(_, w)| w.as_slice());
        assert!(
            warnings
                .iter()
                .any(|m| m.contains("peer-future@1.0.0") && m.contains("skipping")),
            "{member} must report skipping incompatible optional workspace peer `peer-future` in consolidated replay, got: {warnings:?}"
        );
    }
}

#[tokio::test]
async fn install_succeeds_first_time_with_case_colliding_transitive_names() {
    let mock = MockRegistry::start().await;
    mount_npm_pkg(
        &mock,
        "JSONStream",
        "1.3.5",
        serde_json::json!({}),
        None,
        &[("index.js", b"module.exports = 'UPPER';\n")],
    )
    .await;
    mount_npm_pkg(
        &mock,
        "jsonstream",
        "1.0.0",
        serde_json::json!({}),
        None,
        &[("index.js", b"module.exports = 'lower';\n")],
    )
    .await;
    mount_npm_pkg(
        &mock,
        "parent-upper",
        "1.0.0",
        serde_json::json!({ "JSONStream": "^1.3.5" }),
        None,
        &[("index.js", b"module.exports = require('JSONStream');\n")],
    )
    .await;
    mount_npm_pkg(
        &mock,
        "parent-lower",
        "1.0.0",
        serde_json::json!({ "jsonstream": "^1.0.0" }),
        None,
        &[("index.js", b"module.exports = require('jsonstream');\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "case-collision-app",
  "version": "1.0.0",
  "scripts": {
    "verify": "node -e \"console.log(require('parent-upper') + ':' + require('parent-lower'))\""
  },
  "dependencies": {
    "parent-upper": "^1.0.0",
    "parent-lower": "^1.0.0"
  }
}"#,
    );

    let install_out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--linker=linked",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("first install with case-colliding transitives");
    assert!(
        install_out.status.success(),
        "first install must succeed with case-colliding transitives:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install_out.stdout),
        String::from_utf8_lossy(&install_out.stderr),
    );

    let verify_out = lpm(&project)
        .args(["run", "verify"])
        .output()
        .expect("run verify");
    assert!(verify_out.status.success());
    assert!(
        String::from_utf8_lossy(&verify_out.stdout).contains("UPPER:lower"),
        "each parent must still resolve its own exact case-sensitive dependency, got: {}",
        String::from_utf8_lossy(&verify_out.stdout)
    );
}

#[test]
fn pre_hook_named_in_script_text_runs_once_in_pnpm_configured_project() {
    // 1. pnpm-configured project where `build` explicitly invokes `prebuild` and `postbuild`.
    let pnpm_project = TempProject::empty(
        r#"{
  "name": "pnpm-hooks-app",
  "version": "1.0.0",
  "packageManager": "pnpm@9.15.0",
  "scripts": {
    "prebuild": "node log.js PRE",
    "build": "node log.js PRE_CALL_prebuild && node log.js MAIN && node log.js POST_CALL_postbuild",
    "postbuild": "node log.js POST"
  }
}"#,
    );
    pnpm_project.write_file(
        "log.js",
        "require('fs').appendFileSync('events.txt', process.argv[2] + '\\n');",
    );
    // Replace script text with explicit hook tokens `prebuild` and `postbuild`.
    pnpm_project.write_file(
        "package.json",
        r#"{
  "name": "pnpm-hooks-app",
  "version": "1.0.0",
  "packageManager": "pnpm@9.15.0",
  "scripts": {
    "prebuild": "node log.js PRE",
    "build": "node log.js prebuild && node log.js MAIN && node log.js postbuild",
    "postbuild": "node log.js POST"
  }
}"#,
    );

    let out = lpm(&pnpm_project)
        .args(["run", "build"])
        .output()
        .expect("run pnpm-configured build");
    assert!(
        out.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let events = pnpm_project.read_file("events.txt");
    assert_eq!(
        events.lines().collect::<Vec<_>>(),
        vec!["prebuild", "MAIN", "postbuild"],
        "automatic pre/post hooks must be skipped when named in script text of a pnpm-configured project"
    );

    // 2. `enablePrePostScripts: false` disables automatic pre/post hooks even when not named in script text.
    let disabled_project = TempProject::empty(
        r#"{
  "name": "disabled-hooks-app",
  "version": "1.0.0",
  "scripts": {
    "prebuild": "node log.js PRE",
    "build": "node log.js MAIN",
    "postbuild": "node log.js POST"
  }
}"#,
    );
    disabled_project.write_file(
        "log.js",
        "require('fs').appendFileSync('events.txt', process.argv[2] + '\\n');",
    );
    disabled_project.write_file(".npmrc", "enable-pre-post-scripts=false\n");

    let disabled_out = lpm(&disabled_project)
        .args(["run", "build"])
        .output()
        .expect("run build with enable-pre-post-scripts=false");
    assert!(disabled_out.status.success());
    assert_eq!(
        disabled_project
            .read_file("events.txt")
            .lines()
            .collect::<Vec<_>>(),
        vec!["MAIN"],
        "enable-pre-post-scripts=false must suppress pre and post hooks"
    );
}

#[test]
fn init_adds_lpm_to_root_gitignore_and_respects_git_repo_root() {
    // Standalone project outside a git repo updates its own `.gitignore`,
    // preserving non-UTF-8 bytes intact.
    let init_project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    std::fs::remove_file(init_project.path().join("package.json")).unwrap();
    std::fs::write(
        init_project.path().join(".gitignore"),
        b"# caf\xE9\nnode_modules/\ndist/\n",
    )
    .unwrap();
    let init_out = lpm(&init_project)
        .args(["init", "--npm", "-y", "--name", "gitignored-app"])
        .output()
        .expect("run lpm init");
    assert!(
        init_out.status.success(),
        "lpm init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert_eq!(
        std::fs::read(init_project.path().join(".gitignore")).unwrap(),
        b"# caf\xE9\nnode_modules/\ndist/\n.lpm/\n"
    );

    // Nested package inside a git repo whose root `.gitignore` already covers
    // `.lpm/` must NOT create a redundant nested `.gitignore`.
    let repo_project = TempProject::empty(r#"{"name":"repo-root","private":true}"#);
    std::fs::create_dir_all(repo_project.path().join(".git")).unwrap();
    repo_project.write_file(".gitignore", "node_modules/\n.lpm/\n");
    let nested = repo_project.path().join("packages/sub");
    std::fs::create_dir_all(&nested).unwrap();
    let nested_out = lpm(&repo_project)
        .current_dir(&nested)
        .args(["init", "--npm", "-y", "--name", "nested-app"])
        .output()
        .expect("run nested lpm init");
    assert!(
        nested_out.status.success(),
        "nested lpm init failed: {}",
        String::from_utf8_lossy(&nested_out.stderr)
    );
    assert!(
        !nested.join(".gitignore").exists(),
        "init inside a git repo whose root already ignores .lpm/ must not create a nested .gitignore"
    );
}

#[test]
fn migrate_adds_lpm_to_root_gitignore_preserving_non_utf8_bytes() {
    let migrate_project = TempProject::empty(
        r#"{
  "name": "migrate-gitignore-app",
  "version": "1.0.0"
}"#,
    );
    migrate_project.write_file(
        "package-lock.json",
        r#"{"name":"migrate-gitignore-app","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"migrate-gitignore-app","version":"1.0.0"}}}"#,
    );
    std::fs::write(
        migrate_project.path().join(".gitignore"),
        b"# \xFF\xFEnode_modules/\n",
    )
    .unwrap();
    let migrate_out = lpm(&migrate_project)
        .args([
            "migrate",
            "--no-install",
            "--no-npmrc",
            "--no-ci",
            "--skip-verify",
        ])
        .output()
        .expect("run lpm migrate");
    assert!(
        migrate_out.status.success(),
        "lpm migrate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&migrate_out.stdout),
        String::from_utf8_lossy(&migrate_out.stderr)
    );
    assert_eq!(
        std::fs::read(migrate_project.path().join(".gitignore")).unwrap(),
        b"# \xFF\xFEnode_modules/\n.lpm/\n"
    );
}

#[tokio::test]
async fn install_notifies_missing_root_gitignore_once_per_workspace_without_mutating() {
    let mock = MockRegistry::start().await;
    mount_npm_pkg(
        &mock,
        "tiny-lib",
        "1.0.0",
        serde_json::json!({}),
        None,
        &[("index.js", b"module.exports = 1;\n")],
    )
    .await;
    let ws = TempProject::empty(
        r#"{
  "name": "git-ws-root",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    std::fs::create_dir_all(ws.path().join(".git")).unwrap();
    ws.write_file(".gitignore", "node_modules/\n");
    ws.write_file(
        "packages/a/package.json",
        r#"{"name":"pkg-a","version":"1.0.0","dependencies":{"tiny-lib":"1.0.0"}}"#,
    );
    ws.write_file(
        "packages/b/package.json",
        r#"{"name":"pkg-b","version":"1.0.0","dependencies":{"tiny-lib":"1.0.0"}}"#,
    );

    let install_out = lpm_with_registry(&ws, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run workspace install in git repo");
    let install_stderr = String::from_utf8_lossy(&install_out.stderr);
    assert!(
        install_out.status.success(),
        "workspace install failed:\nstderr: {install_stderr}"
    );
    let notice_count = install_stderr
        .matches(".gitignore does not ignore .lpm/")
        .count();
    assert_eq!(
        notice_count, 1,
        "expected exactly one deduplicated .gitignore notice per workspace, got {notice_count}:\n{install_stderr}"
    );
    assert_eq!(
        ws.read_file(".gitignore"),
        "node_modules/\n",
        "install must NOT mutate root .gitignore"
    );
}

#[test]
fn doctor_reports_root_gitignore_lpm_coverage() {
    let git_project = TempProject::empty(
        r#"{
  "name": "git-repo-doctor",
  "version": "1.0.0"
}"#,
    );
    std::fs::create_dir_all(git_project.path().join(".git")).unwrap();
    git_project.write_file(".gitignore", "node_modules/\n");

    let doctor_warn_out = lpm(&git_project)
        .args(["--json", "doctor"])
        .output()
        .expect("run lpm doctor --json");
    let doctor_warn_json = parse_json_output(&doctor_warn_out.stdout);
    let warn_check = doctor_warn_json["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["code"] == "root_gitignore_missing_lpm")
        .expect("doctor must warn when root .gitignore misses .lpm/");
    assert_eq!(warn_check["severity"], "warn");

    // Once `.lpm/` is added, `lpm doctor` reports pass.
    git_project.write_file(".gitignore", "node_modules/\n.lpm/\n");
    let doctor_pass_out = lpm(&git_project)
        .args(["--json", "doctor"])
        .output()
        .expect("run lpm doctor --json after fixing .gitignore");
    let doctor_pass_json = parse_json_output(&doctor_pass_out.stdout);
    let pass_check = doctor_pass_json["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["code"] == "root_gitignore_ignores_lpm")
        .expect("doctor must pass when root .gitignore covers .lpm/");
    assert_eq!(pass_check["severity"], "pass");
}

#[test]
fn filtered_run_ignores_cycle_outside_the_selection() {
    let project = TempProject::empty(
        r#"{
  "name": "cyclic-workspace",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "a",
  "version": "1.0.0",
  "scripts": { "build": "node -e \"console.log('BUILT:a')\"" },
  "dependencies": { "b": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "b",
  "version": "1.0.0",
  "scripts": { "build": "node -e \"console.log('BUILT:b')\"" },
  "devDependencies": { "a": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/solo/package.json",
        r#"{
  "name": "solo",
  "version": "1.0.0",
  "scripts": { "build": "node -e \"console.log('BUILT:solo')\"" }
}"#,
    );

    // Filtered run targeting `solo` succeeds despite the `a <-> b` cycle.
    let filtered = lpm(&project)
        .args(["run", "build", "--filter", "solo"])
        .output()
        .expect("run filtered build");
    let filtered_stdout = String::from_utf8_lossy(&filtered.stdout);
    let filtered_stderr = String::from_utf8_lossy(&filtered.stderr);
    assert!(
        filtered.status.success(),
        "filtered run must succeed when cycle is outside selection:\nstdout: {filtered_stdout}\nstderr: {filtered_stderr}"
    );
    assert!(
        filtered_stdout.contains("BUILT:solo"),
        "expected solo to run, got:\nstdout: {filtered_stdout}\nstderr: {filtered_stderr}"
    );

    // Unfiltered `--all` run still fails on the cycle inside the selected set.
    let unfiltered = lpm(&project)
        .args(["run", "build", "--all"])
        .output()
        .expect("run unfiltered build");
    assert!(
        !unfiltered.status.success(),
        "unfiltered --all run must still reject the cycle"
    );
    let unfiltered_stderr = String::from_utf8_lossy(&unfiltered.stderr);
    assert!(
        unfiltered_stderr.contains("cycle"),
        "expected cycle error for --all, got:\n{unfiltered_stderr}"
    );
}

#[test]
fn filtered_run_preserves_bridge_ordering_through_unscripted_intermediate() {
    let project = TempProject::empty(
        r#"{
  "name": "bridge-ws",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
  "tasks": {
    "build": { "dependsOn": ["^build"] }
  }
}"#,
    );
    let log_file = project.path().join("build-order.log");
    let log_js = serde_json::to_string(&log_file.to_string_lossy()).unwrap();

    // `app -> ui (no build script) -> zcore`, plus an unrelated cycle `x <-> y`.
    project.write_file(
        "packages/app/build.cjs",
        &format!("require('fs').appendFileSync({log_js}, 'app\\n');\n"),
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "app",
  "version": "1.0.0",
  "dependencies": { "ui": "workspace:*" },
  "scripts": { "build": "node build.cjs" }
}"#,
    );
    project.write_file(
        "packages/ui/package.json",
        r#"{
  "name": "ui",
  "version": "1.0.0",
  "dependencies": { "zcore": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/zcore/build.cjs",
        &format!("setTimeout(() => require('fs').appendFileSync({log_js}, 'zcore\\n'), 120);\n"),
    );
    project.write_file(
        "packages/zcore/package.json",
        r#"{
  "name": "zcore",
  "version": "1.0.0",
  "scripts": { "build": "node build.cjs" }
}"#,
    );
    project.write_file(
        "packages/x/package.json",
        r#"{"name":"x","version":"1.0.0","dependencies":{"y":"workspace:*"}}"#,
    );
    project.write_file(
        "packages/y/package.json",
        r#"{"name":"y","version":"1.0.0","dependencies":{"x":"workspace:*"}}"#,
    );

    for extra_args in [&[][..], &["--workspace-concurrency=1"][..]] {
        let _ = std::fs::remove_file(&log_file);
        let mut cmd = lpm(&project);
        cmd.args(["run", "build", "--filter", "app"])
            .args(extra_args);
        let out = cmd.output().expect("run filtered bridge build");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "filtered bridge run ({extra_args:?}) failed:\nstdout: {stdout}\nstderr: {stderr}"
        );
        let lines: Vec<String> = std::fs::read_to_string(&log_file)
            .expect("build-order.log must exist")
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            lines,
            vec!["zcore".to_string(), "app".to_string()],
            "zcore must finish before app through unscripted bridge ui ({extra_args:?})"
        );
    }
}

#[test]
fn filtered_run_preserves_transitive_ordering_across_two_selected_members() {
    let project = TempProject::empty(
        r#"{
  "name": "chain-ws",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    let log_file = project.path().join("chain-order.log");
    let log_js = serde_json::to_string(&log_file.to_string_lossy()).unwrap();

    // `a -> b -> c`: filtering `--filter a --filter c` must still run `c` before `a`.
    project.write_file(
        "packages/a/build.cjs",
        &format!("require('fs').appendFileSync({log_js}, 'a\\n');\n"),
    );
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "a",
  "version": "1.0.0",
  "dependencies": { "b": "workspace:*" },
  "scripts": { "build": "node build.cjs" }
}"#,
    );
    project.write_file(
        "packages/b/build.cjs",
        &format!("require('fs').appendFileSync({log_js}, 'b\\n');\n"),
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "b",
  "version": "1.0.0",
  "dependencies": { "c": "workspace:*" },
  "scripts": { "build": "node build.cjs" }
}"#,
    );
    project.write_file(
        "packages/c/build.cjs",
        &format!("setTimeout(() => require('fs').appendFileSync({log_js}, 'c\\n'), 120);\n"),
    );
    project.write_file(
        "packages/c/package.json",
        r#"{
  "name": "c",
  "version": "1.0.0",
  "scripts": { "build": "node build.cjs" }
}"#,
    );

    let out = lpm(&project)
        .args(["run", "build", "--filter", "a", "--filter", "c"])
        .output()
        .expect("run --filter a --filter c");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "filtered chain run failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    let lines: Vec<String> = std::fs::read_to_string(&log_file)
        .expect("chain-order.log must exist")
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        lines,
        vec!["c".to_string(), "a".to_string()],
        "c must run before a even when intermediate bridge b is unselected"
    );
}

#[tokio::test]
async fn isolated_member_under_linked_workspace_does_not_receive_ancestor_hidden_node_path() {
    let mock = MockRegistry::start().await;
    mount_npm_pkg(
        &mock,
        "hidden-sibling-dep",
        "1.0.0",
        serde_json::json!({}),
        None,
        &[("index.js", b"module.exports = 'leaked';\n")],
    )
    .await;
    mount_npm_pkg(
        &mock,
        "linked-owner",
        "1.0.0",
        serde_json::json!({ "hidden-sibling-dep": "1.0.0" }),
        None,
        &[(
            "index.js",
            b"module.exports = require('hidden-sibling-dep');\n",
        )],
    )
    .await;

    let ws = TempProject::empty(
        r#"{
  "name": "mixed-isolation-ws",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    ws.write_file(
        "packages/linked-pkg/package.json",
        r#"{
  "name": "linked-pkg",
  "version": "1.0.0",
  "dependencies": { "linked-owner": "1.0.0" }
}"#,
    );
    ws.write_file(
        "packages/isolated-pkg/package.json",
        r#"{
  "name": "isolated-pkg",
  "version": "1.0.0",
  "lpm": { "linker": "isolated" },
  "scripts": {
    "probe": "node -e \"try { require('hidden-sibling-dep'); process.exit(1); } catch (e) { console.log('ISOLATED_OK:' + e.code); }\""
  }
}"#,
    );

    let install_out = lpm_with_registry(&ws, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install mixed workspace");
    assert!(
        install_out.status.success(),
        "mixed workspace install failed:\nstderr: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );
    assert!(
        ws.path()
            .join("node_modules/.lpm/node_modules/hidden-sibling-dep")
            .exists(),
        "workspace root hidden fallback must contain hidden-sibling-dep"
    );

    let run_out = lpm(&ws)
        .current_dir(ws.path().join("packages/isolated-pkg"))
        .args(["run", "probe"])
        .output()
        .expect("run probe in isolated member");
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        run_out.status.success(),
        "isolated member probe must not resolve undeclared sibling dep via NODE_PATH:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("ISOLATED_OK:MODULE_NOT_FOUND"),
        "expected MODULE_NOT_FOUND in isolated member, got:\nstdout: {stdout}\nstderr: {stderr}"
    );
}

#[test]
fn task_cache_invalidates_when_enable_pre_post_scripts_changes() {
    let project = TempProject::empty(
        r#"{
  "name": "cached-hooks-app",
  "version": "1.0.0",
  "scripts": {
    "prebuild": "node -e \"require('fs').mkdirSync('dist',{recursive:true}); require('fs').appendFileSync('dist/out.txt','PRE\\n')\"",
    "build": "node -e \"require('fs').mkdirSync('dist',{recursive:true}); require('fs').appendFileSync('dist/out.txt','MAIN\\n')\""
  }
}"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
  "tasks": {
    "build": {
      "outputs": ["dist/**"]
    }
  }
}"#,
    );

    let enabled = lpm(&project)
        .env("NPM_CONFIG_ENABLE_PRE_POST_SCRIPTS", "true")
        .args(["run", "build"])
        .output()
        .expect("run cached build with hooks enabled");
    assert!(
        enabled.status.success(),
        "enabled build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&enabled.stdout),
        String::from_utf8_lossy(&enabled.stderr)
    );
    assert_eq!(project.read_file("dist/out.txt"), "PRE\nMAIN\n");

    // Clean dist/ so a stale cache replay would restore `PRE\nMAIN\n`, whereas
    // a properly invalidated run executes only `MAIN\n`.
    std::fs::remove_dir_all(project.path().join("dist")).unwrap();
    let disabled = lpm(&project)
        .env("NPM_CONFIG_ENABLE_PRE_POST_SCRIPTS", "false")
        .args(["run", "build"])
        .output()
        .expect("run cached build with hooks disabled");
    assert!(
        disabled.status.success(),
        "disabled build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&disabled.stdout),
        String::from_utf8_lossy(&disabled.stderr)
    );
    assert_eq!(
        project.read_file("dist/out.txt"),
        "MAIN\n",
        "toggling enable-pre-post-scripts must invalidate cached task output"
    );
}

#[tokio::test]
async fn expo_project_explicit_linked_mode_emits_expo_transform_ignore_patterns() {
    let mock = MockRegistry::start().await;
    mount_npm_pkg(
        &mock,
        "react-native",
        "0.79.0",
        serde_json::json!({}),
        None,
        &[("index.js", b"module.exports = 'rn';\n")],
    )
    .await;
    mount_npm_pkg(
        &mock,
        "expo",
        "53.0.0",
        serde_json::json!({ "react-native": "0.79.0" }),
        None,
        &[("index.js", b"module.exports = 'expo';\n")],
    )
    .await;

    let expo_project = TempProject::empty(
        r#"{
  "name": "expo-linked-app",
  "version": "1.0.0",
  "dependencies": {
    "react-native": "0.79.0",
    "expo": "53.0.0"
  },
  "jest": {
    "preset": "jest-expo"
  }
}"#,
    );
    let out = lpm_with_registry(&expo_project, &mock.url())
        .args([
            "--json",
            "install",
            "--linker=linked",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run expo explicit linked install");
    assert!(
        out.status.success(),
        "expo explicit linked install failed:\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = parse_json_output(&out.stdout);
    let warning = report["warning_details"]
        .as_array()
        .expect("warning_details")
        .iter()
        .find(|w| w["code"] == "react_native_jest_transform_ignore_patterns")
        .expect("expo transformIgnorePatterns structured warning must be emitted");
    assert_eq!(warning["framework"], "expo");
    let pattern = warning["transform_ignore_patterns"]
        .as_str()
        .expect("transform_ignore_patterns string");
    assert!(
        pattern.contains("expo(nent)?")
            && pattern.contains("@expo(nent)?/.*")
            && pattern.contains("@expo-google-fonts/.*")
            && pattern.contains("@react-navigation/.*")
            && pattern.contains(".lpm/"),
        "expected Expo Jest transformIgnorePatterns with .lpm/ prefix, got: {pattern}"
    );
}

#[cfg(unix)]
#[test]
fn esm_tool_and_get_builtin_module_reach_lpm_shim_and_preserve_prototype_env() {
    use std::os::unix::fs::PermissionsExt as _;

    let project = TempProject::empty(
        r#"{
  "name": "esm-preload-fixture",
  "version": "1.0.0"
}"#,
    );
    let bin_dir = project.path().join("node_modules/.bin");
    std::fs::create_dir_all(&bin_dir).unwrap();

    let decoy_dir = tempfile::tempdir().unwrap();
    let decoy_marker = project.path().join("decoy-esm-ran");
    let decoy_npm = decoy_dir.path().join("npm");
    std::fs::write(
        &decoy_npm,
        format!(
            "#!/bin/sh\necho DECOY > '{}'\nexit 42\n",
            decoy_marker.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&decoy_npm, std::fs::Permissions::from_mode(0o755)).unwrap();

    let real_npm_dir = tempfile::tempdir().unwrap();
    let real_npm = real_npm_dir.path().join("npm");
    std::fs::write(
        &real_npm,
        "#!/bin/sh\necho \"MARKER=${LPM_TEST_PROTO_MARKER:-MISSING} HOME=${HOME:-MISSING}\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&real_npm, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mjs_path = project.path().join("esm-tool.mjs");
    let mjs_script = format!(
        r#"import path from "node:path";
import {{ spawnSync, execSync }} from "node:child_process";

const sep = path.delimiter;
const decoyDir = {decoy_dir};
const localBin = path.join(process.cwd(), "node_modules", ".bin");
const prependedPath = [localBin, decoyDir, process.env.PATH].join(sep);

// 1. ESM named import spawnSync with Object.create(process.env) prototype-inherited env
//    Using `npm install` (translated to `lpm install`): if preload fails, decoyDir/npm runs and exits 42.
const protoEnv = Object.create(process.env);
protoEnv.PATH = prependedPath;
const esmRes = spawnSync("npm", ["install"], {{ env: protoEnv, encoding: "utf8" }});
if (esmRes.status !== 0) {{
  console.error("ESM spawnSync failed:", esmRes.status, esmRes.stderr);
  process.exit(1);
}}

// 2. execSync with Object.create(process.env) preserving inherited HOME and custom marker
//    while fixEnvObject rewrites PATH to promote the shim dir.
const execOut = execSync("node -e \"console.log(process.env.LPM_TEST_PROTO_MARKER + '|' + (process.env.HOME ? 'HAS_HOME' : 'NO_HOME'))\"", {{
  env: protoEnv,
  encoding: "utf8",
}}).trim();
if (execOut !== "PROTO_OK|HAS_HOME") {{
  console.error("execSync lost prototype-inherited env:", execOut);
  process.exit(1);
}}

// 3. process.getBuiltinModule("node:child_process") when available on this Node runtime
if (typeof process.getBuiltinModule === "function") {{
  const builtinCp = process.getBuiltinModule("node:child_process");
  const builtinRes = builtinCp.spawnSync("npm", ["install"], {{
    env: Object.assign({{}}, process.env, {{ PATH: prependedPath }}),
    encoding: "utf8",
  }});
  if (builtinRes.status !== 0) {{
    console.error("getBuiltinModule spawnSync failed:", builtinRes.status, builtinRes.stderr);
    process.exit(1);
  }}
}}

console.log("ESM_AND_PROTO_OK");
"#,
        decoy_dir = serde_json::to_string(&decoy_dir.path().to_string_lossy()).unwrap(),
    );
    std::fs::write(&mjs_path, mjs_script).unwrap();

    let tool_bin = bin_dir.join("esm-tool");
    std::fs::write(
        &tool_bin,
        format!("#!/bin/sh\nexec node '{}' \"$@\"\n", mjs_path.display()),
    )
    .unwrap();
    std::fs::set_permissions(&tool_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let base_path = std::env::var_os("PATH").unwrap_or_default();
    let test_path = std::env::join_paths(
        std::env::split_paths(&base_path).chain(std::iter::once(real_npm_dir.path().to_path_buf())),
    )
    .unwrap();

    let out = lpm(&project)
        .env("PATH", &test_path)
        .env("LPM_TEST_PROTO_MARKER", "PROTO_OK")
        .args(["exec", "esm-tool"])
        .output()
        .expect("run lpm exec esm-tool");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "esm-tool failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("ESM_AND_PROTO_OK"),
        "expected ESM_AND_PROTO_OK, got:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        !decoy_marker.exists(),
        "decoy npm ahead of shim dir must never execute from ESM or getBuiltinModule"
    );
    assert!(
        stderr.contains("esm-tool ran") && stderr.contains("npm install"),
        "expected nested PM shim report on stderr, got:\n{stderr}"
    );
}

#[tokio::test]
async fn nested_lpm_run_in_isolated_member_does_not_inherit_outer_hidden_node_path() {
    let mock = MockRegistry::start().await;
    mount_npm_pkg(
        &mock,
        "outer-hidden-dep",
        "1.0.0",
        serde_json::json!({}),
        None,
        &[("index.js", b"module.exports = 'leaked-from-outer';\n")],
    )
    .await;
    mount_npm_pkg(
        &mock,
        "outer-direct-dep",
        "1.0.0",
        serde_json::json!({ "outer-hidden-dep": "1.0.0" }),
        None,
        &[(
            "index.js",
            b"module.exports = require('outer-hidden-dep');\n",
        )],
    )
    .await;

    let ws = TempProject::empty(
        r#"{
  "name": "nested-node-path-ws",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "outer-direct-dep": "1.0.0" }
}"#,
    );
    let user_lib_dir = tempfile::tempdir().unwrap();
    let user_pkg_dir = user_lib_dir.path().join("user-custom-pkg");
    std::fs::create_dir_all(&user_pkg_dir).unwrap();
    std::fs::write(
        user_pkg_dir.join("index.js"),
        b"module.exports = 'USER_PKG_OK';\n",
    )
    .unwrap();

    let lpm_bin_js = serde_json::to_string(&lpm(&ws).get_program().to_string_lossy()).unwrap();
    let iso_dir = ws.path().join("packages/isolated-child");
    let iso_dir_js = serde_json::to_string(&iso_dir.to_string_lossy()).unwrap();

    ws.write_file(
        "invoke-nested.cjs",
        &format!(
            r#"const cp = require("child_process");
// Confirm outer script CAN resolve outer-hidden-dep via NODE_PATH:
if (require("outer-hidden-dep") !== "leaked-from-outer") {{
  process.exit(2);
}}
const res = cp.spawnSync({lpm_bin_js}, ["run", "probe"], {{
  cwd: {iso_dir_js},
  stdio: "inherit",
}});
process.exit(res.status ?? 1);
"#
        ),
    );
    ws.write_file(
        "package.json",
        r#"{
  "name": "nested-node-path-ws",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "outer-direct-dep": "1.0.0" },
  "scripts": { "outer": "node invoke-nested.cjs" }
}"#,
    );
    ws.write_file(
        "packages/isolated-child/package.json",
        r#"{
  "name": "isolated-child",
  "version": "1.0.0",
  "lpm": { "linker": "isolated" },
  "scripts": {
    "probe": "node -e \"const u = require('user-custom-pkg'); try { require('outer-hidden-dep'); process.exit(1); } catch (e) { console.log(u + '|' + e.code); }\""
  }
}"#,
    );

    let install_out = lpm_with_registry(&ws, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install workspace");
    assert!(
        install_out.status.success(),
        "workspace install failed:\nstderr: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    let run_out = lpm(&ws)
        .env("NODE_PATH", user_lib_dir.path())
        .args(["run", "outer"])
        .output()
        .expect("run outer script invoking nested isolated lpm run");
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        run_out.status.success(),
        "nested isolated run leaked outer NODE_PATH or lost user NODE_PATH:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("USER_PKG_OK|MODULE_NOT_FOUND"),
        "expected user NODE_PATH preserved and outer hidden dep blocked, got:\nstdout: {stdout}\nstderr: {stderr}"
    );
}

#[test]
fn init_in_subdir_of_git_repo_never_mutates_parent_gitignore() {
    let repo = TempProject::empty(r#"{"name":"parent-repo","private":true}"#);
    std::fs::create_dir_all(repo.path().join(".git")).unwrap();
    // Parent `.gitignore` only has anchored `/.lpm/`, which does NOT cover `apps/web/.lpm/`.
    repo.write_file(".gitignore", "node_modules/\n/.lpm/\n");

    let app_dir = repo.path().join("apps/web");
    std::fs::create_dir_all(&app_dir).unwrap();
    let out = lpm(&repo)
        .current_dir(&app_dir)
        .args(["init", "--npm", "-y", "--name", "web-app"])
        .output()
        .expect("run lpm init in subdir");
    assert!(
        out.status.success(),
        "lpm init in subdir failed:\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        repo.read_file(".gitignore"),
        "node_modules/\n/.lpm/\n",
        "init in a subdir must NEVER mutate parent repo .gitignore"
    );
    assert_eq!(
        std::fs::read_to_string(app_dir.join(".gitignore")).unwrap(),
        ".lpm/\n",
        "init must update local .gitignore when parent only has anchored /.lpm/"
    );
}

#[test]
fn migrate_and_rollback_in_subdir_of_git_repo_only_touches_local_gitignore() {
    let repo = TempProject::empty(r#"{"name":"parent-repo","private":true}"#);
    std::fs::create_dir_all(repo.path().join(".git")).unwrap();
    repo.write_file(".gitignore", "node_modules/\n/.lpm/\n");

    let app_dir = repo.path().join("apps/legacy");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::write(
        app_dir.join("package.json"),
        r#"{"name":"legacy-app","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        app_dir.join("package-lock.json"),
        r#"{"name":"legacy-app","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"legacy-app","version":"1.0.0"}}}"#,
    )
    .unwrap();

    let migrate_out = lpm(&repo)
        .current_dir(&app_dir)
        .args([
            "migrate",
            "--no-install",
            "--no-npmrc",
            "--no-ci",
            "--skip-verify",
        ])
        .output()
        .expect("run lpm migrate in subdir");
    assert!(
        migrate_out.status.success(),
        "migrate in subdir failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&migrate_out.stdout),
        String::from_utf8_lossy(&migrate_out.stderr)
    );
    assert_eq!(
        repo.read_file(".gitignore"),
        "node_modules/\n/.lpm/\n",
        "migrate in a subdir must NEVER mutate parent repo .gitignore"
    );
    assert_eq!(
        std::fs::read_to_string(app_dir.join(".gitignore")).unwrap(),
        ".lpm/\n",
        "migrate must create local .gitignore when parent only has anchored /.lpm/"
    );

    let rollback_out = lpm(&repo)
        .current_dir(&app_dir)
        .args(["migrate", "--rollback"])
        .output()
        .expect("run lpm migrate --rollback in subdir");
    assert!(
        rollback_out.status.success(),
        "migrate --rollback failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&rollback_out.stdout),
        String::from_utf8_lossy(&rollback_out.stderr)
    );
    assert!(
        !app_dir.join(".gitignore").exists(),
        "migrate --rollback must remove the local .gitignore that migrate created"
    );
    assert_eq!(
        repo.read_file(".gitignore"),
        "node_modules/\n/.lpm/\n",
        "parent repo .gitignore must remain untouched after rollback"
    );
}

#[tokio::test]
async fn nested_lpm_run_via_linked_member_bin_wrapper_does_not_leak_outer_hidden_node_path() {
    let mock = MockRegistry::start().await;
    mount_npm_pkg(
        &mock,
        "wrapper-hidden-dep",
        "1.0.0",
        serde_json::json!({}),
        None,
        &[("index.js", b"module.exports = 'leaked-via-wrapper';\n")],
    )
    .await;
    mount_npm_pkg(
        &mock,
        "wrapper-launcher",
        "1.0.0",
        serde_json::json!({ "wrapper-hidden-dep": "1.0.0" }),
        Some(serde_json::json!({ "wrapper-launcher": "bin/launch.js" })),
        &[(
            "bin/launch.js",
            b"#!/usr/bin/env node\n\
const cp = require('child_process');\n\
// Confirm wrapper NODE_PATH resolves wrapper-hidden-dep in the linked member:\n\
if (require('wrapper-hidden-dep') !== 'leaked-via-wrapper') process.exit(2);\n\
const res = cp.spawnSync(process.env.LPM_TEST_BIN, ['run', 'probe'], {\n\
  cwd: process.env.LPM_TEST_ISO_DIR,\n\
  stdio: 'inherit',\n\
});\n\
process.exit(res.status ?? 1);\n",
        )],
    )
    .await;

    let ws = TempProject::empty(
        r#"{
  "name": "wrapper-nested-isolation-ws",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    let user_lib = tempfile::tempdir().unwrap();
    let user_pkg = user_lib.path().join("wrapper-user-pkg");
    std::fs::create_dir_all(&user_pkg).unwrap();
    std::fs::write(user_pkg.join("index.js"), b"module.exports = 'USER_OK';\n").unwrap();

    ws.write_file(
        "packages/linked-app/package.json",
        r#"{
  "name": "linked-app",
  "version": "1.0.0",
  "dependencies": { "wrapper-launcher": "1.0.0" },
  "scripts": { "launch": "wrapper-launcher" }
}"#,
    );
    ws.write_file(
        "packages/isolated-app/package.json",
        r#"{
  "name": "isolated-app",
  "version": "1.0.0",
  "lpm": { "linker": "isolated" },
  "scripts": {
    "probe": "node -e \"const u = require('wrapper-user-pkg'); try { require('wrapper-hidden-dep'); process.exit(1); } catch (e) { console.log(u + '|' + e.code); }\""
  }
}"#,
    );

    let install_out = lpm_with_registry(&ws, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install workspace with bin wrapper");
    assert!(
        install_out.status.success(),
        "workspace install failed:\nstderr: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    let lpm_exe = lpm(&ws).get_program().to_os_string();
    let iso_dir = ws.path().join("packages/isolated-app");
    let run_out = lpm(&ws)
        .current_dir(ws.path().join("packages/linked-app"))
        .env("NODE_PATH", user_lib.path())
        .env("LPM_TEST_BIN", &lpm_exe)
        .env("LPM_TEST_ISO_DIR", &iso_dir)
        .args(["run", "launch"])
        .output()
        .expect("run linked member bin wrapper invoking nested isolated lpm run");
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        run_out.status.success(),
        "nested isolated run via .bin wrapper leaked outer hidden NODE_PATH:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("USER_OK|MODULE_NOT_FOUND"),
        "expected user NODE_PATH kept and outer wrapper hidden dep blocked, got:\nstdout: {stdout}\nstderr: {stderr}"
    );
}

#[tokio::test]
async fn subdir_local_gitignore_from_init_satisfies_install_and_doctor_and_anchored_root_does_not()
{
    let mock = MockRegistry::start().await;
    mount_npm_pkg(
        &mock,
        "tiny-lib",
        "1.0.0",
        serde_json::json!({}),
        None,
        &[("index.js", b"module.exports = 1;\n")],
    )
    .await;

    let repo = TempProject::empty(r#"{"name":"mono-root","private":true}"#);
    std::fs::create_dir_all(repo.path().join(".git")).unwrap();
    // Anchored `/.lpm/` at repo root covers `repo/.lpm/` ONLY, NOT `repo/apps/*/.lpm/`.
    repo.write_file(".gitignore", "node_modules/\n/.lpm/\n");

    // 1. Subdir WITHOUT local `.gitignore`: anchored `/.lpm/` at root does NOT cover it.
    let uncovered = repo.path().join("apps/uncovered");
    std::fs::create_dir_all(&uncovered).unwrap();
    std::fs::write(
        uncovered.join("package.json"),
        r#"{"name":"uncovered","version":"1.0.0","dependencies":{"tiny-lib":"1.0.0"}}"#,
    )
    .unwrap();
    let doctor_warn = lpm(&repo)
        .current_dir(&uncovered)
        .args(["--json", "doctor"])
        .output()
        .expect("doctor in uncovered subdir");
    let doctor_warn_json = parse_json_output(&doctor_warn.stdout);
    let warn_check = doctor_warn_json["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["code"] == "root_gitignore_missing_lpm")
        .expect("doctor must warn when repo root only has anchored /.lpm/");
    assert_eq!(warn_check["severity"], "warn");

    let install_warn = lpm_with_registry(&repo, &mock.url())
        .current_dir(&uncovered)
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install in uncovered subdir");
    let install_warn_stderr = String::from_utf8_lossy(&install_warn.stderr);
    assert!(
        install_warn.status.success(),
        "install failed:\n{install_warn_stderr}"
    );
    assert!(
        install_warn_stderr.contains(".gitignore does not ignore .lpm/"),
        "expected install notice when repo root only has anchored /.lpm/, got:\n{install_warn_stderr}"
    );

    // 2. Subdir initialized with `lpm init -y` writes local `.gitignore` with `.lpm/`.
    //    Subsequent `lpm doctor` and `lpm install` must consider `.lpm/` covered (no spurious warning).
    let covered = repo.path().join("apps/covered");
    std::fs::create_dir_all(&covered).unwrap();
    let init_out = lpm(&repo)
        .current_dir(&covered)
        .args(["init", "--npm", "-y", "--name", "covered-app"])
        .output()
        .expect("init in subdir");
    assert!(
        init_out.status.success(),
        "init failed:\n{}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    std::fs::write(
        covered.join("package.json"),
        r#"{"name":"covered-app","version":"1.0.0","dependencies":{"tiny-lib":"1.0.0"}}"#,
    )
    .unwrap();

    let doctor_pass = lpm(&repo)
        .current_dir(&covered)
        .args(["--json", "doctor"])
        .output()
        .expect("doctor in covered subdir");
    let doctor_pass_json = parse_json_output(&doctor_pass.stdout);
    let pass_check = doctor_pass_json["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["code"] == "root_gitignore_ignores_lpm")
        .expect("doctor must pass when subdir .gitignore covers .lpm/");
    assert_eq!(pass_check["severity"], "pass");

    let install_quiet = lpm_with_registry(&repo, &mock.url())
        .current_dir(&covered)
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install in covered subdir");
    let install_quiet_stderr = String::from_utf8_lossy(&install_quiet.stderr);
    assert!(
        install_quiet.status.success(),
        "install failed:\n{install_quiet_stderr}"
    );
    assert!(
        !install_quiet_stderr.contains(".gitignore does not ignore .lpm/"),
        "install must NOT emit spurious .gitignore warning when local .gitignore covers .lpm/:\n{install_quiet_stderr}"
    );
}

#[tokio::test]
async fn nested_lpm_run_through_lpm_dev_service_does_not_leak_outer_hidden_node_path() {
    let mock = MockRegistry::start().await;
    mount_npm_pkg(
        &mock,
        "dev-outer-hidden",
        "1.0.0",
        serde_json::json!({}),
        None,
        &[("index.js", b"module.exports = 'leaked-through-dev';\n")],
    )
    .await;
    mount_npm_pkg(
        &mock,
        "dev-outer-direct",
        "1.0.0",
        serde_json::json!({ "dev-outer-hidden": "1.0.0" }),
        None,
        &[(
            "index.js",
            b"module.exports = require('dev-outer-hidden');\n",
        )],
    )
    .await;

    let ws = TempProject::empty(
        r#"{
  "name": "dev-3level-ws",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "dev-outer-direct": "1.0.0" },
  "scripts": { "outer": "node run-dev-bridge.cjs" }
}"#,
    );
    let user_lib = tempfile::tempdir().unwrap();
    let user_pkg = user_lib.path().join("dev-user-pkg");
    std::fs::create_dir_all(&user_pkg).unwrap();
    std::fs::write(user_pkg.join("index.js"), b"module.exports = 'USER_OK';\n").unwrap();

    let lpm_exe = lpm(&ws).get_program().to_os_string();
    let iso_dir = ws.path().join("packages/isolated-svc");
    let result_file = ws.path().join("dev-probe-result.txt");

    // Level 2 (`lpm dev` service): runs via orchestrator `strip_inherited_env_hooks`,
    // then spawns Level 3 (`lpm run probe`) inside the isolated member.
    ws.write_file(
        "service-worker.cjs",
        r#"const cp = require("child_process");
const fs = require("fs");
const res = cp.spawnSync(process.env.LPM_TEST_BIN, ["run", "probe"], {
  cwd: process.env.LPM_TEST_ISO_DIR,
  encoding: "utf8",
});
const tmpFile = `${process.env.LPM_TEST_RESULT_FILE}.tmp`;
fs.writeFileSync(
  tmpFile,
  JSON.stringify({ status: res.status, stdout: res.stdout, stderr: res.stderr })
);
fs.renameSync(tmpFile, process.env.LPM_TEST_RESULT_FILE);
process.exit(res.status ?? 1);
"#,
    );
    ws.write_file(
        "lpm.json",
        r#"{
  "services": {
    "probe-svc": {
      "command": "node service-worker.cjs"
    }
  }
}"#,
    );
    // Level 1 (`lpm run outer` in linked workspace): spawns `lpm dev` and waits
    // for the service to write the probe result file, then cleanly stops `lpm dev`.
    ws.write_file(
        "run-dev-bridge.cjs",
        r#"const cp = require("child_process");
const fs = require("fs");
// Confirm Level 1 linked script CAN see dev-outer-hidden on NODE_PATH:
if (require("dev-outer-hidden") !== "leaked-through-dev") process.exit(2);
const child = cp.spawn(
  process.env.LPM_TEST_BIN,
  ["dev", "--no-install", "--no-verify-deps", "--no-dashboard", "--no-open", "probe-svc"],
  {
    cwd: process.cwd(),
    stdio: "inherit",
  }
);
const resultFile = process.env.LPM_TEST_RESULT_FILE;
const deadline = Date.now() + 20000;
const timer = setInterval(() => {
  if (fs.existsSync(resultFile)) {
    clearInterval(timer);
    child.kill("SIGTERM");
    setTimeout(() => process.exit(0), 150);
  } else if (Date.now() > deadline) {
    clearInterval(timer);
    child.kill("SIGKILL");
    process.exit(3);
  }
}, 50);
child.on("exit", (code) => {
  clearInterval(timer);
  process.exit(fs.existsSync(resultFile) ? 0 : (code || 4));
});
"#,
    );
    ws.write_file(
        "packages/isolated-svc/package.json",
        r#"{
  "name": "isolated-svc",
  "version": "1.0.0",
  "lpm": { "linker": "isolated" },
  "scripts": {
    "probe": "node -e \"const u = require('dev-user-pkg'); try { require('dev-outer-hidden'); process.exit(1); } catch (e) { console.log(u + '|' + e.code); }\""
  }
}"#,
    );

    let install_out = lpm_with_registry(&ws, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install 3-level workspace");
    assert!(
        install_out.status.success(),
        "workspace install failed:\nstderr: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    let run_out = lpm(&ws)
        .env("NODE_PATH", user_lib.path())
        .env("LPM_TEST_BIN", &lpm_exe)
        .env("LPM_TEST_ISO_DIR", &iso_dir)
        .env("LPM_TEST_RESULT_FILE", &result_file)
        .args(["run", "outer"])
        .output()
        .expect("run 3-level outer -> dev service -> isolated probe");
    assert!(
        run_out.status.success(),
        "3-level run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    let raw = std::fs::read_to_string(&result_file).expect("probe result file must exist");
    let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON probe result");
    assert_eq!(
        parsed["status"], 0,
        "isolated probe inside lpm dev service failed: {raw}"
    );
    assert!(
        parsed["stdout"]
            .as_str()
            .unwrap_or_default()
            .contains("USER_OK|MODULE_NOT_FOUND"),
        "expected user NODE_PATH kept and outer hidden dep blocked across lpm dev service: {raw}"
    );
}
