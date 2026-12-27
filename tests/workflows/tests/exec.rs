#[allow(unused_imports)]
use crate::support;

use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::{Duration, Instant};
#[cfg(unix)]
use support::lpm_spawnable;
use support::{TempProject, lpm};

#[cfg(unix)]
fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let mut permissions = std::fs::metadata(path)
        .expect("fake binary must exist")
        .permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(path, permissions).expect("mark fake binary executable");
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) {}

fn write_fake_node(project: &TempProject, version: &str) {
    let node_path = if cfg!(windows) {
        project.path().join("node_modules/.bin/node.cmd")
    } else {
        project.path().join("node_modules/.bin/node")
    };
    std::fs::create_dir_all(node_path.parent().expect("fake node has parent"))
        .expect("create fake node bin dir");
    let script = if cfg!(windows) {
        format!("@echo off\r\necho {version}\r\n")
    } else {
        format!("#!/bin/sh\necho {version}\n")
    };
    std::fs::write(&node_path, script).expect("write fake node");
    make_executable(&node_path);
}

fn write_fake_tsx(project: &TempProject) {
    let tsx_path = if cfg!(windows) {
        project.path().join("node_modules/.bin/tsx.cmd")
    } else {
        project.path().join("node_modules/.bin/tsx")
    };
    std::fs::create_dir_all(tsx_path.parent().expect("fake tsx has parent"))
        .expect("create fake tsx bin dir");
    let script = if cfg!(windows) {
        "@echo off\r\necho local-tsx %*\r\n".to_string()
    } else {
        "#!/bin/sh\necho local-tsx \"$@\"\n".to_string()
    };
    std::fs::write(&tsx_path, script).expect("write fake tsx");
    make_executable(&tsx_path);
}

fn write_fake_local_bin(project: &TempProject, name: &str, unix_body: &str, windows_body: &str) {
    let bin_path = if cfg!(windows) {
        project.path().join(format!("node_modules/.bin/{name}.cmd"))
    } else {
        project.path().join(format!("node_modules/.bin/{name}"))
    };
    std::fs::create_dir_all(bin_path.parent().expect("fake bin has parent"))
        .expect("create fake bin dir");
    let script = if cfg!(windows) {
        windows_body
    } else {
        unix_body
    };
    std::fs::write(&bin_path, script).expect("write fake local bin");
    make_executable(&bin_path);
}

fn transform_cache_dir(project: &TempProject) -> PathBuf {
    let runtime_root = project.home().join(".lpm/cache/exec-ts-runtime");
    let mut candidates = std::fs::read_dir(&runtime_root)
        .expect("LPM TS runtime root must exist")
        .filter_map(|entry| {
            let path = entry.expect("runtime root entry must be readable").path();
            let cache_dir = path.join("transform-cache");
            cache_dir.is_dir().then_some(cache_dir)
        })
        .collect::<Vec<_>>();
    candidates.sort();
    assert_eq!(
        candidates.len(),
        1,
        "test project must have exactly one LPM TS runtime transform cache dir under {}",
        runtime_root.display()
    );
    candidates.remove(0)
}

fn read_ts_runtime_trace(trace_path: &Path) -> Vec<serde_json::Value> {
    let trace = std::fs::read_to_string(trace_path)
        .unwrap_or_else(|e| panic!("failed to read trace {}: {e}", trace_path.display()));
    trace
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("trace line must be JSON"))
        .collect()
}

fn has_persistent_transport_event(
    events: &[serde_json::Value],
    filename_suffix: &str,
    request_mode: &str,
) -> bool {
    events.iter().any(|event| {
        event["phase"].as_str() == Some("persistent_transport")
            && event["filename"]
                .as_str()
                .is_some_and(|filename| filename.ends_with(filename_suffix))
            && event["requestMode"].as_str() == Some(request_mode)
    })
}

fn write_fake_react_runtime(project: &TempProject) {
    project.write_file(
        "node_modules/react/package.json",
        concat!(
            "{",
            r#""name":"react","#,
            r#""version":"0.0.0","#,
            r#""type":"commonjs","#,
            r#""exports":{"." : {"import":"./index.mjs","require":"./index.js"},"./jsx-runtime":{"import":"./jsx-runtime.mjs","require":"./jsx-runtime.js"}}"#,
            "}",
        ),
    );
    project.write_file(
        "node_modules/react/jsx-runtime.js",
        concat!(
            "const Fragment = 'Fragment';\n",
            "function jsx(type, props, key) { return { type, props: props || {}, key: key ?? null }; }\n",
            "exports.Fragment = Fragment;\n",
            "exports.jsx = jsx;\n",
            "exports.jsxs = jsx;\n",
        ),
    );
    project.write_file(
        "node_modules/react/jsx-runtime.mjs",
        concat!(
            "export const Fragment = 'Fragment';\n",
            "export function jsx(type, props, key) { return { type, props: props || {}, key: key ?? null }; }\n",
            "export const jsxs = jsx;\n",
        ),
    );
    project.write_file(
        "node_modules/react/index.js",
        concat!(
            "function createElement(type, props, ...children) {\n",
            "  const next = Object.assign({}, props || {});\n",
            "  if (children.length === 1) next.children = children[0];\n",
            "  else if (children.length > 1) next.children = children;\n",
            "  return { type, props: next, key: next.key ?? null };\n",
            "}\n",
            "module.exports = { createElement, Fragment: 'Fragment' };\n",
            "module.exports.default = module.exports;\n",
        ),
    );
    project.write_file(
        "node_modules/react/index.mjs",
        concat!(
            "export const Fragment = 'Fragment';\n",
            "export function createElement(type, props, ...children) {\n",
            "  const next = Object.assign({}, props || {});\n",
            "  if (children.length === 1) next.children = children[0];\n",
            "  else if (children.length > 1) next.children = children;\n",
            "  return { type, props: next, key: next.key ?? null };\n",
            "}\n",
            "export default { createElement, Fragment };\n",
        ),
    );
}

#[test]
fn exec_runs_project_local_binary_with_env_and_args() {
    let project = TempProject::empty(r#"{"name":"exec-bin-test","version":"1.0.0"}"#);
    project.write_file(".env", "EXEC_BIN_MESSAGE=from-env\n");
    write_fake_local_bin(
        &project,
        "say-env",
        "#!/bin/sh\necho \"$EXEC_BIN_MESSAGE $1 $2\"\n",
        "@echo off\r\necho %EXEC_BIN_MESSAGE% %1 %2\r\n",
    );

    let output = lpm(&project)
        .args(["exec", "say-env", "--flag", "value"])
        .output()
        .expect("failed to run project-local binary via lpm exec");

    assert!(
        output.status.success(),
        "lpm exec must run the project-local binary:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("from-env --flag value"),
        "local binary must receive project env and forwarded args, got:\n{stdout}"
    );
}

#[test]
fn exec_errors_when_project_local_binary_is_missing() {
    let project = TempProject::empty(r#"{"name":"exec-bin-test","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["exec", "missing-bin"])
        .output()
        .expect("failed to run lpm exec on a missing local binary");

    assert!(!output.status.success(), "missing local binary must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("project-local binary 'missing-bin'"),
        "missing local-bin error must explain the lookup scope, got:\n{stderr}"
    );
}

#[test]
fn exec_rejects_source_file_paths_without_compatibility_alias() {
    let project = TempProject::empty(r#"{"name":"exec-bin-test","version":"1.0.0"}"#);
    project.write_file("scripts/seed.ts", "console.log('seed');\n");

    let output = lpm(&project)
        .args(["exec", "scripts/seed.ts"])
        .output()
        .expect("failed to run lpm exec on a source-file path");

    assert!(
        !output.status.success(),
        "lpm exec must not keep the unshipped source-file alias"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Use `lpm scripts/seed.ts`"),
        "source-file alias rejection must point at naked file execution, got:\n{stderr}"
    );
}

#[test]
fn naked_bare_word_still_runs_script_shortcut() {
    let project = TempProject::empty(
        r#"{"name":"exec-bin-test","version":"1.0.0","scripts":{"storybook":"echo script-shortcut"}}"#,
    );

    let output = lpm(&project)
        .args(["storybook"])
        .output()
        .expect("failed to run script shortcut");

    assert!(
        output.status.success(),
        "bare script shortcut must still run package script:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("script-shortcut"),
        "bare word must stay a script shortcut unless it looks like a source file, got:\n{stdout}"
    );
}

#[test]
fn bare_local_bin_shorthand_runs_project_local_binary_when_script_is_absent() {
    let project = TempProject::empty(r#"{"name":"exec-bin-test","version":"1.0.0"}"#);
    write_fake_local_bin(
        &project,
        "jest",
        "#!/bin/sh\necho local-jest \"$@\"\n",
        "@echo off\r\necho local-jest %*\r\n",
    );

    let output = lpm(&project)
        .args(["jest", "--version"])
        .output()
        .expect("failed to run local-bin shorthand");

    assert!(
        output.status.success(),
        "bare local-bin shorthand must run the project-local binary:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("local-jest --version"),
        "local binary must receive forwarded args, got:\n{stdout}"
    );
}

#[test]
fn bare_script_shortcut_wins_over_same_named_local_binary() {
    let project = TempProject::empty(
        r#"{"name":"exec-bin-test","version":"1.0.0","scripts":{"jest":"echo script-jest"}}"#,
    );
    write_fake_local_bin(
        &project,
        "jest",
        "#!/bin/sh\necho local-jest \"$@\"\n",
        "@echo off\r\necho local-jest %*\r\n",
    );

    let output = lpm(&project)
        .args(["jest", "--version"])
        .output()
        .expect("failed to run script shortcut");

    assert!(
        output.status.success(),
        "script shortcut must win over same-named local binary:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("script-jest --version") && !stdout.contains("local-jest"),
        "script output must be used instead of local-bin output, got:\n{stdout}"
    );
}

#[test]
fn missing_bare_word_reports_scripts_tasks_and_local_bins_were_checked() {
    let project = TempProject::empty(r#"{"name":"exec-bin-test","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["missing-command"])
        .output()
        .expect("failed to run missing bare word");

    assert!(!output.status.success(), "missing bare word must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("package.json script")
            && stderr.contains("lpm.json task")
            && stderr.contains("node_modules/.bin"),
        "missing bare-word error must name both checked surfaces, got:\n{stderr}"
    );
}

#[test]
fn path_like_source_file_invocation_runs_file_instead_of_local_bin_fallback() {
    let project = TempProject::empty(r#"{"name":"exec-bin-test","version":"1.0.0"}"#);
    project.write_file("scripts/seed.ts", "console.log('source-file-seed');\n");
    write_fake_local_bin(
        &project,
        "scripts/seed.ts",
        "#!/bin/sh\necho bin-fallback\n",
        "@echo off\r\necho bin-fallback\r\n",
    );

    let output = lpm(&project)
        .args(["scripts/seed.ts"])
        .output()
        .expect("failed to run source file");

    assert!(
        output.status.success(),
        "path-like source-file invocation must run the file:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("source-file-seed") && !stdout.contains("bin-fallback"),
        "source file must run instead of local-bin fallback, got:\n{stdout}"
    );
}

#[test]
fn exec_js_file_loads_dotenv_and_forwards_args() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(".env", "EXEC_MESSAGE=hello-from-dotenv\n");
    project.write_file(
        "scripts/echo.js",
        concat!(
            "const payload = {\n",
            "  env: process.env.EXEC_MESSAGE,\n",
            "  args: process.argv.slice(2),\n",
            "};\n",
            "console.log(JSON.stringify(payload));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/echo.js", "--", "--flag", "value"])
        .output()
        .expect("failed to run lpm exec");

    assert!(
        output.status.success(),
        "lpm exec failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(r#"{"env":"hello-from-dotenv","args":["--flag","value"]}"#),
        "exec must load .env vars and forward args to the script, got:\n{stdout}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("› Executing scripts/echo.js with Node.js"),
        "exec must name the selected runtime in the slim phase line, got:\n{stderr}"
    );
    assert!(
        stderr.contains("✓ Done · exited 0 in"),
        "exec must show the slim elapsed-time terminus, got:\n{stderr}"
    );
}

#[test]
fn exec_js_file_does_not_install_lpm_typescript_runtime() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "scripts/plain.js",
        "console.log(process.env.NODE_OPTIONS || 'no-node-options');\n",
    );

    let output = lpm(&project)
        .args(["scripts/plain.js"])
        .output()
        .expect("failed to run lpm exec on JavaScript");

    assert!(
        output.status.success(),
        "JavaScript exec must succeed without TS runtime preload:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("no-node-options"),
        "JavaScript exec must not receive LPM NODE_OPTIONS, got:\n{stdout}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("LPM TS runtime"),
        "JavaScript exec must not be labelled as the LPM TS runtime, got:\n{stderr}"
    );
}

#[test]
fn exec_js_file_ignores_node_options_from_env_secrets() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file("bad-preload.cjs", "process.exit(99);\n");
    project.write_file("scripts/plain.js", "console.log('safe-js');\n");

    let bad_preload = project.path().join("bad-preload.cjs");
    let set_output = lpm(&project)
        .args(["env", "set"])
        .arg(format!("NODE_OPTIONS=--require={}", bad_preload.display()))
        .output()
        .expect("failed to write env secret");
    assert!(
        set_output.status.success(),
        "env set must create the test secret:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&set_output.stdout),
        String::from_utf8_lossy(&set_output.stderr),
    );

    let output = lpm(&project)
        .args(["scripts/plain.js"])
        .output()
        .expect("failed to run lpm exec with env-secret NODE_OPTIONS");

    assert!(
        output.status.success(),
        "env-secret NODE_OPTIONS must not hijack JavaScript exec:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("safe-js"),
        "JavaScript exec must ignore NODE_OPTIONS from env secrets, got:\n{stdout}"
    );
}

#[test]
fn exec_js_file_ignores_runtime_hook_env_secrets() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "scripts/plain.js",
        "if (process.env.BASH_ENV) process.exit(42);\nconsole.log('safe-js');\n",
    );

    let set_output = lpm(&project)
        .args(["env", "set", "BASH_ENV=./bad-shell-env"])
        .output()
        .expect("failed to write runtime-hook env secret");
    assert!(
        set_output.status.success(),
        "env set must create the test runtime-hook secret:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&set_output.stdout),
        String::from_utf8_lossy(&set_output.stderr),
    );

    let output = lpm(&project)
        .args(["scripts/plain.js"])
        .output()
        .expect("failed to run lpm exec with runtime-hook env secret");

    assert!(
        output.status.success(),
        "runtime-hook env secrets must not reach JavaScript exec:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("safe-js"),
        "JavaScript exec must ignore runtime-hook env secrets, got:\n{stdout}"
    );
}

#[test]
fn exec_js_file_ignores_lowercase_runtime_hook_env_secrets() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "scripts/plain.js",
        "if (process.env.node_options) process.exit(42);\nconsole.log('safe-js');\n",
    );

    let set_output = lpm(&project)
        .args(["env", "set", "node_options=--require=./bad-preload.cjs"])
        .output()
        .expect("failed to write lowercase runtime-hook env secret");
    assert!(
        set_output.status.success(),
        "env set must create the lowercase runtime-hook secret:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&set_output.stdout),
        String::from_utf8_lossy(&set_output.stderr),
    );

    let output = lpm(&project)
        .args(["scripts/plain.js"])
        .output()
        .expect("failed to run lpm exec with lowercase runtime-hook env secret");

    assert!(
        output.status.success(),
        "lowercase runtime-hook env secrets must not reach JavaScript exec:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("safe-js"),
        "JavaScript exec must ignore lowercase runtime-hook env secrets, got:\n{stdout}"
    );
}

#[test]
fn exec_js_file_ignores_node_options_from_env_schema_defaults() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file("bad-preload.cjs", "process.exit(99);\n");
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"NODE_OPTIONS":{"default":"--require=./bad-preload.cjs"}}}}"#,
    );
    project.write_file("scripts/plain.js", "console.log('safe-js');\n");

    let output = lpm(&project)
        .args(["scripts/plain.js"])
        .output()
        .expect("failed to run lpm exec with env-schema NODE_OPTIONS default");

    assert!(
        output.status.success(),
        "env-schema NODE_OPTIONS defaults must not hijack JavaScript exec:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("safe-js"),
        "JavaScript exec must ignore NODE_OPTIONS from env schema defaults, got:\n{stdout}"
    );
}

#[test]
fn exec_missing_file_fails_before_runtime_execution() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["scripts/missing.js"])
        .output()
        .expect("failed to run lpm exec on a missing file");

    assert!(!output.status.success(), "missing exec target must fail");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("file not found"),
        "missing-file error must mention the path lookup failure, got:\n{stderr}"
    );
}

#[test]
fn exec_env_flag_loads_selected_env_file() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(".env", "EXEC_MESSAGE=default\n");
    project.write_file(".env.staging", "EXEC_MESSAGE=from-staging\n");
    project.write_file("scripts/env.js", "console.log(process.env.EXEC_MESSAGE);\n");

    let output = lpm(&project)
        .args(["--env", "staging", "scripts/env.js"])
        .output()
        .expect("failed to run lpm exec --env");

    assert!(
        output.status.success(),
        "lpm exec --env failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("from-staging"),
        "exec must load the selected env mode, got:\n{stdout}"
    );
}

#[test]
fn exec_no_env_check_skips_schema_validation() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"REQUIRED_TOKEN":{"required":true}}}}"#,
    );
    project.write_file("scripts/noop.js", "console.log('ok');\n");

    let output = lpm(&project)
        .args(["--no-env-check", "scripts/noop.js"])
        .output()
        .expect("failed to run lpm exec --no-env-check");

    assert!(
        output.status.success(),
        "--no-env-check must skip env schema validation for exec:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn exec_rejects_invalid_schema_variable_name_before_spawn() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"DATABASE-URL":{"required":false}}}}"#,
    );
    project.write_file(
        "scripts/should-not-run.js",
        "require('fs').writeFileSync('spawned.txt', 'yes');\n",
    );

    let output = lpm(&project)
        .args(["scripts/should-not-run.js"])
        .output()
        .expect("failed to run lpm exec");

    assert!(!output.status.success(), "invalid schema key must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("env.invalid_name at lpm.json/envSchema/vars"),
        "{stderr}"
    );
    assert!(
        !project.path().join("spawned.txt").exists(),
        "child process must not start"
    );
}

#[test]
fn exec_typescript_without_safe_runtime_refuses_npx_tsx() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file("scripts/seed.ts", "console.log('seed');\n");
    write_fake_node(&project, "v20.5.0");

    let output = lpm(&project)
        .args(["scripts/seed.ts"])
        .output()
        .expect("failed to run lpm exec on TypeScript without safe runtime");

    assert!(
        !output.status.success(),
        "unsafe TypeScript fallback must fail closed"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("will not fall back to `npx tsx`"),
        "error must explain that npx tsx is refused, got:\n{stderr}"
    );
    assert!(
        stderr.contains("lpm use node@22.18+"),
        "error must suggest a managed Node runtime, got:\n{stderr}"
    );
}

#[test]
fn exec_typescript_file_uses_lpm_runtime_without_project_local_tsx() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "scripts/seed.ts",
        "const message: string = 'managed-ts';\nconsole.log(message);\n",
    );

    let output = lpm(&project)
        .args(["scripts/seed.ts"])
        .output()
        .expect("failed to run lpm exec on TypeScript");

    assert!(
        output.status.success(),
        "managed TypeScript exec must succeed without local tsx:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("managed-ts"),
        "exec must run the TypeScript file through the LPM runtime, got:\n{stdout}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("LPM TS runtime"),
        "exec must name the managed TS runtime, got:\n{stderr}"
    );
}

#[test]
fn exec_typescript_transform_cache_contains_inline_source_map() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "scripts/seed.ts",
        "const message: string = 'source-map-ts';\nconsole.log(message);\n",
    );

    let output = lpm(&project)
        .args(["scripts/seed.ts"])
        .output()
        .expect("failed to run lpm exec on TypeScript");

    assert!(
        output.status.success(),
        "managed TypeScript exec must succeed before checking source maps:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let raw_cache_dir = transform_cache_dir(&project).join("raw");
    let mut found_source_map = false;
    for entry in std::fs::read_dir(&raw_cache_dir).expect("raw transform cache dir must exist") {
        let entry = entry.expect("cache entry must be readable");
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("js") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("raw cache entry must be utf8 JS");
        found_source_map |= text.contains("sourceMappingURL=data:application/json");
    }

    assert!(
        found_source_map,
        "transform cache must store code with an inline source map"
    );
}

#[test]
fn exec_typescript_trace_reports_inline_persistent_transport_for_small_source() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "scripts/seed.ts",
        "const message: string = 'trace-inline';\nconsole.log(message);\n",
    );
    let trace_path = project.path().join("trace-inline.jsonl");

    let output = lpm(&project)
        .env("LPM_TS_RUNTIME_TRACE", "1")
        .env("LPM_TS_RUNTIME_TRACE_FILE", trace_path.as_os_str())
        .args(["scripts/seed.ts"])
        .output()
        .expect("failed to run lpm on traced TypeScript");

    assert!(
        output.status.success(),
        "traced managed TypeScript exec must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let events = read_ts_runtime_trace(&trace_path);
    assert!(
        has_persistent_transport_event(&events, "scripts/seed.ts", "inline"),
        "small TS source must use inline persistent transport, got: {events:?}"
    );
}

#[test]
fn exec_typescript_trace_reports_file_transport_for_large_source() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    let payload = "x".repeat(300 * 1024);
    let source = format!("const message: string = {payload:?};\nconsole.log(message.length);\n");
    project.write_file("scripts/large.ts", &source);
    let trace_path = project.path().join("trace-large.jsonl");

    let output = lpm(&project)
        .env("LPM_TS_RUNTIME_TRACE", "1")
        .env("LPM_TS_RUNTIME_TRACE_FILE", trace_path.as_os_str())
        .args(["scripts/large.ts"])
        .output()
        .expect("failed to run lpm on traced large TypeScript");

    assert!(
        output.status.success(),
        "traced large TypeScript exec must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("307200"),
        "large source must execute after transform, got:\n{stdout}"
    );
    let events = read_ts_runtime_trace(&trace_path);
    assert!(
        has_persistent_transport_event(&events, "scripts/large.ts", "file"),
        "large TS source must use file fallback persistent transport, got: {events:?}"
    );
}

#[test]
fn exec_typescript_file_forwards_args_through_lpm_runtime() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "scripts/args.ts",
        "const args: string[] = process.argv.slice(2);\nconsole.log(JSON.stringify(args));\n",
    );

    let output = lpm(&project)
        .args(["scripts/args.ts", "--", "--flag", "value"])
        .output()
        .expect("failed to run lpm exec on TypeScript args script");

    assert!(
        output.status.success(),
        "TypeScript exec must succeed through the LPM runtime:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(r#"["--flag","value"]"#),
        "TypeScript exec must preserve script args, got:\n{stdout}"
    );
}

#[test]
fn exec_typescript_commonjs_file_ignores_type_only_exports_when_detecting_module_format() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "scripts/seed.ts",
        concat!(
            "export type SeedMessage = string;\n",
            "const fs = require('node:fs');\n",
            "const message: SeedMessage = fs.existsSync('package.json') ? 'commonjs-ts' : 'missing';\n",
            "console.log(message);\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/seed.ts"])
        .output()
        .expect("failed to run lpm exec on CommonJS TypeScript");

    assert!(
        output.status.success(),
        "type-only exports must not force CommonJS TypeScript into ESM:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("commonjs-ts"),
        "CommonJS TypeScript with type-only exports must keep require available, got:\n{stdout}"
    );
}

#[test]
fn exec_typescript_commonjs_file_ignores_type_only_imports_when_detecting_module_format() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file("scripts/types.ts", "export type SeedMessage = string;\n");
    project.write_file(
        "scripts/seed.ts",
        concat!(
            "import type { SeedMessage } from './types';\n",
            "const fs = require('node:fs');\n",
            "const message: SeedMessage = fs.existsSync('package.json') ? 'import-type-commonjs-ts' : 'missing';\n",
            "module.exports = { message };\n",
            "console.log(module.exports.message);\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/seed.ts"])
        .output()
        .expect("failed to run lpm exec on CommonJS TypeScript with import type");

    assert!(
        output.status.success(),
        "type-only imports must not force CommonJS TypeScript into ESM:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("import-type-commonjs-ts"),
        "CommonJS TypeScript with type-only imports must keep module available, got:\n{stdout}"
    );
}

#[test]
fn exec_typescript_commonjs_file_ignores_commented_esm_syntax_when_detecting_module_format() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "scripts/seed.ts",
        concat!(
            "/*\n",
            "export const sample = 1;\n",
            "*/\n",
            "const fs = require('node:fs');\n",
            "console.log(fs.existsSync('package.json') ? 'commented-commonjs-ts' : 'missing');\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/seed.ts"])
        .output()
        .expect("failed to run lpm exec on commented CommonJS TypeScript");

    assert!(
        output.status.success(),
        "commented ESM syntax must not force CommonJS TypeScript into ESM:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("commented-commonjs-ts"),
        "CommonJS TypeScript with commented ESM syntax must keep require available, got:\n{stdout}"
    );
}

#[test]
fn exec_typescript_file_treats_top_level_await_as_module() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "scripts/seed.ts",
        "const value: string = await Promise.resolve('top-level-await-ts');\nconsole.log(value);\n",
    );

    let output = lpm(&project)
        .args(["scripts/seed.ts"])
        .output()
        .expect("failed to run lpm exec on top-level-await TypeScript");

    assert!(
        output.status.success(),
        "top-level await must select ESM format for TypeScript:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("top-level-await-ts"),
        "TypeScript with top-level await must execute as ESM, got:\n{stdout}"
    );
}

#[test]
fn exec_typescript_file_treats_parenthesized_top_level_await_as_module() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "scripts/seed.ts",
        "const value: string = (await Promise.resolve('parenthesized-top-level-await-ts'));\nconsole.log(value);\n",
    );

    let output = lpm(&project)
        .args(["scripts/seed.ts"])
        .output()
        .expect("failed to run lpm exec on parenthesized top-level-await TypeScript");

    assert!(
        output.status.success(),
        "parenthesized top-level await must select ESM format for TypeScript:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("parenthesized-top-level-await-ts"),
        "TypeScript with parenthesized top-level await must execute as ESM, got:\n{stdout}"
    );
}

#[test]
fn exec_typescript_file_treats_import_meta_as_module() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "scripts/seed.ts",
        "console.log(import.meta.url.startsWith('file:') ? 'import-meta-ts' : 'missing');\n",
    );

    let output = lpm(&project)
        .args(["scripts/seed.ts"])
        .output()
        .expect("failed to run lpm exec on import-meta TypeScript");

    assert!(
        output.status.success(),
        "import.meta must select ESM format for TypeScript:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("import-meta-ts"),
        "TypeScript with import.meta must execute as ESM, got:\n{stdout}"
    );
}

#[test]
fn exec_typescript_file_treats_multiline_named_export_as_module() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "scripts/seed.ts",
        "const value: string = 'multiline-export-ts';\nexport\n{ value };\nconsole.log(value);\n",
    );

    let output = lpm(&project)
        .args(["scripts/seed.ts"])
        .output()
        .expect("failed to run lpm exec on multiline-export TypeScript");

    assert!(
        output.status.success(),
        "multiline named exports must select ESM format for TypeScript:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("multiline-export-ts"),
        "TypeScript with multiline named exports must execute as ESM, got:\n{stdout}"
    );
}

#[test]
fn exec_typescript_file_treats_compact_named_export_as_module() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "scripts/seed.ts",
        "const value: string = 'compact-export-ts';\nexport{value};\nconsole.log(value);\n",
    );

    let output = lpm(&project)
        .args(["scripts/seed.ts"])
        .output()
        .expect("failed to run lpm exec on compact-export TypeScript");

    assert!(
        output.status.success(),
        "compact named exports must select ESM format for TypeScript:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("compact-export-ts"),
        "TypeScript with compact named exports must execute as ESM, got:\n{stdout}"
    );
}

#[test]
fn exec_mts_file_runs_as_esm_through_lpm_runtime() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "scripts/module.mts",
        "export const value: string = 'managed-mts';\nconsole.log(value);\n",
    );

    let output = lpm(&project)
        .args(["scripts/module.mts"])
        .output()
        .expect("failed to run lpm exec on MTS");

    assert!(
        output.status.success(),
        "managed MTS exec must run as ESM:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("managed-mts"),
        "MTS execution must preserve ESM semantics, got:\n{stdout}"
    );
}

#[test]
fn exec_cts_file_runs_as_commonjs_through_lpm_runtime() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "scripts/common.cts",
        concat!(
            "const fs = require('node:fs');\n",
            "const value: string = fs.existsSync('package.json') ? 'managed-cts' : 'missing';\n",
            "module.exports = { value };\n",
            "console.log(module.exports.value);\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/common.cts"])
        .output()
        .expect("failed to run lpm exec on CTS");

    assert!(
        output.status.success(),
        "managed CTS exec must run as CommonJS:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("managed-cts"),
        "CTS execution must preserve CommonJS semantics, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_uses_lpm_runtime_without_project_local_tsx() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        "const view = <main id=\"root\">hello</main>;\nconsole.log(JSON.stringify(view));\n",
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on TSX");

    assert!(
        output.status.success(),
        "managed TSX exec must succeed without local tsx:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(r#""type":"main""#) && stdout.contains(r#""id":"root""#),
        "exec must transform TSX through the LPM runtime, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_transforms_jsx_fragments_with_project_react_runtime() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            "const view = <><span id=\"x\" />fragment-text</>;\n",
            "console.log(JSON.stringify(view));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on TSX fragment");

    assert!(
        output.status.success(),
        "managed TSX exec must transform JSX fragments:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(r#""type":"Fragment""#)
            && stdout.contains(r#""type":"span""#)
            && stdout.contains("fragment-text"),
        "exec must transform JSX fragments through the project React runtime, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_honors_classic_react_import_when_configured() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file("tsconfig.json", r#"{"compilerOptions":{"jsx":"react"}}"#);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            "import React from 'react';\n",
            "const view = <main id=\"classic\">classic-react</main>;\n",
            "console.log(JSON.stringify(view));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on classic React TSX");

    assert!(
        output.status.success(),
        "managed TSX exec must honor classic React imports when tsconfig requests them:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(r#""id":"classic""#) && stdout.contains("classic-react"),
        "exec must use local React import semantics for classic TSX, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_preserves_typescript_generics_while_transforming_jsx() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            "function id<T>(value: T): T { return value; }\n",
            "const view = <main id=\"root\">{id<string>('generic-tsx')}</main>;\n",
            "console.log(JSON.stringify(view));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on generic TSX");

    assert!(
        output.status.success(),
        "managed TSX exec must preserve TypeScript generics:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(r#""type":"main""#) && stdout.contains("generic-tsx"),
        "exec must preserve TypeScript generics while transforming JSX, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_preserves_constrained_generic_arrows_while_transforming_jsx() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            "const id = <T extends string>(value: T): T => value;\n",
            "const view = <main>{id('constrained-generic-tsx')}</main>;\n",
            "console.log(JSON.stringify(view));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on constrained generic TSX");

    assert!(
        output.status.success(),
        "managed TSX exec must preserve constrained generic arrows:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(r#""type":"main""#) && stdout.contains("constrained-generic-tsx"),
        "exec must preserve constrained generic arrows while transforming JSX, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_preserves_generic_arrows_with_literal_delimiters_while_transforming_jsx() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            "const defaulted = <T extends string>(value = ')'): T => value as T;\n",
            "const constrained = <T extends '>'>(value: T): T => value;\n",
            "const view = <main>{defaulted('default-param')}{constrained('>')}</main>;\n",
            "console.log(JSON.stringify(view));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on generic TSX with literal delimiters");

    assert!(
        output.status.success(),
        "managed TSX exec must preserve generic arrows with literal delimiters:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(r#""type":"main""#)
            && stdout.contains("default-param")
            && stdout.contains(r#"">""#),
        "exec must preserve generic arrows with literal delimiters while transforming JSX, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_preserves_generic_arrows_with_regex_defaults_while_transforming_jsx() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            r"const id = <T extends string>(value = /\)/): T => value.source as T;",
            "\n",
            r"const view = <main>{id(/regex-default/)}</main>;",
            "\n",
            "console.log(JSON.stringify(view));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on generic TSX with regex defaults");

    assert!(
        output.status.success(),
        "managed TSX exec must preserve generic arrows with regex defaults:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(r#""type":"main""#) && stdout.contains("regex-default"),
        "exec must preserve generic arrows with regex defaults while transforming JSX, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_preserves_regex_literals_inside_jsx_braces() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            r"const spread = /\}/.test('}') ? { role: 'presentation' } : {};",
            "\n",
            r"const view = <main data-ok={/\}/.test('}') ? 'attr-regex' : 'missing'} {...spread}>{/\}/.test('}') ? 'child-regex' : 'missing'}</main>;",
            "\n",
            "console.log(JSON.stringify(view));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on TSX with regex literals inside braces");

    assert!(
        output.status.success(),
        "managed TSX exec must preserve regex literals inside JSX braces:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(r#""data-ok":"attr-regex""#)
            && stdout.contains(r#""role":"presentation""#)
            && stdout.contains("child-regex"),
        "exec must preserve regex literals inside JSX braces, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_preserves_hashbang_while_transforming_jsx() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            "#!/usr/bin/env node\n",
            "const view = <main>hashbang-tsx</main>;\n",
            "console.log(JSON.stringify(view));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on hashbang TSX");

    assert!(
        output.status.success(),
        "managed TSX exec must keep hashbang first:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("hashbang-tsx"),
        "exec must preserve hashbang TSX execution, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_preserves_strict_directive_while_transforming_jsx() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            "\"use strict\";\n",
            "function strictThis() { return this === undefined ? 'strict-mode' : 'sloppy-mode'; }\n",
            "const view = <main>{strictThis()}</main>;\n",
            "console.log(JSON.stringify(view));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on strict TSX");

    assert!(
        output.status.success(),
        "managed TSX exec must keep strict directive first:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("strict-mode") && !stdout.contains("sloppy-mode"),
        "exec must preserve strict directive semantics, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_preserves_strict_directive_with_line_comment_while_transforming_jsx() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            "\"use strict\" // strict prologue comment\n",
            "function strictThis() { return this === undefined ? 'strict-line-comment' : 'sloppy-mode'; }\n",
            "const view = <main>{strictThis()}</main>;\n",
            "console.log(JSON.stringify(view));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on strict TSX with line comment");

    assert!(
        output.status.success(),
        "managed TSX exec must keep strict directive with line comment first:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("strict-line-comment") && !stdout.contains("sloppy-mode"),
        "exec must preserve strict directive line-comment semantics, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_preserves_strict_directive_with_block_comment_while_transforming_jsx() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            "\"use strict\" /* strict prologue comment */;\n",
            "function strictThis() { return this === undefined ? 'strict-block-comment' : 'sloppy-mode'; }\n",
            "const view = <main>{strictThis()}</main>;\n",
            "console.log(JSON.stringify(view));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on strict TSX with block comment");

    assert!(
        output.status.success(),
        "managed TSX exec must keep strict directive with block comment first:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("strict-block-comment") && !stdout.contains("sloppy-mode"),
        "exec must preserve strict directive block-comment semantics, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_allows_user_jsx_helper_named_binding() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            "const __lpmJsx = () => 'user-helper';\n",
            "const view = <main>{__lpmJsx()}</main>;\n",
            "console.log(JSON.stringify(view));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on TSX with user helper binding");

    assert!(
        output.status.success(),
        "managed TSX exec must not collide with user __lpmJsx binding:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("user-helper"),
        "exec must preserve user __lpmJsx binding, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_allows_user_symbol_named_binding() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            "const Symbol = { for: () => 'user-symbol' };\n",
            "const view = <main>{Symbol.for()}</main>;\n",
            "console.log(JSON.stringify(view));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on TSX with user Symbol binding");

    assert!(
        output.status.success(),
        "managed TSX exec must not collide with user Symbol binding:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("user-symbol"),
        "exec must preserve user Symbol binding, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_allows_user_global_this_named_binding() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            "const globalThis = { local: true };\n",
            "const view = <main>{globalThis.local ? 'local-globalThis' : 'missing'}</main>;\n",
            "console.log(JSON.stringify(view));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on TSX with user globalThis binding");

    assert!(
        output.status.success(),
        "managed TSX exec must not collide with user globalThis binding:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("local-globalThis"),
        "exec must preserve user globalThis binding, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_ignores_stale_transform_cache_after_runtime_output_changes() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    let source = concat!(
        "const globalThis = { local: true };\n",
        "const view = <main>{globalThis.local ? 'local-globalThis' : 'missing'}</main>;\n",
        "console.log(JSON.stringify(view));\n",
    );
    project.write_file("scripts/view.tsx", source);

    let first_output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to populate LPM TS transform cache");
    assert!(
        first_output.status.success(),
        "initial managed TSX exec must populate transform cache:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first_output.stdout),
        String::from_utf8_lossy(&first_output.stderr),
    );
    let raw_cache_dir = transform_cache_dir(&project).join("raw");
    let mut corrupted_entries = 0;
    for entry in std::fs::read_dir(&raw_cache_dir).expect("raw transform cache dir must exist") {
        let entry = entry.expect("cache entry must be readable");
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("js") {
            let text = std::fs::read_to_string(&path).expect("raw cache entry must be utf8 JS");
            let marker = "\n//# lpmCacheMeta=";
            let idx = text
                .rfind(marker)
                .expect("raw cache entry must carry lpmCacheMeta trailer");
            let mut meta: serde_json::Value =
                serde_json::from_str(text[idx + marker.len()..].trim())
                    .expect("lpmCacheMeta trailer must be JSON");
            let poisoned_body = "throw new Error('stale cache was trusted');\n";
            let poisoned_sha = {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(poisoned_body.as_bytes()))
            };
            meta["runtimeVersion"] = serde_json::json!("stale-runtime");
            meta["len"] = serde_json::json!(poisoned_body.len());
            meta["sha256"] = serde_json::json!(poisoned_sha);
            let poisoned = format!(
                "{poisoned_body}{marker}{}\n",
                serde_json::to_string(&meta).expect("serialize stale trailer"),
            );
            std::fs::write(&path, poisoned).expect("rewrite stale raw cache entry");
            corrupted_entries += 1;
        }
    }
    assert!(
        corrupted_entries > 0,
        "initial run must create at least one raw transform cache entry"
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec with stale transform cache");

    assert!(
        output.status.success(),
        "managed TSX exec must ignore stale transform cache entries:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("local-globalThis"),
        "exec must ignore stale transform cache entries after runtime output changes, got:\n{stdout}"
    );
}

#[test]
fn exec_typescript_regenerates_truncated_raw_cache_entry() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "scripts/seed.ts",
        "const value: number = 42;\nconsole.log(`value=${value}`);\n",
    );

    let first = lpm(&project)
        .args(["scripts/seed.ts"])
        .output()
        .expect("initial exec must run");
    assert!(first.status.success());

    let raw_cache_dir = transform_cache_dir(&project).join("raw");
    let mut truncated = 0;
    for entry in std::fs::read_dir(&raw_cache_dir).expect("raw cache dir must exist") {
        let path = entry.expect("readable entry").path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("js") {
            std::fs::write(&path, "").expect("truncate raw cache file");
            truncated += 1;
        }
    }
    assert!(truncated > 0);

    let second = lpm(&project)
        .args(["scripts/seed.ts"])
        .output()
        .expect("second exec must run");
    assert!(second.status.success());
    let stdout = String::from_utf8_lossy(&second.stdout);
    assert!(
        stdout.contains("value=42"),
        "truncated raw cache must regenerate instead of running empty module, got:\n{stdout}"
    );
}

#[test]
fn exec_typescript_resolves_extensionless_module_created_at_runtime() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file("scripts/first.ts", "export const one: number = 1;\n");
    project.write_file("scripts/later.js", "export const two = 99;\n");
    project.write_file(
        "scripts/main.ts",
        concat!(
            "import fs from 'node:fs';\n",
            "import path from 'node:path';\n",
            "import { fileURLToPath } from 'node:url';\n",
            "import { one } from './first';\n",
            "const dir = path.dirname(fileURLToPath(import.meta.url));\n",
            "fs.writeFileSync(path.join(dir, 'later.ts'), 'export const two: number = 42;\\n');\n",
            "const mod = await import('./later');\n",
            "console.log(`ok ${one} ${mod.two}`);\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/main.ts"])
        .output()
        .expect("exec must run");
    assert!(
        output.status.success(),
        "runtime-generated .ts module must shadow existing .js:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("ok 1 42"),
        "expected newly written later.ts (42) over later.js (99), got:\n{stdout}"
    );
}

#[test]
fn exec_typescript_does_not_apply_project_tsconfig_paths_inside_node_modules() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"baseUrl":".","paths":{"shared-lib":["src/app-lib.ts"]}}}"#,
    );
    project.write_file(
        "src/app-lib.ts",
        "export const origin: string = 'project-app';\n",
    );
    project.write_file(
        "node_modules/shared-lib/package.json",
        r#"{"name":"shared-lib","version":"1.0.0","type":"module","main":"index.js"}"#,
    );
    project.write_file(
        "node_modules/shared-lib/index.js",
        "export const origin = 'node-modules-pkg';\n",
    );
    project.write_file(
        "node_modules/ts-dep/package.json",
        r#"{"name":"ts-dep","version":"1.0.0","type":"module","main":"index.ts"}"#,
    );
    project.write_file(
        "node_modules/ts-dep/index.ts",
        "import { origin } from 'shared-lib';\nexport const depOrigin: string = origin;\n",
    );
    project.write_file(
        "scripts/entry.ts",
        "import { depOrigin } from 'ts-dep';\nconsole.log(`dep=${depOrigin}`);\n",
    );

    let output = lpm(&project)
        .args(["scripts/entry.ts"])
        .output()
        .expect("exec must run");
    assert!(
        output.status.success(),
        "ts dependency under node_modules must resolve bare specifiers via Node:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("dep=node-modules-pkg"),
        "expected node_modules/ts-dep to load node_modules/shared-lib, not project paths, got:\n{stdout}"
    );
}

#[test]
fn exec_typescript_stat_index_cleanup_preserves_other_projects_in_shared_cache() {
    let project_a = TempProject::empty(r#"{"name":"exec-a","version":"1.0.0"}"#);
    let project_b = TempProject::empty(r#"{"name":"exec-b","version":"1.0.0"}"#);
    project_a.write_file("scripts/a.ts", "const a: number = 1;\nconsole.log(a);\n");
    project_b.write_file("scripts/b.ts", "const b: number = 2;\nconsole.log(b);\n");

    let shared_home = project_a.home().to_path_buf();
    let run_a = lpm(&project_a)
        .args(["scripts/a.ts"])
        .output()
        .expect("project A must run");
    assert!(run_a.status.success());

    let run_b = lpm(&project_b)
        .env("HOME", &shared_home)
        .env("USERPROFILE", &shared_home)
        .env("LPM_HOME", shared_home.join(".lpm"))
        .args(["scripts/b.ts"])
        .output()
        .expect("project B must run");
    assert!(run_b.status.success());

    let cache_dir = transform_cache_dir(&project_a);
    let stat_indexes: Vec<_> = std::fs::read_dir(&cache_dir)
        .expect("transform cache dir must exist")
        .filter_map(Result::ok)
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with("stat-index-v1-") && name.ends_with(".json")
        })
        .collect();
    assert_eq!(
        stat_indexes.len(),
        2,
        "saving project B's stat index must not delete project A's stat index, found: {stat_indexes:?}"
    );
}

#[cfg(unix)]
#[test]
fn exec_tsx_file_reports_mismatched_closing_tags_without_hanging() {
    use std::os::unix::process::CommandExt;

    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        "const view = <main><span></main>;\nconsole.log(view);\n",
    );

    let mut command = lpm_spawnable(&project);
    command.args(["scripts/view.tsx"]);
    // SAFETY: this test-only pre-exec hook only moves the child process into
    // its own process group before it can spawn Node, so timeout cleanup can
    // kill the whole group without touching the test runner.
    unsafe {
        command.pre_exec(|| {
            // SAFETY: `setpgid(0, 0)` applies to the just-forked child before
            // exec and uses no borrowed memory from the parent process.
            if libc::setpgid(0, 0) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }

    let mut child = command
        .spawn()
        .expect("failed to spawn lpm exec on mismatched TSX");
    let started = Instant::now();
    while child
        .try_wait()
        .expect("failed to poll lpm exec child")
        .is_none()
    {
        if started.elapsed() > Duration::from_secs(10) {
            // SAFETY: the child was placed in its own process group above.
            // A negative pid targets that group and prevents an orphaned Node
            // process from keeping captured pipes open.
            unsafe {
                libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
            }
            let output = child
                .wait_with_output()
                .expect("failed to collect killed lpm exec output");
            panic!(
                "mismatched TSX closing tags must fail without hanging:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let output = child
        .wait_with_output()
        .expect("failed to collect lpm exec output");
    assert!(
        !output.status.success(),
        "mismatched TSX closing tags must fail:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("LPM OXC TypeScript parse failed")
            && stderr.contains("Expected corresponding JSX closing tag"),
        "mismatched TSX closing tags must report an OXC JSX syntax error, got:\n{stderr}"
    );
}

#[test]
fn exec_tsx_file_transforms_jsx_inside_child_expressions() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            "const ok: boolean = true;\n",
            "const view = <main>{ok && <span id=\"x\" />}</main>;\n",
            "console.log(JSON.stringify(view));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on expression-nested TSX");

    assert!(
        output.status.success(),
        "managed TSX exec must transform JSX inside child expressions:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(r#""type":"span""#) && stdout.contains(r#""id":"x""#),
        "exec must transform JSX nested inside child expressions, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_ignores_comment_only_child_expressions() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            "const view = <main>{/* hidden */}<span id=\"x\" /></main>;\n",
            "console.log(JSON.stringify(view));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on comment-child TSX");

    assert!(
        output.status.success(),
        "comment-only JSX child expressions must not become empty call arguments:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(r#""type":"span""#) && stdout.contains(r#""id":"x""#),
        "exec must ignore comment-only JSX child expressions and keep following children, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_transforms_nested_jsx_children_after_whitespace() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            "const view = <main>\n",
            "  <span id=\"x\" />\n",
            "</main>;\n",
            "console.log(JSON.stringify(view));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on nested TSX children");

    assert!(
        output.status.success(),
        "managed TSX exec must transform nested JSX children after whitespace:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(r#""type":"span""#) && stdout.contains(r#""id":"x""#),
        "exec must transform nested JSX children after whitespace, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_transforms_jsx_inside_spread_attributes() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            "const view = <main {...{ child: <span id=\"x\" /> }} />;\n",
            "console.log(JSON.stringify(view.props.child));\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on spread-attribute TSX");

    assert!(
        output.status.success(),
        "managed TSX exec must transform JSX inside spread attributes:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(r#""type":"span""#) && stdout.contains(r#""id":"x""#),
        "exec must transform JSX nested inside spread attributes, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_preserves_spread_attribute_order() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    write_fake_react_runtime(&project);
    project.write_file(
        "scripts/view.tsx",
        concat!(
            "const spreadWins = <main id=\"static\" {...{ id: 'spread' }} />;\n",
            "const explicitWins = <main {...{ id: 'spread' }} id=\"static\" />;\n",
            "console.log(`${spreadWins.props.id}:${explicitWins.props.id}`);\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on ordered spread attributes");

    assert!(
        output.status.success(),
        "managed TSX exec must preserve spread attribute order:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("spread:static"),
        "exec must preserve JSX spread attribute override order, got:\n{stdout}"
    );
}

#[test]
fn exec_tsx_file_uses_project_local_tsx_when_node_cannot_load_lpm_runtime() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file("scripts/view.tsx", "export const view = <main />;\n");
    write_fake_node(&project, "v20.5.0");
    write_fake_tsx(&project);

    let output = lpm(&project)
        .args(["scripts/view.tsx"])
        .output()
        .expect("failed to run lpm exec on TSX with local tsx");

    assert!(
        output.status.success(),
        "TSX with local tsx must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("local-tsx scripts/view.tsx"),
        "exec must invoke project-local tsx for TSX files, got:\n{stdout}"
    );
}

#[test]
fn exec_typescript_parent_spawns_typescript_child_with_lpm_runtime() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"baseUrl":".","paths":{"@fixtures/*":["fixtures/*"]}}}"#,
    );
    project.write_file(
        "fixtures/value.ts",
        "export const value: string = 'child-ts';\n",
    );
    project.write_file(
        "scripts/child.ts",
        "import { value } from '@fixtures/value';\nconsole.log(value);\n",
    );
    project.write_file(
        "scripts/parent.ts",
        concat!(
            "const { spawnSync } = require('node:child_process');\n",
            "const result = spawnSync(process.execPath, ['scripts/child.ts'], { encoding: 'utf8' });\n",
            "if (result.status !== 0) {\n",
            "  console.error(result.stderr);\n",
            "  process.exit(result.status || 1);\n",
            "}\n",
            "process.stdout.write(result.stdout);\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/parent.ts"])
        .output()
        .expect("failed to run lpm exec parent TypeScript script");

    assert!(
        output.status.success(),
        "TS parent must propagate LPM runtime to TS child:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("child-ts"),
        "TS child must run with tsconfig path resolution, got:\n{stdout}"
    );
}

#[test]
fn exec_typescript_parent_spawns_javascript_child_with_lpm_runtime() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file("scripts/child.js", "console.log('child-js');\n");
    project.write_file(
        "scripts/parent.ts",
        concat!(
            "const { spawnSync } = require('node:child_process');\n",
            "const result = spawnSync(process.execPath, ['scripts/child.js'], { encoding: 'utf8' });\n",
            "process.stdout.write(result.stdout);\n",
            "process.exit(result.status || 0);\n",
        ),
    );

    let output = lpm(&project)
        .args(["scripts/parent.ts"])
        .output()
        .expect("failed to run lpm exec parent TypeScript script");

    assert!(
        output.status.success(),
        "TS parent must still spawn JS children:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("child-js"),
        "JS child output must pass through, got:\n{stdout}"
    );
}

#[test]
fn exec_plain_node_disables_typescript_child_augmentation() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"baseUrl":".","paths":{"@fixtures/*":["fixtures/*"]}}}"#,
    );
    project.write_file(
        "fixtures/value.ts",
        "export const value: string = 'child-ts';\n",
    );
    project.write_file(
        "scripts/child.ts",
        "import { value } from '@fixtures/value';\nconsole.log(value);\n",
    );
    project.write_file(
        "scripts/parent.ts",
        concat!(
            "const { spawnSync } = require('node:child_process');\n",
            "const result = spawnSync(process.execPath, ['scripts/child.ts'], { encoding: 'utf8' });\n",
            "process.exit(result.status === 0 ? 1 : 0);\n",
        ),
    );

    let output = lpm(&project)
        .args(["--plain-node", "scripts/parent.ts"])
        .output()
        .expect("failed to run lpm exec --plain-node");

    assert!(
        output.status.success(),
        "--plain-node must disable LPM TS child augmentation:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn exec_plain_node_refuses_project_local_tsx_for_typescript() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file("scripts/seed.ts", "console.log('seed');\n");
    write_fake_node(&project, "v20.5.0");
    write_fake_tsx(&project);

    let output = lpm(&project)
        .args(["--plain-node", "scripts/seed.ts"])
        .output()
        .expect("failed to run lpm exec --plain-node on TypeScript");

    assert!(
        !output.status.success(),
        "--plain-node must not fall back to project-local tsx for TypeScript"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("local-tsx"),
        "--plain-node must not invoke project-local tsx, got:\n{stdout}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--plain-node"),
        "plain-node TypeScript refusal must explain the selected mode, got:\n{stderr}"
    );
}

#[test]
fn exec_strips_inherited_node_options_before_installing_lpm_runtime() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file("bad-preload.cjs", "process.exit(99);\n");
    project.write_file(
        "scripts/seed.ts",
        "const message: string = 'scrubbed-node-options';\nconsole.log(message);\n",
    );

    let bad_preload = project.path().join("bad-preload.cjs");
    let output = lpm(&project)
        .env(
            "NODE_OPTIONS",
            format!("--require={}", bad_preload.display()),
        )
        .args(["--scrub-env", "scripts/seed.ts"])
        .output()
        .expect("failed to run lpm --scrub-env scripts/seed.ts with inherited NODE_OPTIONS");

    assert!(
        output.status.success(),
        "inherited NODE_OPTIONS must not hijack planning or execution under --scrub-env:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("scrubbed-node-options"),
        "managed TS runtime must still run after scrubbing NODE_OPTIONS, got:\n{stdout}"
    );
}

#[test]
fn exec_project_env_cannot_replace_lpm_transformer_helper() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file(".env", "LPM_TS_RUNTIME_TRANSFORMER=/definitely/not/lpm\n");
    project.write_file(
        "scripts/seed.ts",
        "const message: string = 'controlled-transformer';\nconsole.log(message);\n",
    );

    let output = lpm(&project)
        .args(["scripts/seed.ts"])
        .output()
        .expect("failed to run lpm exec with project env transformer override");

    assert!(
        output.status.success(),
        "project env must not replace the controlled LPM transformer helper:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("controlled-transformer"),
        "managed TS runtime must use LPM's transformer helper, got:\n{stdout}"
    );
}

#[test]
fn exec_missing_file_under_json_emits_error_envelope_on_stdout() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "scripts/missing.js"])
        .output()
        .expect("failed to run lpm --json exec on a missing file");

    // `support::assertions::parse_json_output` finds the first `{` in
    // stdout — tolerant of the human "● exec ..." banner that the
    // exec command emits before the envelope. The envelope itself
    // must be valid JSON with `success: false` and the missing-file
    // error_code.
    let envelope = support::assertions::parse_json_output(&output.stdout);
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert_eq!(envelope["error_code"], serde_json::json!("not_found"));
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|s| s.contains("file not found") || s.contains("missing.js")),
        "error must reference the missing file path, got: {envelope}",
    );
}

#[test]
fn exec_of_a_file_type_lpm_cannot_run_is_a_usage_error_exiting_two() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);
    project.write_file("notes.txt", "not a script");

    let output = lpm(&project)
        .args(["--json", "./notes.txt"])
        .output()
        .expect("failed to run lpm on a text file");

    assert_eq!(output.status.code(), Some(2));
    let envelope = support::assertions::parse_json_output(&output.stdout);
    assert_eq!(envelope["error_code"], serde_json::json!("usage"));
    assert_eq!(envelope["kind"], serde_json::json!("invalid_value"));
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("unsupported file type '.txt'")),
        "{envelope}"
    );
}

#[test]
fn exec_of_a_file_path_is_rejected_while_parsing() {
    let project = TempProject::empty(r#"{"name":"exec-test","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "exec", "scripts/seed.ts"])
        .output()
        .expect("failed to run lpm exec with a path");

    assert_eq!(output.status.code(), Some(2));
    let envelope = support::assertions::parse_json_output(&output.stdout);
    assert_eq!(envelope["error_code"], serde_json::json!("usage"));
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("Use `lpm scripts/seed.ts`")),
        "{envelope}"
    );
}

#[test]
fn exec_rejects_incompatible_engines_before_local_binary_file_or_watch_execution() {
    for args in [
        vec!["exec", "tool"],
        vec!["entry.js"],
        vec!["entry.js", "--watch"],
    ] {
        let project = TempProject::empty(
            r#"{"name":"exec-engine","version":"1.0.0","engines":{"node":">=999"}}"#,
        );
        write_fake_local_bin(
            &project,
            "tool",
            "#!/bin/sh\necho wrong > executed.marker\n",
            "@echo off\r\necho wrong > executed.marker\r\n",
        );
        project.write_file(
            "entry.js",
            "require('fs').writeFileSync('executed.marker','wrong');",
        );
        let output = lpm(&project)
            .timeout(std::time::Duration::from_secs(8))
            .args(&args)
            .output()
            .unwrap();
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?}: {diagnostic}");
        assert!(
            !project.file_exists("executed.marker"),
            "{args:?}: command ran despite incompatible engines"
        );
        assert!(
            diagnostic.contains("999")
                && (diagnostic.contains("engine") || diagnostic.contains("requires Node")),
            "{diagnostic}"
        );
    }
}

#[test]
fn exec_runs_compatible_engines_and_warns_for_non_strict_mismatches() {
    for (required, strict) in [(">=1", true), (">=999", false)] {
        for args in [vec!["exec", "tool"], vec!["entry.js"]] {
            let project = TempProject::empty(&serde_json::json!({"name":"exec-engine","version":"1.0.0","engines":{"node":required},"lpm":{"engineStrict":strict}}).to_string());
            write_fake_local_bin(
                &project,
                "tool",
                "#!/bin/sh\necho executed > executed.marker\n",
                "@echo off\r\necho executed > executed.marker\r\n",
            );
            project.write_file(
                "entry.js",
                "require('fs').writeFileSync('executed.marker','executed');",
            );
            let output = lpm(&project).args(&args).output().unwrap();
            let diagnostic = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success() && project.file_exists("executed.marker"),
                "{args:?}: {diagnostic}"
            );
            if !strict {
                assert!(
                    diagnostic.contains("999"),
                    "missing engine warning: {diagnostic}"
                );
            }
        }
    }
}

#[test]
fn typescript_aliases_accept_jsonc_trailing_commas() {
    let project = TempProject::empty(r#"{"name":"jsonc-config","version":"1.0.0"}"#);
    project.write_file(
        "entry.ts",
        "import { value } from '@fixture'; console.log(value);",
    );
    project.write_file(
        "fixtures/value.ts",
        "export const value: string = 'JSONC_OK';",
    );
    project.write_file(
        "tsconfig.json",
        r#"{
        // A supported TypeScript configuration comment.
        "compilerOptions": {
            "baseUrl": ".",
            "paths": {"@fixture": ["fixtures/value.ts",],},
        },
    }"#,
    );
    let output = lpm(&project).args(["entry.ts"]).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("JSONC_OK"));
}

#[test]
fn typescript_aliases_preserve_comment_markers_inside_json_strings() {
    let project = TempProject::empty(r#"{"name":"jsonc-strings","version":"1.0.0"}"#);
    project.write_file(
        "entry.ts",
        "import { value } from '@fixture'; console.log(value);",
    );
    project.write_file(
        "fixtures/value.ts",
        "export const value: string = 'STRING_OK';",
    );
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"baseUrl":".","paths":{"@fixture":["fixtures//value.ts"]}}}"#,
    );
    let output = lpm(&project).args(["entry.ts"]).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("STRING_OK"));
}

#[test]
fn typescript_alias_resolution_prefers_exact_matches_then_longest_prefix() {
    for (paths, import) in [
        (
            r#"{"@x/*":["wrong/*"],"@x/value":["correct/value.ts"]}"#,
            "@x/value",
        ),
        (
            r#"{"@/*":["wrong/*"],"@/feature/*":["correct/*"]}"#,
            "@/feature/value",
        ),
    ] {
        let project = TempProject::empty(r#"{"name":"alias-order","version":"1.0.0"}"#);
        project.write_file(
            "entry.ts",
            &format!("import {{ value }} from '{import}'; console.log(value);"),
        );
        project.write_file(
            "correct/value.ts",
            "export const value: string = 'SPECIFIC_OK';",
        );
        project.write_file(
            "wrong/value.ts",
            "export const value: string = 'WRONG_BROAD';",
        );
        project.write_file(
            "wrong/feature/value.ts",
            "export const value: string = 'WRONG_BROAD';",
        );
        project.write_file(
            "tsconfig.json",
            &format!(r#"{{"compilerOptions":{{"baseUrl":".","paths":{paths}}}}}"#),
        );
        let output = lpm(&project).args(["entry.ts"]).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("SPECIFIC_OK"), "{paths}: {stdout}");
        assert!(!stdout.contains("WRONG_BROAD"));
    }
}

#[cfg(unix)]
struct ExecFixtureProcess {
    child: std::process::Child,
    log: PathBuf,
    identity: String,
    descendants: Vec<(u32, String)>,
}

#[cfg(unix)]
impl ExecFixtureProcess {
    fn spawn(project: &TempProject, args: &[&str]) -> Self {
        use std::os::unix::process::CommandExt;
        project.write_file(".lpm/exec-fixture.log", "");
        let log = project.path().join(".lpm/exec-fixture.log");
        let output = std::fs::File::create(&log).unwrap();
        let mut command = lpm_spawnable(project);
        command
            .args(args)
            .process_group(0)
            .stdout(output.try_clone().unwrap())
            .stderr(output);
        let child = command.spawn().unwrap();
        let identity = exec_fixture_identity(child.id()).expect("live fixture identity");
        Self {
            child,
            log,
            identity,
            descendants: Vec::new(),
        }
    }

    #[track_caller]
    fn wait_until(&mut self, ready: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready() {
            assert!(
                self.child.try_wait().unwrap().is_none() && Instant::now() < deadline,
                "exec did not reach the expected state: {}",
                std::fs::read_to_string(&self.log).unwrap()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn exits_within(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.child.try_wait().unwrap().is_some() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    fn signal(&self, signal: i32) {
        // SAFETY: the fixture owns this live child and sends no pointer arguments.
        assert_eq!(unsafe { libc::kill(self.child.id() as i32, signal) }, 0);
    }
}

#[cfg(unix)]
impl Drop for ExecFixtureProcess {
    fn drop(&mut self) {
        if exec_fixture_identity(self.child.id()).as_deref() == Some(&self.identity) {
            // SAFETY: the live leader still has this fixture's captured identity.
            unsafe {
                libc::kill(-(self.child.id() as i32), libc::SIGKILL);
            }
        }
        for (pid, identity) in &self.descendants {
            if exec_fixture_identity(*pid).as_deref() == Some(identity.as_str()) {
                // SAFETY: this PID still belongs to a captured fixture descendant.
                unsafe {
                    libc::kill(*pid as i32, libc::SIGKILL);
                }
            }
        }
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
#[test]
fn source_watch_accepts_stop_signals_after_the_finite_child_exits() {
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let project = TempProject::empty(r#"{"name":"idle-watch","version":"1.0.0"}"#);
        project.write_file(
            "entry.js",
            "require('fs').writeFileSync('.lpm/ran.txt','yes');",
        );
        let mut process = ExecFixtureProcess::spawn(&project, &["entry.js", "--watch"]);
        let log = process.log.clone();
        process.wait_until(|| {
            project.file_exists(".lpm/ran.txt")
                && std::fs::read_to_string(&log)
                    .unwrap_or_default()
                    .contains("completed in")
        });
        process.signal(signal);
        assert!(
            process.exits_within(Duration::from_secs(3)),
            "idle watch swallowed signal {signal}"
        );
    }
}

#[cfg(unix)]
fn exec_fixture_identity(pid: u32) -> Option<String> {
    let output = std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "lstart=", "-o", "stat="])
        .output()
        .ok()?;
    let text = String::from_utf8(output.stdout).ok()?;
    let fields: Vec<_> = text.split_whitespace().collect();
    (fields.len() >= 6 && !fields[5].starts_with('Z')).then(|| fields[..5].join(" "))
}

#[cfg(unix)]
#[test]
fn exec_stop_signals_terminate_local_binary_and_source_file_descendants() {
    for signal in [libc::SIGINT, libc::SIGTERM] {
        for args in [
            vec!["entry.js"],
            vec!["exec", "tool"],
            vec!["entry.js", "--watch"],
        ] {
            let project = TempProject::empty(r#"{"name":"exec-tree","version":"1.0.0"}"#);
            project.write_file("entry.js", "const fs=require('fs');const c=require('child_process').spawn(process.execPath,['-e',`setTimeout(()=>process.exit(0),30000);process.send('ready');`],{stdio:['ignore','ignore','ignore','ipc']});c.once('message',()=>{fs.writeFileSync('.lpm/pids.tmp',JSON.stringify([process.pid,c.pid]));fs.renameSync('.lpm/pids.tmp','.lpm/pids.json');});setTimeout(()=>process.exit(0),30000);");
            write_fake_local_bin(&project, "tool", "#!/bin/sh\nexec node entry.js\n", "");
            let mut process = ExecFixtureProcess::spawn(&project, &args);
            process.wait_until(|| {
                std::fs::read_to_string(project.path().join(".lpm/pids.json"))
                    .ok()
                    .and_then(|s| serde_json::from_str::<Vec<u32>>(&s).ok())
                    .is_some_and(|pids| {
                        pids.len() == 2 && pids[0] > 0 && pids[1] > 0 && pids[0] != pids[1]
                    })
            });
            let pids: Vec<u32> =
                serde_json::from_str(&project.read_file(".lpm/pids.json")).unwrap();
            process.descendants = pids
                .iter()
                .map(|pid| (*pid, exec_fixture_identity(*pid).expect("live descendant")))
                .collect();
            process.signal(signal);
            let exited = process.exits_within(Duration::from_secs(5));
            let descendants_alive = || {
                process
                    .descendants
                    .iter()
                    .any(|(pid, identity)| exec_fixture_identity(*pid).as_ref() == Some(identity))
            };
            let deadline = Instant::now() + Duration::from_secs(3);
            while descendants_alive() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(
                exited && !descendants_alive(),
                "{args:?}, signal {signal}: execution left processes alive: {pids:?}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn source_watch_matches_normalized_literal_entrypoint_paths() {
    for entry in [
        "scripts/../entry.js",
        "scripts/[entry].js",
        "scripts/unclosed[.js",
    ] {
        let project = TempProject::empty(r#"{"name":"literal-watch","version":"1.0.0"}"#);
        project.write_file_and_sync("scripts/e.js", "console.log('unrelated');");
        let source = |value| format!("require('fs').writeFileSync('.lpm/result.txt','{value}');");
        let result =
            || std::fs::read_to_string(project.path().join(".lpm/result.txt")).unwrap_or_default();
        project.write_file_and_sync(entry, &source("initial"));
        let mut process = ExecFixtureProcess::spawn(&project, &[entry, "--watch"]);
        process.wait_until(|| result() == "initial");
        project.write_file_and_sync(entry, &source("watch-ready"));
        process.wait_until(|| result() == "watch-ready");
        project.write_file_and_sync("scripts/e.js", "console.log('still unrelated');");
        project.write_file_and_sync(entry, &source("edited"));
        process.wait_until(|| result() == "edited");
    }
}

#[test]
fn exec_delimiter_preserves_child_options_that_match_cli_flags() {
    let project = TempProject::empty(r#"{"name":"exec-args","version":"1.0.0"}"#);
    project.write_file("args.cjs", "console.log(JSON.stringify({args:process.argv.slice(2),value:process.env.EXEC_ENV_TEST}));");
    project.write_file(".env.staging", "EXEC_ENV_TEST=staging\n");
    write_fake_local_bin(
        &project,
        "tool",
        "#!/bin/sh\nexec node args.cjs \"$@\"\n",
        "@echo off\r\nnode args.cjs %*\r\n",
    );
    for args in [
        vec![
            "exec",
            "--env",
            "staging",
            "tool",
            "--",
            "--env",
            "production",
            "--json",
        ],
        vec![
            "args.cjs",
            "--env",
            "staging",
            "--",
            "--env",
            "production",
            "--json",
        ],
    ] {
        let output = lpm(&project).args(&args).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            result,
            serde_json::json!({"args":["--env","production","--json"],"value":"staging"})
        );
    }
}

#[test]
fn typescript_alias_fallback_stays_within_the_selected_pattern() {
    for (targets, success) in [
        (r#"["missing.ts"]"#, false),
        (r#"["missing.ts","correct/value.ts"]"#, true),
    ] {
        let project = TempProject::empty(r#"{"name":"alias-fallback","version":"1.0.0"}"#);
        project.write_file(
            "entry.ts",
            "import {value} from '@x/value'; console.log(value);",
        );
        project.write_file(
            "correct/value.ts",
            "export const value: string = 'SPECIFIC_OK';",
        );
        project.write_file(
            "wrong/value.ts",
            "export const value: string = 'WRONG_BROAD';",
        );
        project.write_file(
            "tsconfig.json",
            &format!(
                r#"{{"compilerOptions":{{"paths":{{"@x/value":{targets},"@x/*":["wrong/*"]}}}}}}"#
            ),
        );
        let output = lpm(&project).args(["entry.ts"]).output().unwrap();
        assert_eq!(
            output.status.success(),
            success,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if success {
            assert!(String::from_utf8_lossy(&output.stdout).contains("SPECIFIC_OK"));
        }
    }
}

#[cfg(unix)]
fn assert_bounded_node_probe(file: bool, oversized: bool) {
    let project = if file {
        TempProject::empty(r#"{"name":"bounded-probe","version":"1.0.0"}"#)
    } else {
        TempProject::empty(r#"{"name":"bounded-probe","version":"1.0.0","engines":{"node":">=1"}}"#)
    };
    let body = if oversized {
        "#!/bin/sh\nif [ \"$1\" = --version ]; then printf v22.18.0; /usr/bin/head -c 1048576 /dev/zero | /usr/bin/tr '\\000' ' '; else echo wrong > executed.marker; fi\n"
    } else {
        "#!/bin/sh\nif [ \"$1\" = --version ]; then echo v22.18.0; /bin/sleep 20; else echo wrong > executed.marker; fi\n"
    };
    write_fake_local_bin(&project, "node", body, "");
    write_fake_local_bin(
        &project,
        "tool",
        "#!/bin/sh\necho wrong > executed.marker\n",
        "",
    );
    project.write_file("entry.ts", "console.log('wrong');");
    let start = Instant::now();
    let target = if file { "entry.ts" } else { "tool" };
    let output = lpm(&project)
        .timeout(Duration::from_secs(7))
        .arg(target)
        .output()
        .unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(6),
        "{target}: version probe exceeded deadline"
    );
    assert!(
        !output.status.success() && !project.file_exists("executed.marker"),
        "{target}, oversized={oversized}: invalid probe was accepted"
    );
}

#[cfg(unix)]
#[test]
fn file_node_version_probe_has_a_deadline() {
    assert_bounded_node_probe(true, false);
}
#[cfg(unix)]
#[test]
fn file_node_version_probe_has_a_stdout_limit() {
    assert_bounded_node_probe(true, true);
}
#[cfg(unix)]
#[test]
fn engine_node_version_probe_has_a_deadline() {
    assert_bounded_node_probe(false, false);
}
#[cfg(unix)]
#[test]
fn engine_node_version_probe_has_a_stdout_limit() {
    assert_bounded_node_probe(false, true);
}

#[cfg(unix)]
#[test]
fn exec_forwards_stop_signals_before_escalating_unresponsive_descendants() {
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let project = TempProject::empty(r#"{"name":"graceful-exec","version":"1.0.0"}"#);
        project.write_file("entry.js", r#"
const fs=require('fs');
const c=require('child_process').spawn(process.execPath,['-e',`process.on('SIGINT',()=>{});process.on('SIGTERM',()=>{});setTimeout(()=>process.exit(0),30000);process.send('ready');`],{stdio:['ignore','ignore','ignore','ipc']});
for(const signal of ['SIGINT','SIGTERM']) process.on(signal,()=>{fs.writeFileSync('.lpm/cleanup.txt',signal);process.exit(0);});
c.once('message',()=>{fs.writeFileSync('.lpm/pids.tmp',JSON.stringify([process.pid,c.pid]));fs.renameSync('.lpm/pids.tmp','.lpm/pids.json');});
setTimeout(()=>process.exit(0),30000);
"#);
        let mut process = ExecFixtureProcess::spawn(&project, &["entry.js"]);
        process.wait_until(|| project.file_exists(".lpm/pids.json"));
        let pids: Vec<u32> = serde_json::from_str(&project.read_file(".lpm/pids.json")).unwrap();
        process.descendants = pids
            .iter()
            .map(|pid| (*pid, exec_fixture_identity(*pid).unwrap()))
            .collect();
        process.signal(signal);
        assert!(
            process.exits_within(Duration::from_secs(5)),
            "exec did not stop"
        );
        assert_eq!(
            project.read_file(".lpm/cleanup.txt"),
            if signal == libc::SIGINT {
                "SIGINT"
            } else {
                "SIGTERM"
            }
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while exec_fixture_identity(pids[1]).as_ref() == Some(&process.descendants[1].1)
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_ne!(
            exec_fixture_identity(pids[1]).as_ref(),
            Some(&process.descendants[1].1),
            "unresponsive descendant survived"
        );
    }
}

#[test]
fn typescript_alias_wildcard_requires_nonoverlapping_prefix_and_suffix() {
    let project = TempProject::empty(r#"{"name":"alias-overlap","version":"1.0.0"}"#);
    project.write_file(
        "entry.ts",
        "import {value} from '@x/a'; console.log(value);",
    );
    project.write_file("correct/a.ts", "export const value: string = 'ALIAS_OK';");
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@x/*":["correct/*"],"@x/a*a":["missing/*"]}}}"#,
    );
    let output = lpm(&project).arg("entry.ts").output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("ALIAS_OK"));
}

#[cfg(unix)]
#[test]
fn source_watch_follows_repointed_symlinks_and_their_new_external_target() {
    let project = TempProject::empty(r#"{"name":"symlink-watch","version":"1.0.0"}"#);
    let external = tempfile::tempdir().unwrap();
    let source =
        |value| format!("require('fs').writeFileSync(process.cwd()+'/.lpm/result.txt','{value}');");
    project.write_file_and_sync("first.js", &source("first"));
    std::fs::write(external.path().join("second.js"), source("second-v1")).unwrap();
    let entry = project.path().join("entry.js");
    std::os::unix::fs::symlink(project.path().join("first.js"), &entry).unwrap();
    let result =
        || std::fs::read_to_string(project.path().join(".lpm/result.txt")).unwrap_or_default();
    let mut process = ExecFixtureProcess::spawn(&project, &["entry.js", "--watch"]);
    process.wait_until(|| result() == "first");
    project.write_file_and_sync("first.js", &source("watch-ready"));
    process.wait_until(|| result() == "watch-ready");
    std::fs::remove_file(&entry).unwrap();
    std::os::unix::fs::symlink(external.path().join("second.js"), &entry).unwrap();
    process.wait_until(|| result() == "second-v1");
    std::fs::write(external.path().join("second.js"), source("second-v2")).unwrap();
    process.wait_until(|| result() == "second-v2");
}

#[test]
fn typescript_alias_substitution_preserves_literal_dollar_sequences() {
    for name in ["$&", "$$", "$`", "$'"] {
        let project = TempProject::empty(r#"{"name":"literal-alias","version":"1.0.0"}"#);
        project.write_file(
            "tsconfig.json",
            r#"{"compilerOptions":{"paths":{"@x/*":["right/*"]}}}"#,
        );
        project.write_file(
            &format!("right/{name}.ts"),
            "export const value = 'LITERAL_OK';",
        );
        project.write_file(
            "entry.ts",
            &format!(
                "import {{value}} from {}; console.log(value);",
                serde_json::to_string(&format!("@x/{name}")).unwrap()
            ),
        );
        let output = lpm(&project).arg("entry.ts").output().unwrap();
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("LITERAL_OK"));
    }
}

#[cfg(unix)]
#[test]
fn typescript_alias_targets_ignore_multiple_wildcards() {
    let project = TempProject::empty(r#"{"name":"invalid-alias-target","version":"1.0.0"}"#);
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@x/*":["wrong/*-*.ts","right/*.ts"]}}}"#,
    );
    project.write_file("wrong/value-*.ts", "export const value = 'WRONG_TARGET';");
    project.write_file("right/value.ts", "export const value = 'VALID_TARGET';");
    project.write_file(
        "entry.ts",
        "import {value} from '@x/value'; console.log(value);",
    );
    let output = lpm(&project).arg("entry.ts").output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("VALID_TARGET"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// PATH with a fake `npm` first, so shims exist and anything they hand to
/// the real binary is visible without depending on the host's npm.
fn path_with_fake_npm(project: &TempProject) -> std::ffi::OsString {
    let bin = project.home().join("fake-npm-bin");
    std::fs::create_dir_all(&bin).unwrap();
    if cfg!(windows) {
        std::fs::write(bin.join("npm.cmd"), "@echo fake-npm %*\r\n").unwrap();
    } else {
        let npm = bin.join("npm");
        std::fs::write(&npm, "#!/bin/sh\necho \"fake-npm $*\"\n").unwrap();
        make_executable(&npm);
    }
    std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap()
}

/// A process started without a shell, like Node's `spawnSync("npm")`,
/// finds only `.com` and `.exe` files on Windows, so it reaches the shim
/// directory's `.exe` launcher rather than its `.cmd` shim. Both the fake
/// npm here and a real npm install are `npm.cmd`, so without the launcher
/// the spawn fails.
#[cfg(windows)]
#[test]
fn exec_tool_spawning_npm_without_a_shell_on_windows_is_routed_through_lpm() {
    let project = TempProject::empty(r#"{"name":"exec-pm-windows","version":"1.0.0"}"#);
    project.write_file("sub/package.json", r#"{"name":"sub","version":"1.0.0"}"#);
    project.write_file(
        "spawn-npm.js",
        r#"const { spawnSync } = require("node:child_process");
for (const [cwd, args] of [["sub", ["install"]], [".", ["--version"]]]) {
  const result = spawnSync("npm", args, { cwd, stdio: "inherit" });
  if (result.error) {
    console.error(`spawn failed: ${result.error.message}`);
    process.exit(1);
  }
  if (result.status !== 0) process.exit(result.status ?? 1);
}
"#,
    );
    write_fake_local_bin(
        &project,
        "spawn-npm",
        "",
        "@echo off\r\nnode \"%~dp0..\\..\\spawn-npm.js\"\r\n",
    );

    let output = lpm(&project)
        .env("PATH", path_with_fake_npm(&project))
        .args(["exec", "spawn-npm"])
        .timeout(std::time::Duration::from_secs(120))
        .output()
        .expect("failed to run project-local binary via lpm exec");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(project.path().join("sub/lpm.lock").is_file(), "{stderr}");
    assert!(stdout.contains("fake-npm --version"), "{stdout}");
    assert!(
        stderr.contains("npm install  →  handled by lpm install  (in sub)"),
        "{stderr}"
    );
    assert!(
        stderr.contains("npm --version  →  ran npm directly  (in .)"),
        "{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn exec_tool_installs_run_through_lpm_and_other_package_manager_commands_run_unchanged() {
    let project = TempProject::empty(r#"{"name":"exec-pm-test","version":"1.0.0"}"#);
    project.write_file("sub/package.json", r#"{"name":"sub","version":"1.0.0"}"#);
    project.write_file(
        "npm-owned/package.json",
        r#"{"name":"npm-owned","version":"1.0.0"}"#,
    );
    project.write_file(
        "npm-owned/package-lock.json",
        r#"{"name":"npm-owned","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"npm-owned","version":"1.0.0"}}}"#,
    );
    write_fake_local_bin(
        &project,
        "setup-sub",
        "#!/bin/sh\nset -e\necho \"agent=$npm_config_user_agent\"\n(cd sub && npm install)\n(cd npm-owned && npm install --offline --no-audit --no-fund)\nnpm --version\nenv -i PATH=\"$PATH\" npm --version\n",
        "",
    );

    let output = lpm(&project)
        .env("PATH", path_with_fake_npm(&project))
        .args(["exec", "setup-sub"])
        .timeout(std::time::Duration::from_secs(60))
        .output()
        .expect("failed to run project-local binary via lpm exec");

    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(project.path().join("sub/lpm.lock").is_file());
    assert!(!project.path().join("sub/package-lock.json").exists());
    assert!(
        !project.path().join("npm-owned/lpm.lock").exists(),
        "a project npm owns keeps npm's lockfile only"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("agent=lpm/"), "{stdout}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.matches("fake-npm --version").count() == 2,
        "both version queries reach the real npm, with or without the session environment: {stdout}"
    );
    assert!(
        stdout.contains("fake-npm install --offline --no-audit --no-fund"),
        "{stdout}"
    );
    assert!(
        stderr.contains("setup-sub ran 3 package-manager commands"),
        "the stripped-environment call is not logged: {stderr}"
    );
    assert!(
        stderr.contains(
            "npm install --offline --no-audit --no-fund  →  ran npm directly because the project uses package-lock.json; its dependency scripts followed npm's rules, not LPM's  (in npm-owned)"
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains("npm install  →  handled by lpm install  (in sub)"),
        "{stderr}"
    );
    assert!(
        stderr.contains("npm --version  →  ran npm directly  (in .)"),
        "{stderr}"
    );
}

fn run_typescript_entry(project: &TempProject) -> std::process::Output {
    project.write_file(
        "scripts/a.ts",
        "import { value } from '@/value';\nconsole.log(`value=${value}`);\n",
    );
    lpm(project)
        .args(["scripts/a.ts"])
        .output()
        .expect("run a TypeScript file")
}

#[test]
fn exec_typescript_uses_paths_from_the_configs_tsconfig_extends() {
    let base = r#"{"compilerOptions":{"paths":{"@/*":["./lib/*"]}}}"#;
    for (case, files) in [
        (
            "relative without an extension, in another folder",
            vec![
                ("tsconfig.json", r#"{"extends":"./config/base"}"#),
                ("config/base.json", base),
                (
                    "config/lib/value.ts",
                    "export const value: string = 'found';",
                ),
            ],
        ),
        (
            "through a second file",
            vec![
                ("tsconfig.json", r#"{"extends":"./one.json"}"#),
                ("one.json", r#"{/* c */"extends":"./two.json",}"#),
                ("two.json", base),
                ("lib/value.ts", "export const value: string = 'found';"),
            ],
        ),
        (
            "a later entry of an array",
            vec![
                (
                    "tsconfig.json",
                    r#"{"extends":["./wrong.json","./right.json"]}"#,
                ),
                (
                    "wrong.json",
                    r#"{"compilerOptions":{"paths":{"@/*":["./wrong/*"]}}}"#,
                ),
                ("right.json", base),
                ("lib/value.ts", "export const value: string = 'found';"),
                ("wrong/value.ts", "export const value: string = 'wrong';"),
            ],
        ),
        (
            "a package whose main is other JSON",
            vec![
                ("tsconfig.json", r#"{"extends":"shared-config"}"#),
                (
                    "node_modules/shared-config/package.json",
                    r#"{"name":"shared-config","version":"1.0.0","main":"./data.json","tsconfig":"./base.json"}"#,
                ),
                ("node_modules/shared-config/data.json", "{}"),
                (
                    "node_modules/shared-config/base.json",
                    r#"{"compilerOptions":{"paths":{"@/*":["${configDir}/lib/*"]}}}"#,
                ),
                ("lib/value.ts", "export const value: string = 'found';"),
            ],
        ),
        (
            "a package",
            vec![
                ("tsconfig.json", r#"{"extends":"@acme/tsconfig"}"#),
                (
                    "node_modules/@acme/tsconfig/package.json",
                    r#"{"name":"@acme/tsconfig","version":"1.0.0"}"#,
                ),
                (
                    "node_modules/@acme/tsconfig/tsconfig.json",
                    r#"{"compilerOptions":{"paths":{"@/*":["${configDir}/lib/*"]}}}"#,
                ),
                ("lib/value.ts", "export const value: string = 'found';"),
            ],
        ),
        (
            "an inherited baseUrl",
            vec![
                (
                    "tsconfig.json",
                    r#"{"extends":"./config/base.json","compilerOptions":{"paths":{"@/*":["lib/*"]}}}"#,
                ),
                (
                    "config/base.json",
                    r#"{"compilerOptions":{"baseUrl":".."}}"#,
                ),
                ("lib/value.ts", "export const value: string = 'found';"),
            ],
        ),
        (
            "a loop",
            vec![
                (
                    "tsconfig.json",
                    r#"{"extends":"./other.json","compilerOptions":{"paths":{"@/*":["./lib/*"]}}}"#,
                ),
                ("other.json", r#"{"extends":"./tsconfig.json"}"#),
                ("lib/value.ts", "export const value: string = 'found';"),
            ],
        ),
    ] {
        let project = TempProject::empty(r#"{"name":"exec-extends","version":"1.0.0"}"#);
        for (path, content) in files {
            project.write_file(path, content);
        }

        let output = run_typescript_entry(&project);

        let printed = String::from_utf8_lossy(&output.stdout);
        assert!(printed.contains("value=found"), "{case}: {output:?}");
    }
}

#[test]
fn exec_typescript_reads_a_tsconfig_that_many_others_extend_once() {
    let project = TempProject::empty(r#"{"name":"exec-diamond","version":"1.0.0"}"#);
    project.write_file("tsconfig.json", r#"{"extends":["./1.json","./1.json"]}"#);
    for level in 1..30 {
        project.write_file(
            &format!("{level}.json"),
            &format!(r#"{{"extends":["./{0}.json","./{0}.json"]}}"#, level + 1),
        );
    }
    project.write_file(
        "30.json",
        r#"{"compilerOptions":{"paths":{"@/*":["./lib/*"]}}}"#,
    );
    project.write_file("lib/value.ts", "export const value: string = 'found';");

    let output = run_typescript_entry(&project);

    assert!(
        String::from_utf8_lossy(&output.stdout).contains("value=found"),
        "{output:?}"
    );
}

#[test]
fn exec_typescript_names_a_tsconfig_it_cannot_use_once() {
    for (tsconfig, message) in [
        (r#"{"extends":"./missing.json"}"#, "./missing.json"),
        (r#"{"compilerOptions": "#, "could not read tsconfig.json"),
    ] {
        let project = TempProject::empty(r#"{"name":"exec-bad-config","version":"1.0.0"}"#);
        project.write_file("tsconfig.json", tsconfig);
        project.write_file(
            "scripts/a.ts",
            "const { spawnSync } = require('node:child_process');\nif (!process.env.CHILD) spawnSync(process.execPath, ['scripts/a.ts'], { stdio: 'inherit', env: { ...process.env, CHILD: '1' } });\n",
        );

        let output = lpm(&project).args(["scripts/a.ts"]).output().unwrap();

        assert!(output.status.success(), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(stderr.matches(message).count(), 1, "{stderr}");
    }
}
