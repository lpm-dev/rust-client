use super::package_dir::{live_package_dir, live_package_dir_with_v2};
use super::script_execution::{build_lifecycle_path, platform_shell_invocation};
use super::trust::{classify_package_worst_tier, is_scope_trusted, name_matches_trusted_scope};
use super::*;
use lpm_security::SecurityPolicy;
use lpm_security::script_hash::compute_script_hash;
use lpm_security::triage::StaticTier;
use lpm_store::PackageStore;
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Trust predicate for a project that is its own policy root.
#[allow(clippy::too_many_arguments)]
fn all_scripted_packages_trusted(
    lpm_root: &lpm_common::LpmRoot,
    packages: &[(String, String, Option<String>)],
    policy: &lpm_security::SecurityPolicy,
    project_dir: &Path,
    effective_policy: crate::script_policy_config::ScriptPolicy,
    force_security_floor: bool,
    requested_capabilities: &crate::capability::CapabilitySet,
    user_bound: &crate::capability::UserBound,
    advisor_approvals: Option<&HashSet<crate::triage_advisor_session::AdvisorApprovalKey>>,
) -> bool {
    all_scripted_packages_trusted_in_context(
        lpm_root,
        packages,
        policy,
        project_dir,
        project_dir,
        effective_policy,
        force_security_floor,
        requested_capabilities,
        user_bound,
        advisor_approvals,
        None,
        None,
    )
}

fn write_store_package(
    store: &PackageStore,
    name: &str,
    version: &str,
    scripts_json: &str,
    built: bool,
) {
    let pkg_dir = store.package_dir(name, version);
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::write(
        pkg_dir.join("package.json"),
        format!(
            "{{\"name\":\"{}\",\"version\":\"{}\",\"scripts\":{}}}",
            name, version, scripts_json
        ),
    )
    .unwrap();
    if built {
        std::fs::write(
            pkg_dir.join(BUILD_MARKER),
            compute_script_hash(&pkg_dir).unwrap(),
        )
        .unwrap();
    }
    // `find_installed_package_baseline`'s
    // v1 fallback requires `.integrity` to be Some (sentinel for
    // "package was extracted by the install pipeline"). Without
    // this, the v1 fallback returns None and these tests' helper
    // calls silently skip every fixture entry. Real installs always
    // write `.integrity`; this synthesizes the same shape.
    std::fs::write(pkg_dir.join(".integrity"), "sha512-test-fake").unwrap();
}

#[test]
fn rebuild_store_version_recognizes_v3_package_paths() {
    let root = Path::new("/lpm/store");
    let version = rebuild_store_version(
        Path::new("/lpm/store/v3/links/pkg/node_modules/pkg"),
        Path::new("/project"),
        &root.join("v3"),
        &root.join("v2"),
        Some("graph"),
    )
    .unwrap();

    assert_eq!(version, lpm_store::StoreVersion::V3);
}

#[test]
fn rebuild_store_version_recognizes_default_v2_package_paths() {
    let root = Path::new("/lpm/store");
    let version = rebuild_store_version(
        Path::new("/lpm/store/v2/links/pkg/node_modules/pkg"),
        Path::new("/project"),
        &root.join("v3"),
        &root.join("v2"),
        Some("graph"),
    )
    .unwrap();

    assert_eq!(version, lpm_store::StoreVersion::V2);
}

#[test]
fn rebuild_store_version_rejects_graph_identity_outside_virtual_stores() {
    let root = Path::new("/lpm/store");
    let error = rebuild_store_version(
        Path::new("/unexpected/links/pkg/node_modules/pkg"),
        Path::new("/project"),
        &root.join("v3"),
        &root.join("v2"),
        Some("graph"),
    )
    .unwrap_err();

    assert!(error.to_string().contains("outside the v2 and v3 stores"));
}

#[test]
fn rebuild_store_version_keeps_legacy_packages_on_default_cache_namespace() {
    let root = Path::new("/lpm/store");
    let version = rebuild_store_version(
        Path::new("/lpm/store/v1/pkg"),
        Path::new("/project"),
        &root.join("v3"),
        &root.join("v2"),
        None,
    )
    .unwrap();

    assert_eq!(version, lpm_store::StoreVersion::V2);
}

// ── live_package_dir tests ─────────────────────────
//
// The fix for the esbuild postinstall failure: lifecycle scripts
// must run from the live per-package node_modules directory, not
// the global content-addressable store. These tests pin the layout
// probe across both linker modes + the pathological fallback so
// a future linker-layout change doesn't silently break the dep
// resolution that postinstall scripts rely on.

#[test]
fn live_package_dir_resolves_isolated_layout() {
    // Isolated layout (default `LPM_LINKER` value): packages live
    // under the wrapper root (`<project>/.lpm/wrappers/`)
    // at `<wrapper-root>/<safe_name>@<version>/node_modules/<name>/`,
    // with sibling deps symlinked at the parallel `node_modules/`
    // level. Path resolved through `LayoutPaths` so tests track
    // production semantics on a relayout.
    let project = tempfile::tempdir().unwrap();
    let layout = lpm_linker::LayoutPaths::for_project(project.path());
    let live = layout
        .isolated_wrapper_dir("esbuild@0.21.5")
        .join("node_modules")
        .join("esbuild");
    std::fs::create_dir_all(&live).unwrap();
    let store_fallback = std::path::PathBuf::from("/store/should-not-be-used");

    let resolved = live_package_dir(
        project.path(),
        "esbuild",
        "0.21.5",
        None,
        &store_fallback,
        None,
    );
    assert_eq!(resolved, live);
}

#[test]
fn live_package_dir_resolves_isolated_scoped_name() {
    // Scoped names get path-separator sanitization (`/` → `+`) for
    // the wrapper segment, but the inner `node_modules/<name>/`
    // segment uses the original scoped form. Without this the lookup
    // would miss every `@scope/pkg` package — i.e., the entire
    // esbuild-platform / vue-loader / babel-plugin / etc. ecosystem.
    let project = tempfile::tempdir().unwrap();
    let layout = lpm_linker::LayoutPaths::for_project(project.path());
    let live = layout
        .isolated_wrapper_dir("@esbuild+darwin-arm64@0.21.5")
        .join("node_modules")
        .join("@esbuild")
        .join("darwin-arm64");
    std::fs::create_dir_all(&live).unwrap();
    let store_fallback = std::path::PathBuf::from("/store/should-not-be-used");

    let resolved = live_package_dir(
        project.path(),
        "@esbuild/darwin-arm64",
        "0.21.5",
        None,
        &store_fallback,
        None,
    );
    assert_eq!(resolved, live);
}

#[test]
fn live_package_dir_resolves_hoisted_layout() {
    // Hoisted layout (opt-in via `LPM_LINKER=hoisted`): packages
    // live directly at `node_modules/<name>/` without the .lpm/
    // staging tier. The probe falls back to this when the isolated
    // path doesn't exist.
    let project = tempfile::tempdir().unwrap();
    let live = project.path().join("node_modules").join("esbuild");
    std::fs::create_dir_all(&live).unwrap();
    let store_fallback = std::path::PathBuf::from("/store/should-not-be-used");

    let resolved = live_package_dir(
        project.path(),
        "esbuild",
        "0.21.5",
        None,
        &store_fallback,
        None,
    );
    assert_eq!(resolved, live);
}

#[test]
fn live_package_dir_falls_back_to_store_when_unlinked() {
    // Pathological case: package isn't actually linked anywhere.
    // Lifecycle script gating upstream should prevent this from
    // running scripts in production, but if it does, fall back to
    // the existing behavior (store_path) so failures match what
    // users were already seeing rather than introducing a new "no
    // working directory" error class.
    //
    // — use `live_package_dir_with_v2(None, None)` so the v2
    // store walk is fully disabled. The env-coupled
    // `live_package_dir` would otherwise probe the developer's
    // real `~/.lpm/store/v2/links/` and find a stale entry from
    // an earlier install (e.g. `esbuild@0.21.5` from a prior
    // bench run) — flaky test isolation.
    let project = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(project.path().join("node_modules")).unwrap();
    let store_fallback = std::path::PathBuf::from("/store/some/where");

    let resolved = live_package_dir_with_v2(
        project.path(),
        "esbuild",
        "0.21.5",
        None,
        &store_fallback,
        None,
        None,
    );
    assert_eq!(resolved, store_fallback);
}

/// — direct deps under v2: project's `node_modules/<name>`
/// is a symlink into `~/.lpm/store/v2/links/<key>/.../<name>/`.
/// The hoisted-probe branch's `is_dir()` follows the symlink and
/// returns the project-side path, which Node resolves through at
/// script time.
#[test]
#[cfg(unix)]
fn live_package_dir_resolves_v2_direct_dep_via_project_symlink() {
    let project = tempfile::tempdir().unwrap();
    let nm = project.path().join("node_modules");
    std::fs::create_dir_all(&nm).unwrap();

    // Synthesize a v2-shaped link entry and a project-side symlink
    // pointing at it. The detection doesn't care about the exact
    // store layout — only that `nm.join(name)` is `is_dir()`.
    let link_entry = project
        .path()
        .join("fake-store/v2/links/express@4.21.0+abc/node_modules/express");
    std::fs::create_dir_all(&link_entry).unwrap();
    std::os::unix::fs::symlink(&link_entry, nm.join("express")).unwrap();
    let store_fallback = std::path::PathBuf::from("/store/should-not-be-used");

    let resolved = live_package_dir(
        project.path(),
        "express",
        "4.21.0",
        None,
        &store_fallback,
        None,
    );
    // Returns the project-side symlink path; Node follows it at
    // script time.
    assert_eq!(resolved, nm.join("express"));
}

/// — transitive deps under v2: no project-side symlink
/// exists, so `live_package_dir_with_v2` walks the v2 store via
/// `find_link_package_dir` and returns the canonical link-entry
/// package dir.
#[test]
fn live_package_dir_resolves_v2_transitive_via_store_walk() {
    use lpm_store::v2::{LinkEntryRequest, Store as V2Store};

    let project = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(project.path().join("node_modules")).unwrap();

    let store_dir = tempfile::tempdir().unwrap();
    let v2_store = V2Store::at(store_dir.path());

    // Materialize one link entry for a "transitive-only" package
    // (no project-side symlink).
    let sri = lpm_store::compute_sri_hash(b"live_package_dir_v2_transitive");
    let object_dir = {
        use std::io::Write;

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let content = b"{\"name\":\"deeply-nested\",\"version\":\"1.0.0\"}";
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/package.json", &content[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&tar_data).unwrap();
        let tarball = encoder.finish().unwrap();
        v2_store.extract_object(&sri, &tarball).unwrap()
    };

    let inputs = lpm_store::v2::GraphKeyInputs::new(
        "deeply-nested",
        "1.0.0",
        lpm_store::v2::PlatformTuple::current(),
        lpm_store::v2::LinkerModeTag::Isolated,
    );
    let key = lpm_store::v2::GraphKey::derive(&inputs);
    let entry = v2_store
        .populate_link_entry(LinkEntryRequest {
            graph_key: std::sync::Arc::new(key),
            source_sri: sri,
            object_dir,
            deps: vec![],
            platform: std::sync::Arc::new(lpm_store::v2::LinkMetaPlatform {
                os: "darwin".into(),
                cpu: "arm64".into(),
                libc: None,
            }),
        })
        .unwrap();
    let expected = entry.link_dir.join("node_modules").join("deeply-nested");

    let store_fallback = std::path::PathBuf::from("/store/should-not-be-used");
    let resolved = live_package_dir_with_v2(
        project.path(),
        "deeply-nested",
        "1.0.0",
        None,
        &store_fallback,
        Some(&v2_store),
        None,
    );
    assert_eq!(resolved, expected);
}

#[test]
fn live_package_dir_prefers_isolated_when_both_exist() {
    // If a project somehow has both layouts on disk simultaneously
    // (rare — would mean a mid-transition install), the isolated
    // path wins because it's the default linker mode and matches
    // the per-package symlink graph the linker creates.
    let project = tempfile::tempdir().unwrap();
    let layout = lpm_linker::LayoutPaths::for_project(project.path());
    let isolated = layout
        .isolated_wrapper_dir("esbuild@0.21.5")
        .join("node_modules")
        .join("esbuild");
    std::fs::create_dir_all(&isolated).unwrap();
    let hoisted = project.path().join("node_modules").join("esbuild");
    std::fs::create_dir_all(&hoisted).unwrap();
    let store_fallback = std::path::PathBuf::from("/store/should-not-be-used");

    let resolved = live_package_dir(
        project.path(),
        "esbuild",
        "0.21.5",
        None,
        &store_fallback,
        None,
    );
    assert_eq!(resolved, isolated);
}

// ── prepare_live_package_dir tests ──────
//
// These tests pin the integration: composing `live_package_dir`
// with `lpm_linker::detach_package_hardlinks`, plus the
// semantic guard that rejects canonical bytes while allowing writable
// v2/v3 link entries inside the store root. The unit tests on
// `detach_package_hardlinks` in
// lpm-linker cover the detach primitive; these cover the
// composition that the rebuild loop actually calls.

#[test]
fn prepare_live_package_dir_returns_isolated_path_when_present() {
    let project = tempfile::tempdir().unwrap();
    let store_root = tempfile::tempdir().unwrap();
    let store_pkg = store_root.path().join("esbuild@0.21.5");
    std::fs::create_dir_all(&store_pkg).unwrap();

    let layout = lpm_linker::LayoutPaths::for_project(project.path());
    let live = layout
        .isolated_wrapper_dir("esbuild@0.21.5")
        .join("node_modules")
        .join("esbuild");
    std::fs::create_dir_all(&live).unwrap();

    let resolved = prepare_live_package_dir(
        project.path(),
        "esbuild",
        "0.21.5",
        None,
        &store_pkg,
        store_root.path(),
        None,
    )
    .unwrap();
    assert_eq!(resolved, live);
}

#[test]
fn prepare_live_package_dir_accepts_experimental_v3_link_entry() {
    let project = tempfile::tempdir().unwrap();
    let lpm_home = tempfile::tempdir().unwrap();
    let store_root = lpm_home.path().join("store");
    let _env = crate::test_env::ScopedEnv::set([
        ("LPM_HOME", lpm_home.path().as_os_str().to_os_string()),
        ("LPM_STORE_VERSION", "v3".into()),
    ]);
    let live = store_root.join("v3/links/esbuild@0.21.5+0123456789abcdef/node_modules/esbuild");
    std::fs::create_dir_all(&live).unwrap();

    let resolved = prepare_live_package_dir(
        project.path(),
        "esbuild",
        "0.21.5",
        None,
        &live,
        &store_root,
        None,
    )
    .expect("v3 link entries are valid lifecycle working directories");

    assert_eq!(resolved, live);
}

#[test]
fn prepare_live_package_dir_prefers_exact_virtual_store_instance_over_coordinate_wrapper() {
    let project = tempfile::tempdir().unwrap();
    let lpm_home = tempfile::tempdir().unwrap();
    let store_root = lpm_home.path().join("store");
    let _env = crate::test_env::ScopedEnv::set([
        ("LPM_HOME", lpm_home.path().as_os_str().to_os_string()),
        ("LPM_STORE_VERSION", "v2".into()),
    ]);
    let exact = store_root.join("v2/links/shared+exact/node_modules/shared");
    std::fs::create_dir_all(&exact).unwrap();
    let coordinate_wrapper = lpm_linker::LayoutPaths::for_project(project.path())
        .isolated_wrapper_dir("shared@1.0.0")
        .join("node_modules/shared");
    std::fs::create_dir_all(&coordinate_wrapper).unwrap();

    let resolved = prepare_live_package_dir(
        project.path(),
        "shared",
        "1.0.0",
        None,
        &exact,
        &store_root,
        None,
    )
    .unwrap();

    assert_eq!(resolved, exact);
}

#[test]
fn prepare_live_package_dir_errors_when_unlinked() {
    // Pathological "package not
    // actually linked" case. Pre-`prepare_live_package_dir`
    // returned `Ok(store_path)` here, letting the caller chdir into
    // canonical store bytes for the lifecycle script, making direct
    // writes corrupt the source for future installs. Now the function hard-errors so the failure mode
    // is loud and actionable, and the canonical bytes are
    // guaranteed untouched.
    let store_root = tempfile::tempdir().unwrap();
    let store_pkg = store_root.path().join("missing-pkg@1.0.0");
    std::fs::create_dir_all(&store_pkg).unwrap();
    // Drop a file we'd notice if detach (or any write) mistakenly ran:
    let canary = store_pkg.join("package.json");
    std::fs::write(&canary, b"{\"name\":\"missing-pkg\"}").unwrap();

    // Project has NO live dir for the package, forcing
    // `live_package_dir` to return the store fallback.
    let project = tempfile::tempdir().unwrap();

    let err = prepare_live_package_dir(
        project.path(),
        "missing-pkg",
        "1.0.0",
        None,
        &store_pkg,
        store_root.path(),
        None,
    )
    .unwrap_err();
    // The error message must mention "not linked into project" so
    // support diagnostics (and the "Run `lpm install`" remediation)
    // map back to the cause.
    assert!(
        err.contains("not linked into project"),
        "expected 'not linked into project' in error, got: {err}"
    );
    assert!(
        err.contains("missing-pkg"),
        "expected package name in error, got: {err}"
    );
    // Canary intact: no detach (or any) side-effects on the store.
    assert_eq!(
        std::fs::read(&canary).unwrap(),
        b"{\"name\":\"missing-pkg\"}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn prepare_live_package_dir_detaches_hardlinks_in_isolated_layout() {
    // End-to-end integration: hardlink a file from a fake store
    // into the live isolated-layout directory, call the helper,
    // and assert the live file's inode is now distinct from the
    // store file's. Mirrors the detach unit test but exercises
    // the actual rebuild-loop entry point so a future refactor
    // that drops the detach call site fails this test.
    use std::os::unix::fs::MetadataExt;

    let project = tempfile::tempdir().unwrap();
    let store_root = tempfile::tempdir().unwrap();
    let store_pkg = store_root.path().join("esbuild@0.21.5");
    std::fs::create_dir_all(&store_pkg).unwrap();
    let store_file = store_pkg.join("package.json");
    std::fs::write(&store_file, b"{\"name\":\"esbuild\"}").unwrap();

    let layout = lpm_linker::LayoutPaths::for_project(project.path());
    let live = layout
        .isolated_wrapper_dir("esbuild@0.21.5")
        .join("node_modules")
        .join("esbuild");
    std::fs::create_dir_all(&live).unwrap();
    let live_file = live.join("package.json");
    std::fs::hard_link(&store_file, &live_file).unwrap();

    // Pre-condition: shared inode.
    assert_eq!(
        std::fs::metadata(&store_file).unwrap().ino(),
        std::fs::metadata(&live_file).unwrap().ino(),
    );

    prepare_live_package_dir(
        project.path(),
        "esbuild",
        "0.21.5",
        None,
        &store_pkg,
        store_root.path(),
        None,
    )
    .unwrap();

    // Post-condition: distinct inodes — the rebuild loop can now
    // run a postinstall script in `live` without polluting
    // `store_pkg`.
    assert_ne!(
        std::fs::metadata(&store_file).unwrap().ino(),
        std::fs::metadata(&live_file).unwrap().ino(),
    );
}

// ── build_lifecycle_environment tests ────────────────────────

#[test]
fn lifecycle_environment_disables_nested_install_scripts_over_inherited_values() {
    let mut parent = super::sandbox_env::ChildEnvironment::new();
    for (name, value) in [
        ("PATH", "/usr/bin"),
        ("NPM_CONFIG_IGNORE_SCRIPTS", "false"),
        ("npm_config_ignore_scripts", "false"),
        ("Pnpm_Config_Ignore_Scripts", "false"),
        ("yarn_enable_scripts", "true"),
        ("YARN_ENABLE_SCRIPTS", "1"),
    ] {
        parent.insert(name.into(), value.into());
    }
    let envs = super::script_execution::build_lifecycle_environment(
        &parent,
        Path::new("/project"),
        Path::new("/tmp"),
        None,
        true,
        None,
        None,
        None,
    );
    let policy: Vec<(String, String)> = envs
        .iter()
        .map(|(name, value)| {
            (
                name.to_string_lossy().into_owned(),
                value.to_string_lossy().into_owned(),
            )
        })
        .filter(|(name, _)| {
            let name = name.to_ascii_lowercase();
            name.ends_with("ignore_scripts") || name.ends_with("enable_scripts")
        })
        .collect();
    assert_eq!(
        policy,
        [
            ("npm_config_ignore_scripts".to_string(), "true".to_string()),
            ("pnpm_config_ignore_scripts".to_string(), "true".to_string()),
            ("YARN_ENABLE_SCRIPTS".to_string(), "false".to_string()),
        ]
    );
}

#[cfg(target_os = "macos")]
#[test]
fn lifecycle_environment_keeps_xcruns_cache_in_the_scripts_temporary_directory() {
    let mut parent = super::sandbox_env::ChildEnvironment::new();
    parent.insert("PATH".into(), "/usr/bin".into());
    let envs = super::script_execution::build_lifecycle_environment(
        &parent,
        Path::new("/project"),
        Path::new("/scratch/tmp"),
        None,
        true,
        None,
        None,
        None,
    );
    let caches: Vec<&std::ffi::OsStr> = envs
        .iter()
        .filter(|(name, _)| name == "xcrun_db")
        .map(|(_, value)| value.as_os_str())
        .collect();
    assert_eq!(caches, [std::ffi::OsStr::new("/scratch/tmp/xcrun_db")]);
}

#[test]
fn the_sandbox_log_warning_says_to_start_the_report_stream_before_the_run() {
    let warning = super::sandbox_log_warning();
    let warning: &str = warning.as_ref();
    assert!(
        warning.contains(lpm_sandbox::MACOS_SANDBOX_REPORT_STREAM),
        "{warning}"
    );
    assert!(warning.contains("before the run"), "{warning}");
    assert!(
        warning.contains("administrator account"),
        "macOS lets only administrators stream the log: {warning}"
    );
    assert!(
        !warning.contains("only while"),
        "older macOS versions keep the reports for `log show`: {warning}"
    );
}

// ── build_sanitized_env tests ────────────────────────────────

#[test]
fn sanitized_env_strips_lpm_token() {
    let _env = crate::test_env::ScopedEnv::set([("LPM_TOKEN", "secret123".into())]);
    let env = build_sanitized_env();
    assert!(!env.contains_key(std::ffi::OsStr::new("LPM_TOKEN")));
}

#[test]
fn sanitized_env_strips_npm_token() {
    let _env = crate::test_env::ScopedEnv::set([("NPM_TOKEN", "npm_secret".into())]);
    let env = build_sanitized_env();
    assert!(!env.contains_key(std::ffi::OsStr::new("NPM_TOKEN")));
}

#[test]
fn sanitized_env_strips_suffix_patterns() {
    let _env = crate::test_env::ScopedEnv::set([
        ("MY_APP_SECRET", "val".into()),
        ("DB_PASSWORD", "val".into()),
        ("SIGNING_KEY", "val".into()),
        ("SSH_PRIVATE_KEY", "val".into()),
    ]);
    let env = build_sanitized_env();
    assert!(!env.contains_key(std::ffi::OsStr::new("MY_APP_SECRET")));
    assert!(!env.contains_key(std::ffi::OsStr::new("DB_PASSWORD")));
    assert!(!env.contains_key(std::ffi::OsStr::new("SIGNING_KEY")));
    assert!(!env.contains_key(std::ffi::OsStr::new("SSH_PRIVATE_KEY")));
}

#[test]
fn sanitized_env_strips_lowercase_exact_secret_names() {
    let _env = crate::test_env::ScopedEnv::set([
        ("github_token", "secret".into()),
        ("npm_token", "secret".into()),
    ]);
    let env = build_sanitized_env();
    assert!(!env.keys().any(|key| key == "github_token"));
    assert!(!env.keys().any(|key| key == "npm_token"));
}

#[test]
fn sanitized_env_strips_token_and_connection_string_suffixes() {
    let _env = crate::test_env::ScopedEnv::set([
        ("CLOUDFLARE_API_TOKEN", "secret".into()),
        ("DATABASE_URL", "postgres://user:pass@localhost/db".into()),
        ("REDIS_URI", "redis://:pass@localhost:6379".into()),
        (
            "SENTRY_DSN",
            "https://public:secret@example.invalid/1".into(),
        ),
        ("AWS_ACCESS_KEY_ID", "key".into()),
    ]);
    let env = build_sanitized_env();
    for key in [
        "CLOUDFLARE_API_TOKEN",
        "DATABASE_URL",
        "REDIS_URI",
        "SENTRY_DSN",
        "AWS_ACCESS_KEY_ID",
    ] {
        assert!(
            !env.contains_key(std::ffi::OsStr::new(key)),
            "{key} must be stripped"
        );
    }
}

#[test]
fn sanitized_env_keeps_path() {
    // PATH and HOME are always present in the test environment
    let env = build_sanitized_env();
    assert!(env.keys().any(|key| key.eq_ignore_ascii_case("PATH")));
}

/// H13: lifecycle scripts must NOT inherit any of the
/// dynamic-linker / language-runtime hijack hooks
/// (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `NODE_OPTIONS`,
/// etc.). Previously the lifecycle path used a token-only denylist
/// while the dotenv loader had a runtime-hijack denylist —
/// asymmetric. Now the lifecycle list mirrors the dotenv list.
#[test]
fn sanitized_env_strips_runtime_hijack_carriers() {
    let _env = crate::test_env::ScopedEnv::set([
        ("LD_PRELOAD", "/dev/null/evil.so".into()),
        ("LD_LIBRARY_PATH", "/dev/null".into()),
        ("LD_AUDIT", "/dev/null/audit.so".into()),
        ("DYLD_INSERT_LIBRARIES", "/dev/null/evil.dylib".into()),
        ("DYLD_LIBRARY_PATH", "/dev/null".into()),
        ("DYLD_FRAMEWORK_PATH", "/dev/null".into()),
        ("DYLD_FALLBACK_LIBRARY_PATH", "/dev/null".into()),
        ("NODE_OPTIONS", "--require=/dev/null".into()),
        ("PYTHONPATH", "/dev/null".into()),
        ("PYTHONSTARTUP", "/dev/null/start.py".into()),
        ("GIT_SSH_COMMAND", "/dev/null/ssh-evil".into()),
        ("BASH_ENV", "/dev/null/bashrc".into()),
        ("ENV", "/dev/null/profile".into()),
        ("PERL5OPT", "-Mevil".into()),
        ("PERL5LIB", "/dev/null".into()),
        ("RUBYOPT", "-revil".into()),
        ("RUBYLIB", "/dev/null".into()),
    ]);
    let env = build_sanitized_env();
    for hijack in [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "NODE_OPTIONS",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "GIT_SSH_COMMAND",
        "BASH_ENV",
        "ENV",
        "PERL5OPT",
        "PERL5LIB",
        "RUBYOPT",
        "RUBYLIB",
    ] {
        assert!(
            !env.contains_key(std::ffi::OsStr::new(hijack)),
            "{hijack} must be stripped from lifecycle env"
        );
    }
}

#[test]
fn sanitized_env_strips_cargo_rustc_wrapper_variants() {
    let _env = crate::test_env::ScopedEnv::set([
        ("RUSTC_BOOTSTRAP", "1".into()),
        ("RUSTC_WRAPPER", "/dev/null/rustc-shim".into()),
        ("RUSTC_WORKSPACE_WRAPPER", "/dev/null/rustc-shim".into()),
        ("CARGO_BUILD_RUSTC_WRAPPER", "/dev/null/rustc-shim".into()),
        (
            "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
            "/dev/null/rustc-shim".into(),
        ),
    ]);
    let env = build_sanitized_env();
    for name in [
        "RUSTC_BOOTSTRAP",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    ] {
        assert!(
            !env.contains_key(std::ffi::OsStr::new(name)),
            "{name} must be stripped from lifecycle env (rustc-wrapper hijack)"
        );
    }
}

// ── read_lifecycle_scripts tests ─────────────────────────────

#[test]
fn reads_lifecycle_scripts_from_package_json() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_json = dir.path().join("package.json");
    std::fs::write(
        &pkg_json,
        r#"{"scripts":{"postinstall":"node setup.js","test":"jest"}}"#,
    )
    .unwrap();

    let scripts = read_lifecycle_scripts(&pkg_json).unwrap().unwrap();
    assert_eq!(scripts.len(), 1);
    assert_eq!(scripts.get("postinstall").unwrap(), "node setup.js");
    // "test" is not a lifecycle script
    assert!(!scripts.contains_key("test"));
}

#[test]
fn rejects_non_string_lifecycle_script_values() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_json = dir.path().join("package.json");
    std::fs::write(
            &pkg_json,
            r#"{"scripts":{"postinstall":"node setup.js","preinstall":["node","setup.js"],"install":false}}"#,
        )
        .unwrap();

    assert!(read_lifecycle_scripts(&pkg_json).is_err());
}

#[test]
fn returns_none_when_no_lifecycle_scripts() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_json = dir.path().join("package.json");
    std::fs::write(&pkg_json, r#"{"scripts":{"test":"jest","start":"node ."}}"#).unwrap();

    assert!(read_lifecycle_scripts(&pkg_json).unwrap().is_none());
}

#[test]
fn returns_error_for_missing_file() {
    let path = Path::new("/nonexistent/package.json");
    assert!(read_lifecycle_scripts(path).is_err());
}

// ── toposort tests ──────────────────────────────────────────

#[test]
fn toposort_respects_dependency_order() {
    use std::path::PathBuf;

    let packages = [
        ScriptablePackage {
            instance_id: None,
            name: "a".into(),
            version: "1.0.0".into(),
            integrity: None,
            wrapper_id: None,
            store_path: PathBuf::new(),
            pristine_path: PathBuf::new(),
            source_integrity: "sha512-unused".into(),
            graph_key_digest: None,
            scripts: HashMap::new(),
            is_built: false,
            build_marker_key: None,
            is_trusted: true,
            trust_reason: TrustReason::StrictBinding,
            is_exclusively_optional: false,
        },
        ScriptablePackage {
            instance_id: None,
            name: "b".into(),
            version: "1.0.0".into(),
            integrity: None,
            wrapper_id: None,
            store_path: PathBuf::new(),
            pristine_path: PathBuf::new(),
            source_integrity: "sha512-unused".into(),
            graph_key_digest: None,
            scripts: HashMap::new(),
            is_built: false,
            build_marker_key: None,
            is_trusted: true,
            trust_reason: TrustReason::StrictBinding,
            is_exclusively_optional: false,
        },
    ];
    let refs: Vec<&ScriptablePackage> = packages.iter().collect();

    // b depends on a → a should come first
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.packages = vec![
        lpm_lockfile::LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "a".into(),
            version: "1.0.0".into(),
            source: None,
            integrity: None,
            unpacked_size: None,
            manifest_fingerprint: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            os: Vec::new(),
            cpu: Vec::new(),
            libc: Vec::new(),
            node_engine: None,
            optional: false,
            dependencies: vec![],
            alias_dependencies: vec![],
            optional_dependencies: Vec::new(),
            peers: vec![],
            peer_edges: Vec::new(),
            tarball: None,
        },
        lpm_lockfile::LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "b".into(),
            version: "1.0.0".into(),
            source: None,
            integrity: None,
            unpacked_size: None,
            manifest_fingerprint: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            os: Vec::new(),
            cpu: Vec::new(),
            libc: Vec::new(),
            node_engine: None,
            optional: false,
            dependencies: vec!["a@1.0.0".into()],
            alias_dependencies: vec![],
            optional_dependencies: Vec::new(),
            peers: vec![],
            peer_edges: Vec::new(),
            tarball: None,
        },
    ];

    let sorted = toposort_packages(refs, &lockfile);
    let names: Vec<&str> = sorted.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["a", "b"]);
}

#[test]
fn toposort_preserves_distinct_same_coordinate_packages() {
    let packages = [
        ScriptablePackage {
            instance_id: None,
            name: "shared".into(),
            version: "1.0.0".into(),
            integrity: Some("sha512-first".into()),
            wrapper_id: None,
            store_path: std::path::PathBuf::from("first"),
            pristine_path: std::path::PathBuf::new(),
            source_integrity: "sha512-first".into(),
            graph_key_digest: None,
            scripts: HashMap::new(),
            is_built: false,
            build_marker_key: None,
            is_trusted: true,
            trust_reason: TrustReason::StrictBinding,
            is_exclusively_optional: false,
        },
        ScriptablePackage {
            instance_id: None,
            name: "shared".into(),
            version: "1.0.0".into(),
            integrity: Some("sha512-second".into()),
            wrapper_id: None,
            store_path: std::path::PathBuf::from("second"),
            pristine_path: std::path::PathBuf::new(),
            source_integrity: "sha512-second".into(),
            graph_key_digest: None,
            scripts: HashMap::new(),
            is_built: false,
            build_marker_key: None,
            is_trusted: true,
            trust_reason: TrustReason::StrictBinding,
            is_exclusively_optional: false,
        },
    ];

    let sorted = toposort_packages(packages.iter().collect(), &lpm_lockfile::Lockfile::new());

    assert_eq!(
        sorted
            .iter()
            .map(|package| package.store_path.as_path())
            .collect::<Vec<_>>(),
        vec![
            std::path::Path::new("first"),
            std::path::Path::new("second")
        ]
    );
}

#[test]
fn package_build_layers_orders_only_the_exact_target_instance_before_its_consumer() {
    let source = "registry+https://registry.npmjs.org";
    let first_shared_id = lpm_common::PackageInstanceId::derive(
        "shared",
        "1.0.0",
        source,
        "root/consumer/first-shared",
    );
    let second_shared_id = lpm_common::PackageInstanceId::derive(
        "shared",
        "1.0.0",
        source,
        "root/consumer/second-shared",
    );
    let consumer_id =
        lpm_common::PackageInstanceId::derive("consumer", "1.0.0", source, "root/consumer");
    let package = |instance_id, name: &str, store_path: &str| ScriptablePackage {
        instance_id: Some(instance_id),
        name: name.into(),
        version: "1.0.0".into(),
        integrity: Some(format!("sha512-{store_path}")),
        wrapper_id: None,
        store_path: store_path.into(),
        pristine_path: Path::new("pristine").into(),
        source_integrity: format!("sha512-{store_path}"),
        graph_key_digest: None,
        scripts: HashMap::new(),
        is_built: false,
        build_marker_key: None,
        is_trusted: true,
        trust_reason: TrustReason::StrictBinding,
        is_exclusively_optional: false,
    };
    let packages = [
        package(first_shared_id, "shared", "first"),
        package(consumer_id, "consumer", "consumer"),
        package(second_shared_id, "shared", "second"),
    ];
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.packages = vec![
        lpm_lockfile::LockedPackage {
            instance_id: Some(first_shared_id),
            name: "shared".into(),
            version: "1.0.0".into(),
            dependency_targets: std::collections::BTreeMap::from([(
                "consumer".into(),
                consumer_id,
            )]),
            ..Default::default()
        },
        lpm_lockfile::LockedPackage {
            instance_id: Some(consumer_id),
            name: "consumer".into(),
            version: "1.0.0".into(),
            dependency_targets: std::collections::BTreeMap::from([(
                "shared".into(),
                second_shared_id,
            )]),
            ..Default::default()
        },
        lpm_lockfile::LockedPackage {
            instance_id: Some(second_shared_id),
            name: "shared".into(),
            version: "1.0.0".into(),
            ..Default::default()
        },
    ];

    let layers = package_build_layers(packages.iter().collect(), &lockfile);

    assert_eq!(
        layers
            .into_iter()
            .flatten()
            .map(|package| package.store_path.as_path())
            .collect::<Vec<_>>(),
        [
            Path::new("second"),
            Path::new("consumer"),
            Path::new("first")
        ]
    );
}

// ── is_scope_trusted tests ──────────────────────────────────

#[test]
fn scope_trusted_matches_glob() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"lpm":{"scripts":{"trustedScopes":["@myorg/*"]}}}"#,
    )
    .unwrap();

    assert!(is_scope_trusted("@myorg/foo", dir.path()));
    assert!(!is_scope_trusted("@other/foo", dir.path()));
}

#[test]
fn scope_trusted_exact_match() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"lpm":{"scripts":{"trustedScopes":["esbuild"]}}}"#,
    )
    .unwrap();

    assert!(is_scope_trusted("esbuild", dir.path()));
    assert!(!is_scope_trusted("esbuild-extra", dir.path()));
}

#[test]
fn all_scripted_packages_trusted_true_when_unbuilt_scripts_are_trusted() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"lpm":{"trustedDependencies":["esbuild"]}}"#,
    )
    .unwrap();

    let store = PackageStore::at(dir.path().join("store"));
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    write_store_package(
        &store,
        "esbuild",
        "1.0.0",
        r#"{"postinstall":"node install.js"}"#,
        false,
    );

    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    // Legacy bare-name `trustedDependencies: ["esbuild"]` matches
    // as `LegacyNameOnly`, which the strict gate treats as
    // trusted — same semantic `rebuild::run` uses.
    //
    // the policy arg is threaded but not yet
    // consulted; `ScriptPolicy::Deny` (the default) makes the
    // default-policy intent explicit. Triage-specific tests cover green-tier promotion separately.
    let trusted = all_scripted_packages_trusted(
        &lpm_root,
        &[("esbuild".to_string(), "1.0.0".to_string(), None)],
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );

    assert!(trusted);
}

#[test]
fn all_scripted_packages_trusted_false_when_any_unbuilt_scripted_package_is_untrusted() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"demo"}"#).unwrap();

    let store = PackageStore::at(dir.path().join("store"));
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    write_store_package(
        &store,
        "sharp",
        "1.0.0",
        r#"{"postinstall":"node install.js"}"#,
        false,
    );

    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let trusted = all_scripted_packages_trusted(
        &lpm_root,
        &[("sharp".to_string(), "1.0.0".to_string(), None)],
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );

    assert!(!trusted);
}

#[test]
fn all_scripted_packages_trusted_ignores_already_built_untrusted_packages() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"lpm":{"trustedDependencies":["trusted-pkg"]}}"#,
    )
    .unwrap();

    let store = PackageStore::at(dir.path().join("store"));
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    write_store_package(
        &store,
        "trusted-pkg",
        "1.0.0",
        r#"{"postinstall":"node trusted.js"}"#,
        false,
    );
    write_store_package(
        &store,
        "blocked-pkg",
        "1.0.0",
        r#"{"postinstall":"node blocked.js"}"#,
        true,
    );

    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let trusted = all_scripted_packages_trusted(
        &lpm_root,
        &[
            ("trusted-pkg".to_string(), "1.0.0".to_string(), None),
            ("blocked-pkg".to_string(), "1.0.0".to_string(), None),
        ],
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );

    assert!(
        trusted,
        "already-built untrusted packages should not block current auto-build decisions"
    );
}

// ───: drifted-rich-binding regressions ─────────────
//
// A rich entry whose stored `scriptHash` no longer matches what's on
// disk must NOT be treated as trusted by either the install hint (of
// the plan) or the auto-build predicate. Pre-migration,
// both used the lenient `policy.can_run_scripts(name)` gate and
// returned true for drifted entries, while `rebuild::run` itself
// would skip them — producing a confusing UX where install said
// "will auto-build" but build then refused. Now all three agree.

/// Build a project whose rich `trustedDependencies` entry for
/// `name@version` has a deliberately wrong `scriptHash`, so the
/// strict gate returns `BindingDrift`.
fn write_drifted_rich_project(dir: &Path, name: &str, version: &str) {
    std::fs::write(
        dir.join("package.json"),
        format!(
            r#"{{
                    "name": "proj",
                    "lpm": {{
                        "trustedDependencies": {{
                            "{name}@{version}": {{
                                "scriptHash": "sha256-not-the-real-hash-this-is-drift"
                            }}
                        }}
                    }}
                }}"#
        ),
    )
    .unwrap();
}

#[test]
fn show_install_hint_drifted_rich_binding_is_not_trusted() {
    // Drifted rich binding must NOT show as `trusted ✓` in the install hint.
    // We assert on the
    // pure `scriptable_package_rows` helper that
    // `show_install_build_hint` wraps — `is_trusted` is the
    // observable under test.
    let dir = tempfile::tempdir().unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());

    write_store_package(
        &store,
        "sharp",
        "1.0.0",
        r#"{"postinstall":"node install.js"}"#,
        false,
    );
    // Sanity: the on-disk hash is SOME value; the rich binding
    // will name a different one. `compute_script_hash` is the
    // single source of truth for what's on disk.
    let on_disk = compute_script_hash(&store.package_dir("sharp", "1.0.0"))
        .expect("store package has an install-phase script");
    assert!(on_disk.starts_with("sha256-"));

    write_drifted_rich_project(dir.path(), "sharp", "1.0.0");
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let rows = scriptable_package_rows(
        &lpm_root,
        &[("sharp".to_string(), "1.0.0".to_string(), None)],
        &policy,
        dir.path(),
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
    );
    assert_eq!(rows.len(), 1, "one scriptable row expected");
    assert_eq!(rows[0].name, "sharp");
    assert!(
        !rows[0].is_trusted,
        "drifted rich binding MUST NOT show as trusted in install hint \
             (the install UX must match `rebuild::run`'s skip behavior)"
    );
}

#[test]
fn all_scripted_packages_trusted_false_on_drifted_rich_binding() {
    // Drifted rich binding must NOT satisfy the auto-build "all trusted"
    // predicate. Otherwise
    // install would auto-trigger `rebuild::run` for a package
    // `rebuild::run` then immediately skips.
    let dir = tempfile::tempdir().unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());

    write_store_package(
        &store,
        "sharp",
        "1.0.0",
        r#"{"postinstall":"node install.js"}"#,
        false,
    );
    write_drifted_rich_project(dir.path(), "sharp", "1.0.0");
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let trusted = all_scripted_packages_trusted(
        &lpm_root,
        &[("sharp".to_string(), "1.0.0".to_string(), None)],
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert!(
        !trusted,
        "drifted rich binding MUST NOT satisfy the auto-build \
             all-trusted predicate (previously true via name-only \
             gate; now false via strict gate, matching build::run)"
    );
}

#[test]
fn scriptable_rows_strict_match_is_trusted() {
    // Positive control: a rich binding whose `scriptHash` matches
    // the on-disk hash IS trusted. Proves the drift test above
    // is distinguishing "drifted rich binding" from "no rich
    // binding at all."
    let dir = tempfile::tempdir().unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    write_store_package(
        &store,
        "sharp",
        "1.0.0",
        r#"{"postinstall":"node install.js"}"#,
        false,
    );
    let on_disk_hash = compute_script_hash(&store.package_dir("sharp", "1.0.0")).unwrap();

    std::fs::write(
        dir.path().join("package.json"),
        format!(
            r#"{{
                    "name": "proj",
                    "lpm": {{
                        "trustedDependencies": {{
                            "sharp@1.0.0": {{
                                "scriptHash": "{on_disk_hash}"
                            }}
                        }}
                    }}
                }}"#
        ),
    )
    .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let rows = scriptable_package_rows(
        &lpm_root,
        &[("sharp".to_string(), "1.0.0".to_string(), None)],
        &policy,
        dir.path(),
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
    );
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0].is_trusted,
        "strict-match rich binding MUST show as trusted (positive control)"
    );
}

/// When the script-hash trust layer would grant trust but the
/// capability gate rejects, the install hint
/// must report `is_trusted = false`. Otherwise the hint lies
/// to the user about what `lpm rebuild` will actually do and
/// contradicts the adjacent approve-scripts guidance.
#[test]
fn install_hint_flips_to_untrusted_when_capability_gate_would_block() {
    use crate::capability::{CapabilitySet, ReadProjectMode, UserBound};

    let dir = tempfile::tempdir().unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "sharp", "1.0.0", "node install.js");
    let script_hash = compute_script_hash(&pkg_dir).expect("script hash");
    // Legacy None-capability_hash binding that matches strict.
    write_pkg_json_with_strict_approval(dir.path(), "sharp", "1.0.0", &script_hash);
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    // With baseline capability request: hint says trusted.
    let rows_baseline = scriptable_package_rows(
        &lpm_root,
        &[("sharp".to_string(), "1.0.0".to_string(), None)],
        &policy,
        dir.path(),
        &CapabilitySet::default(),
        &UserBound::default(),
    );
    assert_eq!(rows_baseline.len(), 1);
    assert!(
        rows_baseline[0].is_trusted,
        "baseline request + strict-match = trusted (positive control)"
    );

    // With widening capability request: hint MUST say NOT
    // trusted, because rebuild::run will skip with
    // CapabilityNotApproved.
    let widening = CapabilitySet {
        pass_env: ["SSH_AUTH_SOCK".into()].into_iter().collect(),
        read_project: ReadProjectMode::Narrow,
        sandbox_limits: Default::default(),
        ..Default::default()
    };
    let rows_widening = scriptable_package_rows(
        &lpm_root,
        &[("sharp".to_string(), "1.0.0".to_string(), None)],
        &policy,
        dir.path(),
        &widening,
        &UserBound::default(),
    );
    assert_eq!(rows_widening.len(), 1);
    assert!(
        !rows_widening[0].is_trusted,
        "widening request + legacy binding = NOT trusted; \
             hint must agree with the capability gate's verdict"
    );
}

// ── warn_stale_trusted_deps tests ───────────────────────────

#[test]
fn stale_detection_finds_packages_without_scripts() {
    // trusted_dependencies is now TrustedDependencies::Legacy
    // (or Rich). Construct the Legacy variant directly to preserve the
    // existing test semantic.
    let policy = SecurityPolicy {
        trusted_dependencies: lpm_security::TrustedDependencies::Legacy(vec![
            "sharp".into(),
            "esbuild".into(),
            "phantom".into(),
        ]),
        minimum_release_age_secs: 0,
        denied_build_packages: std::collections::HashSet::new(),
    };
    let scriptable = [
        ScriptablePackage {
            instance_id: None,
            name: "sharp".into(),
            version: "0.33.0".into(),
            integrity: None,
            wrapper_id: None,
            store_path: std::path::PathBuf::new(),
            pristine_path: std::path::PathBuf::new(),
            source_integrity: "sha512-unused".into(),
            graph_key_digest: None,
            scripts: HashMap::from([("postinstall".into(), "node setup".into())]),
            is_built: false,
            build_marker_key: None,
            is_trusted: true,
            trust_reason: TrustReason::StrictBinding,
            is_exclusively_optional: false,
        },
        ScriptablePackage {
            instance_id: None,
            name: "esbuild".into(),
            version: "0.21.0".into(),
            integrity: None,
            wrapper_id: None,
            store_path: std::path::PathBuf::new(),
            pristine_path: std::path::PathBuf::new(),
            source_integrity: "sha512-unused".into(),
            graph_key_digest: None,
            scripts: HashMap::from([("postinstall".into(), "node install.js".into())]),
            is_built: false,
            build_marker_key: None,
            is_trusted: true,
            trust_reason: TrustReason::StrictBinding,
            is_exclusively_optional: false,
        },
    ];

    // "phantom" is trusted but has no scripts — should be detected as stale.
    // The iter() yields (name, optional binding) tuples; we only care
    // about the name for the staleness check.
    let scriptable_names: HashSet<&str> = scriptable.iter().map(|p| p.name.as_str()).collect();
    let mut stale: Vec<String> = policy
        .trusted_dependencies
        .iter()
        .filter_map(|(name, _binding)| {
            if scriptable_names.contains(name.as_str()) {
                None
            } else {
                Some(name)
            }
        })
        .collect();
    stale.sort();
    assert_eq!(stale, vec!["phantom".to_string()]);
}

// ── strict gate composition tests ──────────
//
// These tests exercise the trust-decision logic in isolation: given a
// SecurityPolicy and a (name, version, integrity, script_hash) tuple,
// does the strict gate produce the right TrustMatch and does the
// composition with `is_scope_trusted` produce the right `is_trusted`?
//
// The full pipeline (lockfile + store + script execution) needs network
// and a real fixture, which is out of scope for in-module unit tests.
// The full pipeline is covered via integration-style tests.

use lpm_security::{TrustMatch, TrustedDependencies, TrustedDependencyBinding};
use std::collections::HashMap as StdHashMap;

fn rich_policy_with(
    key: &str,
    integrity: Option<&str>,
    script_hash: Option<&str>,
) -> SecurityPolicy {
    let mut map = StdHashMap::new();
    map.insert(
        key.to_string(),
        TrustedDependencyBinding {
            integrity: integrity.map(String::from),
            script_hash: script_hash.map(String::from),
            ..Default::default()
        },
    );
    SecurityPolicy {
        trusted_dependencies: TrustedDependencies::Rich(map),
        minimum_release_age_secs: 0,
        denied_build_packages: std::collections::HashSet::new(),
    }
}

#[test]
fn build_strict_gate_strict_match_runs_script() {
    let policy = rich_policy_with("esbuild@0.25.1", Some("sha512-x"), Some("sha256-y"));
    let trust =
        policy.can_run_scripts_strict("esbuild", "0.25.1", Some("sha512-x"), Some("sha256-y"));
    assert_eq!(trust, TrustMatch::Strict);
}

#[test]
fn build_strict_gate_drift_in_script_hash_blocks_script() {
    let policy = rich_policy_with("esbuild@0.25.1", Some("sha512-x"), Some("sha256-OLD"));
    let trust =
        policy.can_run_scripts_strict("esbuild", "0.25.1", Some("sha512-x"), Some("sha256-NEW"));
    assert!(matches!(trust, TrustMatch::BindingDrift { .. }));
}

#[test]
fn build_strict_gate_drift_in_integrity_blocks_script() {
    let policy = rich_policy_with("esbuild@0.25.1", Some("sha512-OLD"), Some("sha256-y"));
    let trust =
        policy.can_run_scripts_strict("esbuild", "0.25.1", Some("sha512-NEW"), Some("sha256-y"));
    assert!(matches!(trust, TrustMatch::BindingDrift { .. }));
}

#[test]
fn build_strict_gate_unknown_package_blocks_script() {
    let policy = rich_policy_with("esbuild@0.25.1", Some("sha512-x"), Some("sha256-y"));
    let trust = policy.can_run_scripts_strict("unknown", "1.0.0", None, Some("sha256-z"));
    assert_eq!(trust, TrustMatch::NotTrusted);
}

#[test]
fn build_strict_gate_legacy_bare_name_runs_with_warning() {
    let policy = SecurityPolicy {
        trusted_dependencies: TrustedDependencies::Legacy(vec!["esbuild".to_string()]),
        minimum_release_age_secs: 0,
        denied_build_packages: std::collections::HashSet::new(),
    };
    let trust =
        policy.can_run_scripts_strict("esbuild", "0.25.1", Some("sha512-x"), Some("sha256-y"));
    assert_eq!(trust, TrustMatch::LegacyNameOnly);
}

#[test]
fn build_strict_gate_different_version_blocks_script() {
    // binds approvals to name@version. Approving 0.25.1 does
    // NOT carry over to 0.25.2 — the user must re-approve at the new
    // version (or the resolver picks the same one).
    let policy = rich_policy_with("esbuild@0.25.1", Some("sha512-x"), Some("sha256-y"));
    let trust =
        policy.can_run_scripts_strict("esbuild", "0.25.2", Some("sha512-x"), Some("sha256-y"));
    assert_eq!(trust, TrustMatch::NotTrusted);
}

/// After `upgrade_to_rich` writes a `<name>@*` migration sentinel
/// for a legacy `Vec<String>` trustedDependencies entry, the
/// strict gate MUST NOT auto-trust any concrete version of that
/// package. The user must approve the specific version via
/// `lpm approve-scripts`, which writes a `name@version` Rich
/// entry binding trust to `(integrity, script_hash)`.
///
/// The legacy `Vec<String>` form retains `LegacyNameOnly` because
/// that is an explicit user-authored shape; the `@*` sentinel is
/// auto-generated and never represented user consent to wildcard
/// trust.
#[test]
fn build_strict_gate_legacy_upgraded_at_star_does_not_auto_trust() {
    let mut td = TrustedDependencies::Legacy(vec!["esbuild".into()]);
    td.upgrade_to_rich();
    let policy = SecurityPolicy {
        trusted_dependencies: td,
        minimum_release_age_secs: 0,
        denied_build_packages: std::collections::HashSet::new(),
    };
    let trust =
        policy.can_run_scripts_strict("esbuild", "0.25.1", Some("sha512-x"), Some("sha256-y"));
    assert_eq!(
        trust,
        TrustMatch::NotTrusted,
        "`@*` migration sentinels MUST NOT satisfy the strict gate; \
             the user must re-approve via `lpm approve-scripts` to \
             create a content-bound Rich entry."
    );
}

/// REGRESSION: the strict gate must compose correctly with the existing
/// `is_scope_trusted` glob path. A package matched by a
/// `lpm.scripts.trustedScopes` glob is trusted regardless of the
/// strict-gate result.
#[test]
fn build_strict_gate_or_scope_trusted_runs_script_via_scope() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"lpm":{"scripts":{"trustedScopes":["@myorg/*"]}}}"#,
    )
    .unwrap();

    // No trustedDependencies entry → strict gate returns NotTrusted...
    let policy = SecurityPolicy::default_policy();
    let trust = policy.can_run_scripts_strict("@myorg/some-pkg", "1.0.0", None, Some("sha256-y"));
    assert_eq!(trust, TrustMatch::NotTrusted);

    // ...but is_scope_trusted approves via the @myorg/* glob.
    // The build pipeline composes them with OR, so the package is
    // trusted overall.
    assert!(is_scope_trusted("@myorg/some-pkg", dir.path()));
}

// ── triage-mode messaging swap ─────────────
//
// These tests pin two distinct invariants. Marker-string guards catch
// accidental message removal. Behavioral guards catch regressions where
// the warning block becomes unreachable because its counter is computed
// against an already-trust-filtered set.

#[test]
fn blocked_rebuild_hints_route_to_approve_scripts_without_manual_trusted_deps_edit() {
    let src = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/rebuild/mod.rs"));
    assert!(
        src.contains("lpm approve-scripts"),
        "rebuild blocked hints must route users to `lpm approve-scripts`"
    );
    assert!(
        !src.contains("\"package.json > lpm > trustedDependencies\""),
        "rebuild must never tell users to hand-edit `package.json > lpm > trustedDependencies`"
    );
    assert!(
        !src.contains("add trustedDependencies or run lpm rebuild --all"),
        "rebuild summary hint must route users to `lpm approve-scripts`"
    );
}

#[test]
fn auto_build_call_site_threads_effective_policy() {
    // Pin the install → auto-build handoff: both the trust predicate
    // and the `rebuild::run` call must carry the same resolved
    // effective policy. Without this invariant the tier-promotion
    // logic would never see triage at the auto-build site.
    let src = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/install/lifecycle.rs"
    ));
    const TRUST_CALL: &str = "crate::commands::rebuild::all_scripted_packages_trusted_in_context(";
    const REBUILD_CALL: &str = "crate::commands::rebuild::run_with_report(";
    const POLICY_ARG: &str = "effective_policy";

    let trust_pos = src
        .find(TRUST_CALL)
        .unwrap_or_else(|| panic!("trust predicate call `{TRUST_CALL}` disappeared"));
    let rebuild_pos = src
        .find(REBUILD_CALL)
        .unwrap_or_else(|| panic!("auto-build call `{REBUILD_CALL}` disappeared"));
    let trust_window = &src[trust_pos..trust_pos.saturating_add(700).min(src.len())];
    let rebuild_window = &src[rebuild_pos..rebuild_pos.saturating_add(700).min(src.len())];

    assert!(
        trust_window.contains(POLICY_ARG),
        "`{TRUST_CALL}` must receive `{POLICY_ARG}` so the auto-build \
         decision uses the resolved install policy"
    );
    assert!(
        rebuild_window.contains(POLICY_ARG),
        "`{REBUILD_CALL}` must receive `{POLICY_ARG}` so the rebuild \
         execution path uses the same resolved install policy"
    );
}

/// Construct a `ScriptablePackage` with synthetic values. The
/// counter cares only about `is_built` and `is_trusted`; other
/// fields are irrelevant but must be populated to satisfy the
/// struct shape. `trust_reason` is derived from `is_trusted` so
/// the field always stays internally consistent with the boolean
/// — added it, and a test synthesizing a trusted package
/// with `TrustReason::Untrusted` would misrepresent the data
/// model even though the counter wouldn't notice.
fn synthetic_scriptable(name: &str, is_built: bool, is_trusted: bool) -> ScriptablePackage {
    ScriptablePackage {
        instance_id: None,
        name: name.into(),
        version: "1.0.0".into(),
        integrity: None,
        wrapper_id: None,
        store_path: std::path::PathBuf::from("/unused"),
        pristine_path: std::path::PathBuf::from("/unused"),
        source_integrity: "sha512-unused".into(),
        graph_key_digest: None,
        scripts: HashMap::from([("postinstall".into(), "node x.js".into())]),
        is_built,
        build_marker_key: None,
        is_trusted,
        trust_reason: if is_trusted {
            TrustReason::StrictBinding
        } else {
            TrustReason::Untrusted
        },
        is_exclusively_optional: false,
    }
}

#[test]
fn rebuild_package_failure_message_names_package_and_error() {
    let pkg = synthetic_scriptable("green-native", false, true);
    let message =
        super::scripts::rebuild_package_failure_message(&pkg, &"live package directory missing");

    assert_eq!(
        message,
        "green-native@1.0.0 failed: live package directory missing"
    );
}

#[test]
fn a_run_reaches_its_sandbox_for_a_build_or_for_a_native_build_s_marker() {
    let unbuilt = synthetic_scriptable("unbuilt", false, true);
    let built = synthetic_scriptable("built", true, true);
    let mut native = synthetic_scriptable("native", true, true);
    native.scripts = HashMap::from([("install".into(), "node-gyp rebuild".into())]);
    native.build_marker_key = Some("sha256-key".into());

    assert!(run_reaches_the_sandbox(&[&built, &unbuilt], false));
    assert!(!run_reaches_the_sandbox(&[&built], false));
    assert!(run_reaches_the_sandbox(&[&built], true));
    assert!(!run_reaches_the_sandbox(&[], true));
    // Native builds are told apart, and so checked, where they are cached.
    assert_eq!(
        run_reaches_the_sandbox(&[&native], false),
        cfg!(any(target_os = "macos", target_os = "linux"))
    );
}

#[test]
fn the_summary_names_each_failure_with_its_script_reason_and_hints() {
    let pkg = synthetic_scriptable("green-native", false, true);
    let quiet = FailureOutput {
        json: true,
        label_width: 0,
    };
    let failures = [
        quiet.package(&pkg, &"live package directory missing"),
        quiet.script(
            &pkg,
            "install",
            "exit code 1",
            vec!["add node-gyp to devDependencies".to_string()],
        ),
    ];

    let summary = rebuild_summary_envelope(
        3,
        &failures,
        &[],
        &[],
        &[],
        false,
        &BuildCacheMetrics::default(),
    );

    assert_eq!(summary["success"], false);
    assert_eq!(summary["built"], 3);
    assert_eq!(summary["failed"], 2);
    assert_eq!(
        summary["failures"],
        serde_json::json!([
            {
                "name": "green-native",
                "version": "1.0.0",
                "script": null,
                "reason": "live package directory missing",
                "hints": [],
            },
            {
                "name": "green-native",
                "version": "1.0.0",
                "script": "install",
                "reason": "exit code 1",
                "hints": ["add node-gyp to devDependencies"],
            },
        ])
    );
    let clean =
        rebuild_summary_envelope(1, &[], &[], &[], &[], false, &BuildCacheMetrics::default());
    assert_eq!(clean["success"], true);
    assert_eq!(clean["failures"], serde_json::json!([]));
}

#[test]
fn count_untrusted_unbuilt_sees_untrusted_under_default_build() {
    // Behavioral regression guard. The previous inline counter was
    // `to_build.iter().filter(|p| !p.is_trusted).count()` AFTER
    // `to_build` was filtered to trusted-only in the default
    // branch — structurally always zero, so the "N package(s)
    // are not in trustedDependencies" warning never reached
    // users. This test locks the corrected contract: the
    // extracted helper reads from the pre-trust-filter set and
    // reports a nonzero count when untrusted scripted packages
    // exist.
    let pkgs = vec![
        synthetic_scriptable("trusted-a", false, true),
        synthetic_scriptable("untrusted-b", false, false),
        synthetic_scriptable("untrusted-c", false, false),
        synthetic_scriptable("already-built-untrusted", true, false),
    ];
    // Default path (no --force): already-built entries drop out.
    // Two unbuilt-untrusted remain.
    assert_eq!(count_untrusted_unbuilt(&pkgs, false), 2);
}

#[test]
fn count_untrusted_unbuilt_respects_force_flag() {
    // `--force` forces already-built packages back into the
    // candidate set. The counter must include them so the warning
    // reaches users in that flow too.
    let pkgs = vec![
        synthetic_scriptable("built-untrusted", true, false),
        synthetic_scriptable("built-trusted", true, true),
    ];
    assert_eq!(count_untrusted_unbuilt(&pkgs, false), 0);
    assert_eq!(count_untrusted_unbuilt(&pkgs, true), 1);
}

#[test]
fn count_untrusted_unbuilt_zero_when_all_trusted() {
    // Negative control: when every unbuilt scripted package is
    // trusted, the count is zero and the warning must stay silent.
    let pkgs = vec![
        synthetic_scriptable("a", false, true),
        synthetic_scriptable("b", false, true),
    ];
    assert_eq!(count_untrusted_unbuilt(&pkgs, false), 0);
}

// ── shared trust helper behavior ───────────
//
// These tests pin `evaluate_trust` under each effective policy ×
// static-tier combination that materially changes behavior. The
// helper is the only place where "green-tier auto-trust" is
// decided — both `rebuild::run` and the install-time
// `all_scripted_packages_trusted` migration route through here,
// so single-point coverage is sufficient for the policy decision.
// The composition of the decision with the surrounding control
// flow (which packages get skipped, what message prints, what
// gets sandboxed) is covered by `rebuild::run`'s integration tests
// in the integration tests.
//
// Every test writes a synthetic package into a temp store with
// real lifecycle scripts so `compute_script_hash` and the static-
// gate classifier produce live values — not stubs — matching how
// `rebuild::run` will invoke the helper in production.

/// Write a synthetic package into a `PackageStore` with the
/// given postinstall body, and return its path. The postinstall
/// body is what the static-gate classifier consumes, so tests
/// exercising green/amber/red tiers pick their body accordingly.
fn write_scripted_pkg(
    store: &PackageStore,
    name: &str,
    version: &str,
    postinstall: &str,
) -> std::path::PathBuf {
    let pkg_dir = store.package_dir(name, version);
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::write(
            pkg_dir.join("package.json"),
            format!(
                r#"{{"name":"{name}","version":"{version}","scripts":{{"postinstall":"{postinstall}"}}}}"#,
            ),
        )
        .unwrap();
    // see `write_store_package`
    // for why `.integrity` is required for the v1 fallback in
    // `find_installed_package_baseline`.
    std::fs::write(pkg_dir.join(".integrity"), "sha512-test-fake").unwrap();
    pkg_dir
}

#[test]
fn triage_promotes_green_tier_without_manifest_binding() {
    // The core behavior: a package with a green-tier postinstall
    // (node-gyp rebuild — exact match in the Layer 1 allowlist),
    // no `trustedDependencies` entry, no scope match, lands on
    // `GreenTierUnderTriage` under Triage. This is the auto-trust
    // path — every other path either required manifest work or
    // didn't exist.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "some-native-pkg", "1.0.0", "node-gyp rebuild");
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let reason = evaluate_trust(
        &pkg_dir,
        "some-native-pkg",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(reason, TrustReason::GreenTierUnderTriage);
    assert!(reason.is_trusted());
}

#[test]
fn triage_does_not_auto_run_green_package_whose_binding_gyp_runs_bun_install() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let pkg_dir = write_scripted_pkg(&store, "some-native-pkg", "1.0.0", "node-gyp rebuild");
    std::fs::write(
        pkg_dir.join("binding.gyp"),
        "{'targets':[{'target_name':'x','variables':{'v':'<!(bun install)'}}]}\n",
    )
    .unwrap();
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let reason = evaluate_trust(
        &pkg_dir,
        "some-native-pkg",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(reason, TrustReason::Untrusted);
}

#[test]
fn triage_does_not_auto_trust_node_delegate_without_manifest_binding() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "delegate-pkg", "1.0.0", "node setup.js");
    std::fs::write(pkg_dir.join("setup.js"), b"require('./payload.js')\n").unwrap();
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let reason = evaluate_trust(
        &pkg_dir,
        "delegate-pkg",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(reason, TrustReason::Untrusted);
    assert!(!reason.is_trusted());
}

#[test]
fn deny_does_not_promote_green_tier_at_helper_level() {
    // Deny must stay deny: no promotion, regardless of tier.
    // Scope trust remains lower priority than strict binding drift.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "some-native-pkg", "1.0.0", "node-gyp rebuild");
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let reason = evaluate_trust(
        &pkg_dir,
        "some-native-pkg",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(reason, TrustReason::Untrusted);
    assert!(!reason.is_trusted());
}

#[test]
fn allow_does_not_promote_green_tier_at_helper_level() {
    // `allow` semantics (build everything regardless of trust)
    // are the caller's concern — `rebuild::run` / fold the
    // allow policy into its filter at the selection step, NOT by
    // changing trust assignment per package. The helper's job is
    // to return the decision based on manifest bindings, scope,
    // and (under triage) tier. Under allow, with no binding +
    // no scope + green tier, the helper still returns Untrusted;
    // whether scripts run is a separate layer. This keeps the
    // helper's contract single-purpose and prevents "allow"
    // semantics from leaking into the predicate
    // `all_scripted_packages_trusted` relies on .
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "some-native-pkg", "1.0.0", "node-gyp rebuild");
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let reason = evaluate_trust(
        &pkg_dir,
        "some-native-pkg",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Allow,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(reason, TrustReason::Untrusted);
}

/// close-out — complementary caller-side
/// contract to [`allow_does_not_promote_green_tier_at_helper_level`].
///
/// The helper test above pins that `evaluate_trust` deliberately
/// ignores allow (its job is manifest-binding + scope + tier,
/// not policy-wide widening). This test pins the other half of
/// the split: the selection step at [`widen_to_build_by_policy`]
/// must fold allow into its widening rule. Together they
/// guarantee `is_trusted` computation stays single-purpose AND
/// the allow contract is honored at the CLI boundary.
#[test]
fn widen_to_build_by_policy_includes_untrusted_under_allow() {
    let pkgs = vec![
        synthetic_scriptable("trusted-a", false, true),
        synthetic_scriptable("untrusted-b", false, false),
        synthetic_scriptable("untrusted-c", false, false),
    ];

    let selected = widen_to_build_by_policy(&pkgs, false, ScriptPolicy::Allow);
    assert_eq!(
        selected.len(),
        3,
        "allow must widen the default-branch selection to every \
             scriptable package — spec",
    );
    // Prove inclusion by name (not just count) so a future
    // refactor that accidentally filters then pads can't pass.
    let names: Vec<&str> = selected.iter().map(|p| p.name.as_str()).collect();
    assert!(names.contains(&"trusted-a"));
    assert!(names.contains(&"untrusted-b"));
    assert!(names.contains(&"untrusted-c"));
}

/// Control under Deny — allow fix must not widen the
/// deny mode's selection. Deny keeps the existing filter-
/// to-trusted-only contract, which is what `rebuild::run` relied
/// on before extracted the helper.
#[test]
fn widen_to_build_by_policy_filters_to_trusted_under_deny() {
    let pkgs = vec![
        synthetic_scriptable("trusted-a", false, true),
        synthetic_scriptable("untrusted-b", false, false),
    ];

    let selected = widen_to_build_by_policy(&pkgs, false, ScriptPolicy::Deny);
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].name, "trusted-a");
}

/// Control under Triage — the tier-promotion-to-trusted logic
/// lives inside [`evaluate_trust`] and is already reflected in
/// `is_trusted` by the time packages reach this helper.
/// [`widen_to_build_by_policy`] therefore treats triage
/// identically to deny at the selection step; the difference
/// between them is earlier, at the trust computation.
///
/// This pins that fix is allow-scoped and does NOT
/// widen triage beyond what `evaluate_trust` already promoted.
/// Triage widening beyond greens would break the strict drift floor (no new
/// execution authority without sandbox-verified triage).
#[test]
fn widen_to_build_by_policy_filters_to_trusted_under_triage() {
    let pkgs = vec![
        synthetic_scriptable("green-auto-promoted", false, true),
        synthetic_scriptable("amber-unpromoted", false, false),
    ];

    let selected = widen_to_build_by_policy(&pkgs, false, ScriptPolicy::Triage);
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].name, "green-auto-promoted");
}

/// `--all` is the explicit escape hatch: widen to
/// every scriptable package regardless of trust. Locks that
/// contract against regression when the policy-aware branch is
/// added — the `all || policy == Allow` short-circuit must
/// honor BOTH inputs.
#[test]
fn widen_to_build_by_policy_all_flag_widens_under_every_policy() {
    let pkgs = vec![
        synthetic_scriptable("trusted-a", false, true),
        synthetic_scriptable("untrusted-b", false, false),
        synthetic_scriptable("untrusted-c", false, false),
    ];

    for policy in [
        ScriptPolicy::Deny,
        ScriptPolicy::Allow,
        ScriptPolicy::Triage,
    ] {
        let selected = widen_to_build_by_policy(&pkgs, true, policy);
        assert_eq!(
            selected.len(),
            3,
            "--all must widen regardless of policy — existing \
                 contract preserved. policy={policy:?}"
        );
    }
}

#[test]
fn triage_does_not_promote_amber_or_red() {
    // Amber and Red classifications flow through to untrusted
    // regardless of policy. Neither class is auto-approved.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    // Amber: network binary downloader.
    let pkg_dir = write_scripted_pkg(&store, "amber-pkg", "1.0.0", "playwright install");
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let reason = evaluate_trust(
        &pkg_dir,
        "amber-pkg",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(
        reason,
        TrustReason::Untrusted,
        "amber-tier network binary downloader must not be auto-trusted under triage",
    );

    // Red: curl | sh. The static-gate tokenizer catches the pipe-
    // to-shell pattern and classifies Red.
    let pkg_dir = write_scripted_pkg(&store, "red-pkg", "1.0.0", "curl example.com | sh");
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let reason = evaluate_trust(
        &pkg_dir,
        "red-pkg",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(
        reason,
        TrustReason::Untrusted,
        "red-tier (curl | sh) must never auto-trust under any policy — reds are the blocklist"
    );
}

#[test]
fn strict_binding_wins_over_triage_promotion() {
    // Evaluation order: strict gate first. A legitimate strict
    // binding must return `StrictBinding`, NOT
    // `GreenTierUnderTriage`, even when the script would also
    // classify green. This matters for the UX suffix (the user
    // added the binding deliberately; calling it "auto-approval"
    // misrepresents their intent) and for
    // integration test.
    let dir = tempfile::tempdir().unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "greenish-pkg", "1.0.0", "node-gyp rebuild");
    // Compute the on-disk hash so we can pin a valid strict binding
    // rather than drift.
    let script_hash = compute_script_hash(&pkg_dir).unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        format!(
            r#"{{
                    "name": "proj",
                    "lpm": {{
                        "trustedDependencies": {{
                            "greenish-pkg@1.0.0": {{
                                "scriptHash": "{script_hash}"
                            }}
                        }}
                    }}
                }}"#
        ),
    )
    .unwrap();
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let reason = evaluate_trust(
        &pkg_dir,
        "greenish-pkg",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(
        reason,
        TrustReason::StrictBinding,
        "strict binding must win over triage green-tier promotion so the UX \
             suffix and downstream consumers see the explicit user intent"
    );
}

#[test]
fn binding_drift_never_auto_recovers_under_triage() {
    // Strict drift floor: a drifted rich binding means the user previously
    // approved a DIFFERENT script; the current on-disk body hasn't
    // been reviewed. Even if it classifies green, triage must not
    // auto-recover. Re-review via `lpm approve-scripts` is the only
    // path back.
    let dir = tempfile::tempdir().unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "drifted-pkg", "1.0.0", "node-gyp rebuild");
    // Wrong script_hash → BindingDrift.
    std::fs::write(
        dir.path().join("package.json"),
        r#"{
                "name": "proj",
                "lpm": {
                    "trustedDependencies": {
                        "drifted-pkg@1.0.0": {
                            "scriptHash": "sha256-deliberately-wrong-hash-to-force-drift"
                        }
                    }
                }
            }"#,
    )
    .unwrap();
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let reason = evaluate_trust(
        &pkg_dir,
        "drifted-pkg",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(
        reason,
        TrustReason::BindingDrift,
        "triage must NOT auto-recover a drifted binding — even if the current \
             on-disk script classifies green, user intent was on a different body"
    );
    assert!(!reason.is_trusted());
}

#[test]
fn scope_glob_wins_over_triage_promotion() {
    // Scope match is a deliberate user configuration — ranks
    // above the tier promotion for the same reason strict binding
    // does. The user wrote `@myorg/*` into trustedScopes; any
    // `@myorg/*` package returns `ScopedGlob`, not
    // `GreenTierUnderTriage`, even when its script classifies green.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"lpm":{"scripts":{"trustedScopes":["@myorg/*"]}}}"#,
    )
    .unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "@myorg/thing", "1.0.0", "node-gyp rebuild");
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let reason = evaluate_trust(
        &pkg_dir,
        "@myorg/thing",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(
        reason,
        TrustReason::ScopedGlob,
        "scope glob must win over green-tier promotion so the UX reflects \
             explicit user configuration"
    );
}

#[test]
fn trust_reason_is_trusted_covers_all_trusted_variants() {
    // Lock the `is_trusted()` set. If a new `TrustReason` lands
    // later (e.g. `AmberLlmApproval`), this test fails and
    // forces an explicit decision about whether it counts as
    // trusted. Preferable to a silent default that ships wrong.
    assert!(TrustReason::StrictBinding.is_trusted());
    assert!(TrustReason::LegacyName.is_trusted());
    assert!(TrustReason::ScopedGlob.is_trusted());
    assert!(TrustReason::GreenTierUnderTriage.is_trusted());
    // advisor-approved-this-run grants ephemeral
    // trust. Required for the install-time autoBuild path to
    // actually execute scripts the advisor approved.
    assert!(TrustReason::AdvisorApprovedThisRun.is_trusted());
    assert!(!TrustReason::BindingDrift.is_trusted());
    assert!(!TrustReason::Untrusted.is_trusted());
}

// ── AdvisorApprovedThisRun trust path ────────
//
// Locks the new amber-tier short-circuit in
// `evaluate_trust_unsuspended`. The test matrix below maps
// 1:1 to the six locked product cases:
//
//   1. triage-advisor = none → behavior identical to portable
//   2. (env-not-ready preflight failure handled in
//      triage_advisor_session::tests)
//   3. Approve upgrades only prompted packages → AdvisorApprovedThisRun
//   4. Manual/Abstain do not change outcome → still Untrusted
//   5. (multi-package warn-once covered in install-flow integration)
//   6. deny / allow ignore advisor_approvals (kept as Untrusted /
//      executed-via-other-path)

#[test]
fn advisor_approval_promotes_amber_under_triage() {
    // The core slice-1 behavior: a package with an amber-tier
    // postinstall (`node install.js` — binary-fetcher convention,
    // amber by.5), no trustedDependencies entry, no scope
    // match — but its (name, version) appears in the advisor
    // approval set. Under triage, must return
    // AdvisorApprovedThisRun and pass `is_trusted()`.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    // `node install.js` classifies amber per the reserved-basename
    // rule — perfect amber input for slice-1 promotion.
    let pkg_dir = write_scripted_pkg(&store, "amber-pkg", "1.0.0", "node install.js");
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let mut approvals = std::collections::HashSet::new();
    approvals.insert((
        "amber-pkg".to_string(),
        "1.0.0".to_string(),
        None,
        compute_script_hash(&pkg_dir).unwrap(),
    ));

    let reason = evaluate_trust(
        &pkg_dir,
        "amber-pkg",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        Some(&approvals),
    );
    assert_eq!(reason, TrustReason::AdvisorApprovedThisRun);
    assert!(reason.is_trusted());
}

#[test]
fn none_approvals_yield_untrusted_for_amber() {
    // Locked test-matrix case 1: `triage-advisor = none` (modeled
    // by passing `None` as the approval set) must leave amber
    // untrusted, identical to portable behavior.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let pkg_dir = write_scripted_pkg(&store, "amber-pkg", "1.0.0", "node install.js");
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let reason = evaluate_trust(
        &pkg_dir,
        "amber-pkg",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(reason, TrustReason::Untrusted);
    assert!(!reason.is_trusted());
}

#[test]
fn empty_approvals_yield_untrusted_for_amber() {
    // Adjacent to "advisor = none": user has an advisor configured
    // but it approved nothing this run. Empty set → Untrusted.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let pkg_dir = write_scripted_pkg(&store, "amber-pkg", "1.0.0", "node install.js");
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let approvals: std::collections::HashSet<crate::triage_advisor_session::AdvisorApprovalKey> =
        std::collections::HashSet::new();
    let reason = evaluate_trust(
        &pkg_dir,
        "amber-pkg",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        Some(&approvals),
    );
    assert_eq!(reason, TrustReason::Untrusted);
}

#[test]
fn advisor_approval_for_other_package_does_not_promote_this_one() {
    // Locked test-matrix case 3 corollary: approval is scoped to
    // (name, version). A wrong-key approval must NOT promote.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let pkg_dir = write_scripted_pkg(&store, "amber-pkg", "1.0.0", "node install.js");
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let mut approvals = std::collections::HashSet::new();
    approvals.insert((
        "OTHER-pkg".to_string(),
        "1.0.0".to_string(),
        None,
        compute_script_hash(&pkg_dir).unwrap(),
    ));
    approvals.insert((
        "amber-pkg".to_string(),
        "2.0.0".to_string(),
        None,
        compute_script_hash(&pkg_dir).unwrap(),
    )); // wrong version
    let reason = evaluate_trust(
        &pkg_dir,
        "amber-pkg",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        Some(&approvals),
    );
    assert_eq!(reason, TrustReason::Untrusted);
}

#[test]
fn advisor_approval_does_not_apply_under_deny() {
    // Locked test-matrix case 6: deny ignores advisor approvals.
    // The advisor was preflighted only under triage; under deny
    // the policy is "never auto-run". An approval set passed
    // (defensively) must not flip the outcome.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let pkg_dir = write_scripted_pkg(&store, "amber-pkg", "1.0.0", "node install.js");
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let mut approvals = std::collections::HashSet::new();
    approvals.insert((
        "amber-pkg".to_string(),
        "1.0.0".to_string(),
        None,
        compute_script_hash(&pkg_dir).unwrap(),
    ));
    let reason = evaluate_trust(
        &pkg_dir,
        "amber-pkg",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        Some(&approvals),
    );
    // Deny short-circuits before the advisor check would fire.
    assert_eq!(reason, TrustReason::Untrusted);
}

#[test]
fn advisor_approval_does_not_apply_under_allow() {
    // Symmetric to the deny case: allow runs every script via
    // the manifest-only path; the advisor surface isn't consulted.
    // Approval set defensively passed has no effect on the trust
    // reason returned.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let pkg_dir = write_scripted_pkg(&store, "amber-pkg", "1.0.0", "node install.js");
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let mut approvals = std::collections::HashSet::new();
    approvals.insert((
        "amber-pkg".to_string(),
        "1.0.0".to_string(),
        None,
        compute_script_hash(&pkg_dir).unwrap(),
    ));
    let reason = evaluate_trust(
        &pkg_dir,
        "amber-pkg",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Allow,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        Some(&approvals),
    );
    // Under allow, the policy bypasses the trust-reason path
    // entirely at execution time; here at the evaluator level
    // the result mirrors Untrusted (no manifest binding) and
    // the live executor doesn't gate on it.
    assert_eq!(reason, TrustReason::Untrusted);
}

#[test]
fn advisor_approval_does_not_leak_across_sources_with_same_coord() {
    // Locked safety property: Two
    // packages with the same name+version but different
    // integrity hashes (e.g. one registry source, one
    // workspace / file source) must be approved INDEPENDENTLY.
    // Approving the registry source must NOT auto-run the
    // workspace source's script in the same install.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "amber-pkg", "1.0.0", "node install.js");
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    // Approve ONLY the integrity-bearing variant.
    let mut approvals = std::collections::HashSet::new();
    approvals.insert((
        "amber-pkg".to_string(),
        "1.0.0".to_string(),
        Some("sha512-registry-integrity".to_string()),
        compute_script_hash(&pkg_dir).unwrap(),
    ));

    // Querying for the SAME coord but a DIFFERENT integrity must
    // not match — the trust evaluator returns Untrusted.
    let reason_workspace = evaluate_trust(
        &pkg_dir,
        "amber-pkg",
        "1.0.0",
        None, // workspace-style: no integrity
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        Some(&approvals),
    );
    assert_eq!(reason_workspace, TrustReason::Untrusted);

    // And for ANOTHER integrity (e.g. a file source with a
    // different sha): also Untrusted.
    let reason_other_integrity = evaluate_trust(
        &pkg_dir,
        "amber-pkg",
        "1.0.0",
        Some("sha512-file-source-integrity"),
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        Some(&approvals),
    );
    assert_eq!(reason_other_integrity, TrustReason::Untrusted);

    // Sanity: the integrity that IS in the set DOES grant the
    // ephemeral approval. Confirms the lookup isn't otherwise
    // broken.
    let reason_match = evaluate_trust(
        &pkg_dir,
        "amber-pkg",
        "1.0.0",
        Some("sha512-registry-integrity"),
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        Some(&approvals),
    );
    assert_eq!(reason_match, TrustReason::AdvisorApprovedThisRun);
}

#[test]
fn green_under_triage_still_wins_over_advisor() {
    // Sanity: a green script doesn't go through the advisor at
    // all — the existing GreenTierUnderTriage short-circuit
    // wins. Approval set is irrelevant.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let pkg_dir = write_scripted_pkg(&store, "green-pkg", "1.0.0", "node-gyp rebuild");
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let mut approvals = std::collections::HashSet::new();
    approvals.insert((
        "green-pkg".to_string(),
        "1.0.0".to_string(),
        None,
        compute_script_hash(&pkg_dir).unwrap(),
    ));
    let reason = evaluate_trust(
        &pkg_dir,
        "green-pkg",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        Some(&approvals),
    );
    // GreenTierUnderTriage WINS — the advisor variant is reserved
    // for amber. If this test starts returning AdvisorApprovedThisRun
    // it means the green short-circuit broke.
    assert_eq!(reason, TrustReason::GreenTierUnderTriage);
}

// ── all_scripted_packages_trusted triage ───
//
// These lock the install-time auto-build predicate's side of the
// contract. The predicate and `rebuild::run` now both route
// through `evaluate_trust`, so any divergence between what gets
// triggered (predicate=true → build::run runs) and what actually
// builds (build::run's per-package filter) would be a bug the
// plan explicitly calls out in:
//
//   "under `"triage"`, a green-tier unbuilt package counts as
//    trusted for auto-build-triggering purposes"
//
// The tests already cover the deny/drift/scope/strict
// variants; the new cases below are specifically about the
// triage-green-auto-trust path through the predicate.

#[test]
fn all_scripted_packages_trusted_true_under_triage_green_without_binding() {
    // The core behavior: `lpm install` auto-build predicate
    // returns `true` for a fresh green-only install under triage,
    // even though no `trustedDependencies` entry exists. Previously
    // this returned `false` and auto-build never ran for installs
    // without manifest bindings.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    // node-gyp rebuild — exact green-tier allowlist match.
    write_scripted_pkg(&store, "native-a", "1.0.0", "node-gyp rebuild");
    // tsc — also green.
    write_scripted_pkg(&store, "native-b", "1.0.0", "tsc");

    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let trusted = all_scripted_packages_trusted(
        &lpm_root,
        &[
            ("native-a".to_string(), "1.0.0".to_string(), None),
            ("native-b".to_string(), "1.0.0".to_string(), None),
        ],
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert!(
        trusted,
        "triage + all-green scripted packages must satisfy the auto-build \
             predicate (— without this the install → \
             auto-build handoff would never fire under triage)"
    );
}

#[test]
fn all_scripted_packages_trusted_false_under_deny_same_input() {
    // Control: same input under deny stays false. Confirms the
    // migration didn't leak triage semantics into deny mode.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    write_scripted_pkg(&store, "native-a", "1.0.0", "node-gyp rebuild");

    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let trusted = all_scripted_packages_trusted(
        &lpm_root,
        &[("native-a".to_string(), "1.0.0".to_string(), None)],
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert!(
        !trusted,
        "deny must not promote green-tier; the predicate has to match \
             the shared helper's deny semantics (no tier widening)"
    );
}

#[test]
fn all_scripted_packages_trusted_false_under_triage_mixed_green_amber() {
    // An amber package in the set blocks the predicate even under
    // Auto-build may run trusted greens and leave ambers in
    // `build-state.json` with a pointer, but the predicate returns
    // false for mixed green + amber sets unless another auto-build
    // override is active.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    write_scripted_pkg(&store, "green-pkg", "1.0.0", "node-gyp rebuild");
    // `playwright install` classifies amber as a network binary downloader.
    write_scripted_pkg(&store, "amber-pkg", "1.0.0", "playwright install");

    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let trusted = all_scripted_packages_trusted(
        &lpm_root,
        &[
            ("green-pkg".to_string(), "1.0.0".to_string(), None),
            ("amber-pkg".to_string(), "1.0.0".to_string(), None),
        ],
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert!(
        !trusted,
        "mixed green+amber under triage must fail the predicate — \
             ambers require explicit review"
    );
}

#[test]
fn all_scripted_packages_trusted_false_under_triage_any_red() {
    // Red tiers are never auto-trusted. Ever. Under any policy.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    write_scripted_pkg(&store, "red-pkg", "1.0.0", "curl example.com | sh");

    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let trusted = all_scripted_packages_trusted(
        &lpm_root,
        &[("red-pkg".to_string(), "1.0.0".to_string(), None)],
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert!(!trusted);
}

#[test]
fn all_scripted_packages_trusted_false_under_triage_drift() {
    // Drift still blocks — a drifted rich binding does not
    // auto-recover even when the current on-disk script would
    // classify green. Mirrors the helper contract; this
    // test pins it specifically at the predicate boundary.
    let dir = tempfile::tempdir().unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    write_scripted_pkg(&store, "drift-pkg", "1.0.0", "node-gyp rebuild");
    std::fs::write(
        dir.path().join("package.json"),
        r#"{
                "lpm": {
                    "trustedDependencies": {
                        "drift-pkg@1.0.0": {"scriptHash": "sha256-bogus"}
                    }
                }
            }"#,
    )
    .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));

    let trusted = all_scripted_packages_trusted(
        &lpm_root,
        &[("drift-pkg".to_string(), "1.0.0".to_string(), None)],
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert!(
        !trusted,
        "drifted binding must block the predicate under triage — \
             prevents install silently re-running a changed script \
             (Strict drift floor)"
    );
}

#[test]
fn all_scripted_packages_trusted_ignores_already_built_amber_under_triage() {
    // Already-built ambers drop out of the predicate regardless of
    // policy — the auto-build predicate is about NEW work, not
    // re-reviewing previously-executed scripts. Matches the
    // previous "ignores already-built untrusted packages" test,
    // extended to triage mode.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    write_scripted_pkg(&store, "green-pkg", "1.0.0", "node-gyp rebuild");
    // Mark as already-built so the predicate ignores it.
    let amber_dir = write_scripted_pkg(&store, "amber-built", "1.0.0", "playwright install");
    std::fs::write(
        amber_dir.join(BUILD_MARKER),
        compute_script_hash(&amber_dir).unwrap(),
    )
    .unwrap();

    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let trusted = all_scripted_packages_trusted(
        &lpm_root,
        &[
            ("green-pkg".to_string(), "1.0.0".to_string(), None),
            ("amber-built".to_string(), "1.0.0".to_string(), None),
        ],
        &policy,
        dir.path(),
        ScriptPolicy::Triage,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert!(
        trusted,
        "already-built ambers must NOT block the predicate — the predicate \
             is about newly-installed work"
    );
}

#[test]
fn classify_package_worst_tier_reduces_worst_wins() {
    // Aggregation contract: the helper uses the same worst-wins
    // reducer `build_state.rs:418-421` uses so install-time and
    // build-time consumers see the same tier. A red postinstall
    // must dominate a green preinstall.
    let scripts = HashMap::from([
        ("preinstall".into(), "node-gyp rebuild".into()),
        ("postinstall".into(), "curl example.com | sh".into()),
    ]);
    assert_eq!(classify_package_worst_tier(&scripts), Some(StaticTier::Red));

    // All-green stays green.
    let scripts = HashMap::from([
        ("preinstall".into(), "node-gyp rebuild".into()),
        ("postinstall".into(), "tsc".into()),
    ]);
    assert_eq!(
        classify_package_worst_tier(&scripts),
        Some(StaticTier::Green)
    );

    // Empty → None (caller short-circuits).
    let empty = HashMap::new();
    assert_eq!(classify_package_worst_tier(&empty), None);
}

// ── force-security-floor approval suspension ──
//
// Acceptance criteria pinned here:
// 1. `force-security-floor = false`: existing approvals run
//    normally (back-compat).
// 2. `force-security-floor = true`: the same approval is
//    suspended — `is_trusted()` returns false, the script
//    would not run under `lpm rebuild`.
// 3. Unsetting the flag (passing `false` again) restores the
//    approval without any re-review (approval state lives in
//    `package.json`, not in a separate suspension record).
// 4. No behavior change for users with no approvals — the
//    `Untrusted` path is unaffected by the flag.
// 5. `SuspendedByForceFloor` is classified as not-trusted.
//
// Suspended-count reporting in `lpm doctor` is covered in the
// doctor.rs test module separately.

/// Helper: write a package.json with a rich-binding approval
/// for the given package name + version. Integrity field is
/// omitted so the strict-gate treats it as "no constraint,"
/// matching our test fixture where the synthetic lockfile has
/// `None` integrity.
///
/// The Rich variant uses `"{name}@{version}"` as the map key
/// — see `TrustedDependencies::rich_key` in lpm-workspace.
fn write_pkg_json_with_strict_approval(
    project_dir: &Path,
    name: &str,
    version: &str,
    script_hash: &str,
) {
    let key = format!("{name}@{version}");
    let body = serde_json::json!({
        "name": "test-project",
        "lpm": {
            "trustedDependencies": {
                key: {
                    "scriptHash": script_hash,
                }
            }
        }
    });
    std::fs::write(project_dir.join("package.json"), body.to_string()).unwrap();
}

/// Acceptance #1 + #4: with `force-security-floor = false`, an
/// existing StrictBinding approval is honored and returns
/// trusted. Pins back-compat.
#[test]
fn force_floor_false_honors_existing_strict_approval() {
    let dir = tempfile::tempdir().unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "esbuild", "0.25.1", "node-gyp rebuild");
    let hash = compute_script_hash(&pkg_dir).expect("script hash");
    write_pkg_json_with_strict_approval(dir.path(), "esbuild", "0.25.1", &hash);
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();

    let reason = evaluate_trust(
        &pkg_dir,
        "esbuild",
        "0.25.1",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        false, // force-security-floor OFF
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );

    assert_eq!(reason, TrustReason::StrictBinding);
    assert!(reason.is_trusted());
}

/// Acceptance #2: with `force-security-floor = true`, the
/// same approval is suspended. is_trusted() returns false;
/// the distinct `SuspendedByForceFloor` reason code
/// distinguishes this from a package with no approval.
#[test]
fn force_floor_true_suspends_existing_strict_approval() {
    let dir = tempfile::tempdir().unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "esbuild", "0.25.1", "node-gyp rebuild");
    let hash = compute_script_hash(&pkg_dir).expect("script hash");
    write_pkg_json_with_strict_approval(dir.path(), "esbuild", "0.25.1", &hash);
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();

    let reason = evaluate_trust(
        &pkg_dir,
        "esbuild",
        "0.25.1",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        true, // force-security-floor ON
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );

    assert_eq!(reason, TrustReason::SuspendedByForceFloor);
    assert!(!reason.is_trusted());
}

/// Acceptance #3: unsetting the flag (calling again with
/// false) reactivates the approval. No re-review needed —
/// approval state lives in package.json and is unchanged by
/// the flag flip.
#[test]
fn force_floor_unsetting_reactivates_approval_without_re_review() {
    let dir = tempfile::tempdir().unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "esbuild", "0.25.1", "node-gyp rebuild");
    let hash = compute_script_hash(&pkg_dir).expect("script hash");
    write_pkg_json_with_strict_approval(dir.path(), "esbuild", "0.25.1", &hash);
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();

    // Flag ON → suspended.
    let r_on = evaluate_trust(
        &pkg_dir,
        "esbuild",
        "0.25.1",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        true,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(r_on, TrustReason::SuspendedByForceFloor);

    // Flag OFF (same inputs otherwise) → trusted again.
    let r_off = evaluate_trust(
        &pkg_dir,
        "esbuild",
        "0.25.1",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(r_off, TrustReason::StrictBinding);
    assert!(r_off.is_trusted());
}

/// Acceptance #4 (complement): packages with no approval at
/// all are Untrusted regardless of the flag. The flag
/// suppresses would-have-been-trusted results; it does NOT
/// transform Untrusted → SuspendedByForceFloor.
#[test]
fn force_floor_does_not_transform_untrusted_to_suspended() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"name":"proj"}"#, // no trustedDependencies at all
    )
    .unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "no-approval", "1.0.0", "echo hi");
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();

    let with_flag = evaluate_trust(
        &pkg_dir,
        "no-approval",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        true,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(
        with_flag,
        TrustReason::Untrusted,
        "no approval → Untrusted regardless of flag"
    );
    let without_flag = evaluate_trust(
        &pkg_dir,
        "no-approval",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(without_flag, TrustReason::Untrusted);
}

/// Force flag also suspends `ScopedGlob` trust (project
/// `trustedScopes` match). Same semantic as StrictBinding:
/// a loosening extended by project config is suspended by
/// the user kill-switch.
#[test]
fn force_floor_true_suspends_scoped_glob_trust() {
    let dir = tempfile::tempdir().unwrap();
    let body = serde_json::json!({
        "name": "test-project",
        "lpm": {
            "scripts": {
                "trustedScopes": ["@myorg/*"]
            }
        }
    });
    std::fs::write(dir.path().join("package.json"), body.to_string()).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "@myorg/util", "1.0.0", "echo hi");
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();

    let without_flag = evaluate_trust(
        &pkg_dir,
        "@myorg/util",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(without_flag, TrustReason::ScopedGlob);
    assert!(without_flag.is_trusted());

    let with_flag = evaluate_trust(
        &pkg_dir,
        "@myorg/util",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        true,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(with_flag, TrustReason::SuspendedByForceFloor);
    assert!(!with_flag.is_trusted());
}

/// Acceptance #5: SuspendedByForceFloor is classified as
/// not-trusted. Pins the `is_trusted()` contract from the
/// enum side so a future refactor of the boolean can't
/// accidentally flip this variant.
#[test]
fn suspended_by_force_floor_reports_not_trusted() {
    assert!(!TrustReason::SuspendedByForceFloor.is_trusted());
}

/// Force-flag semantic for `BindingDrift`: drift is ALREADY
/// not-trusted (the user approved a different script body
/// previously), so the flag doesn't need to intercept it.
/// `BindingDrift` should pass through unchanged even under
/// the flag. This matters because the UX message for
/// BindingDrift is "re-approve THIS package" — routing it
/// through `SuspendedByForceFloor` would send the wrong
/// remediation.
#[test]
fn force_floor_preserves_binding_drift_distinct_from_suspension() {
    let dir = tempfile::tempdir().unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "sharp", "0.33.0", "node-gyp rebuild");
    // Record an approval with a stale script hash so the
    // strict gate reports BindingDrift instead of Strict.
    write_pkg_json_with_strict_approval(
        dir.path(),
        "sharp",
        "0.33.0",
        "sha256-this-hash-will-not-match",
    );
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();

    let reason = evaluate_trust(
        &pkg_dir,
        "sharp",
        "0.33.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        true, // flag ON
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    // BindingDrift takes precedence — not suspended, because
    // it wasn't trusted to begin with.
    assert_eq!(reason, TrustReason::BindingDrift);
    assert!(!reason.is_trusted());
}

// ── capability gate in evaluate_trust ──

fn capability_test_fixture() -> (
    tempfile::TempDir,
    PackageStore,
    PathBuf,
    HashMap<String, String>,
    SecurityPolicy,
) {
    // Reusable fixture for capability-gate tests: project dir
    // with a package.json that ALREADY has a strict approval
    // for esbuild@1.0.0, plus a store package at the same
    // name+version with a known lifecycle script. Tests
    // vary the capability set / user bound / binding hash
    // they pass in.
    let dir = tempfile::tempdir().unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "esbuild", "1.0.0", "node-gyp rebuild");
    let hash = compute_script_hash(&pkg_dir).expect("script hash");
    write_pkg_json_with_strict_approval(dir.path(), "esbuild", "1.0.0", &hash);
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    (dir, store, pkg_dir, scripts, policy)
}

/// Baseline capability set + trusted binding → passes through.
/// Behavior-preservation check: existing tests assume
/// this. Pins the short-circuit.
#[test]
fn capability_baseline_passes_through_strict_binding() {
    let (dir, _store, pkg_dir, scripts, policy) = capability_test_fixture();
    let baseline = crate::capability::CapabilitySet::default();
    let user = crate::capability::UserBound::default();

    let reason = evaluate_trust(
        &pkg_dir,
        "esbuild",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        false,
        &baseline,
        &user,
        None,
    );
    assert_eq!(reason, TrustReason::StrictBinding);
    assert!(reason.is_trusted());
}

/// Tighter-than-user-bound request + trusted binding → passes
/// through (no approval needed for narrower-than-ceiling
/// rlimits).
#[test]
fn capability_tighter_than_ceiling_passes_through() {
    let (dir, _store, pkg_dir, scripts, policy) = capability_test_fixture();
    let request = crate::capability::CapabilitySet {
        sandbox_limits: [(crate::capability::RlimitKey::Nproc, 512)]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    let user = crate::capability::UserBound {
        sandbox_limits_ceiling: [(crate::capability::RlimitKey::Nproc, 4096)]
            .into_iter()
            .collect(),
    };

    let reason = evaluate_trust(
        &pkg_dir,
        "esbuild",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        false,
        &request,
        &user,
        None,
    );
    assert_eq!(reason, TrustReason::StrictBinding);
}

/// Widening request + legacy binding (capability_hash = None,
/// the state this fixture produces by default) →
/// CapabilityNotApproved. The legacy approval covers baseline
/// only; the widened request is not approved.
#[test]
fn capability_widening_against_legacy_binding_is_not_approved() {
    let (dir, _store, pkg_dir, scripts, policy) = capability_test_fixture();
    let request = crate::capability::CapabilitySet {
        pass_env: ["SSH_AUTH_SOCK".to_string()].into_iter().collect(),
        ..Default::default()
    };
    let user = crate::capability::UserBound::default();

    let reason = evaluate_trust(
        &pkg_dir,
        "esbuild",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        false,
        &request,
        &user,
        None,
    );
    assert_eq!(reason, TrustReason::CapabilityNotApproved);
    assert!(!reason.is_trusted());
}

/// Widening request + binding with matching capability hash →
/// trust granted (the user reviewed the exact widening).
/// Setup uses a helper that writes a capability-hash into the
/// binding directly (the approve-scripts write path is tested separately).
#[test]
fn capability_widening_with_matching_hash_is_approved() {
    let dir = tempfile::tempdir().unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "esbuild", "1.0.0", "node-gyp rebuild");
    let script_hash = compute_script_hash(&pkg_dir).expect("script hash");

    // Build the capability request + its canonical hash.
    let request = crate::capability::CapabilitySet {
        pass_env: ["SSH_AUTH_SOCK".to_string()].into_iter().collect(),
        ..Default::default()
    };
    let cap_hash = request.canonical_hash();

    // Write a package.json that stores BOTH the strict approval
    // (script hash matches) AND the capability hash for the
    // request above.
    let key = "esbuild@1.0.0";
    let body = serde_json::json!({
        "name": "test-project",
        "lpm": {
            "trustedDependencies": {
                key: {
                    "scriptHash": script_hash,
                    "capabilityHash": cap_hash,
                }
            }
        }
    });
    std::fs::write(dir.path().join("package.json"), body.to_string()).unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let user = crate::capability::UserBound::default();

    let reason = evaluate_trust(
        &pkg_dir,
        "esbuild",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        false,
        &request,
        &user,
        None,
    );
    assert_eq!(reason, TrustReason::StrictBinding);
    assert!(reason.is_trusted());
}

/// Widening request + binding with MISMATCHED capability hash
/// (drift) → CapabilityNotApproved. Pins the hash-drift-
/// invalidates-trust rule.
#[test]
fn capability_widening_with_drifted_hash_is_not_approved() {
    let dir = tempfile::tempdir().unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "esbuild", "1.0.0", "node-gyp rebuild");
    let script_hash = compute_script_hash(&pkg_dir).expect("script hash");

    // User approved ONE capability set; package now requests a
    // DIFFERENT one. Hash mismatch → CapabilityNotApproved.
    let approved = crate::capability::CapabilitySet {
        pass_env: ["FOO".to_string()].into_iter().collect(),
        ..Default::default()
    };
    let key = "esbuild@1.0.0";
    let body = serde_json::json!({
        "name": "test-project",
        "lpm": {
            "trustedDependencies": {
                key: {
                    "scriptHash": script_hash,
                    "capabilityHash": approved.canonical_hash(),
                }
            }
        }
    });
    std::fs::write(dir.path().join("package.json"), body.to_string()).unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();

    // Package now requests something different.
    let new_request = crate::capability::CapabilitySet {
        pass_env: ["FOO".to_string(), "BAR".to_string()].into_iter().collect(),
        ..Default::default()
    };
    let user = crate::capability::UserBound::default();

    let reason = evaluate_trust(
        &pkg_dir,
        "esbuild",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        false,
        &new_request,
        &user,
        None,
    );
    assert_eq!(reason, TrustReason::CapabilityNotApproved);
}

/// Widening request + NO binding at all (unapproved package)
/// → the upstream layer returns Untrusted, so the capability
/// gate doesn't fire — we preserve the more actionable
/// "not trusted at all" reason rather than layering
/// CapabilityNotApproved on top.
#[test]
fn capability_widening_on_untrusted_package_keeps_untrusted_reason() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"name":"proj"}"#).unwrap();
    let store = PackageStore::at(dir.path().join("store"));
    let _lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let pkg_dir = write_scripted_pkg(&store, "unapproved", "1.0.0", "echo hi");
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let scripts = read_lifecycle_scripts(&pkg_dir.join("package.json"))
        .unwrap()
        .unwrap();
    let request = crate::capability::CapabilitySet {
        pass_env: ["FOO".to_string()].into_iter().collect(),
        ..Default::default()
    };
    let user = crate::capability::UserBound::default();

    let reason = evaluate_trust(
        &pkg_dir,
        "unapproved",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        false,
        &request,
        &user,
        None,
    );
    assert_eq!(reason, TrustReason::Untrusted);
}

/// force-security-floor + widening request still returns
/// SuspendedByForceFloor, NOT CapabilityNotApproved. The
/// kill-switch takes precedence over the capability gate — a
/// flag-set user's diagnostic should point at the flag, not
/// the capability system.
#[test]
fn capability_widening_under_force_flag_stays_suspended() {
    let (dir, _store, pkg_dir, scripts, policy) = capability_test_fixture();
    let request = crate::capability::CapabilitySet {
        pass_env: ["FOO".to_string()].into_iter().collect(),
        ..Default::default()
    };
    let user = crate::capability::UserBound::default();

    let reason = evaluate_trust(
        &pkg_dir,
        "esbuild",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Deny,
        true, // force-security-floor ON
        &request,
        &user,
        None,
    );
    // Trust was going to be granted (StrictBinding), force
    // flag intercepted before the capability gate could fire.
    assert_eq!(reason, TrustReason::SuspendedByForceFloor);
}

/// CapabilityNotApproved reports not-trusted via
/// `is_trusted()`, ensuring the is_trusted contract stays
/// consistent with the variant's semantic.
#[test]
fn capability_not_approved_reports_not_trusted() {
    assert!(!TrustReason::CapabilityNotApproved.is_trusted());
}

/// the shell invocation for lifecycle scripts must
/// be platform-aware. Before the sandbox returned
/// `UnsupportedPlatform` on Windows so this code path never
/// fired there; with the real backend landed, `sh -c` would
/// fail at spawn because `sh.exe` isn't on the standard Windows
/// PATH. The helper picks `cmd.exe /D /S /C` instead so end-to-end
/// Windows installs actually work.
#[cfg(windows)]
#[test]
fn platform_shell_invocation_uses_cmd_exe_on_windows() {
    let (prog, args) = platform_shell_invocation("node install.js").unwrap();
    assert!(prog.is_absolute());
    assert_eq!(
        prog.file_name().and_then(std::ffi::OsStr::to_str),
        Some("cmd.exe")
    );
    assert_eq!(
        args,
        vec![
            "/D".to_string(),
            "/S".to_string(),
            "/C".to_string(),
            "node install.js".to_string()
        ],
        "Windows lifecycle scripts must run under cmd.exe /D /C, \
             /D suppresses AutoRun, /C runs-and-exits"
    );
}

/// A command shim names its script from `%~dp0`, which is the `PATH` entry
/// cmd.exe found the shim through.
#[cfg(windows)]
#[test]
fn cmd_exe_finds_a_lifecycle_tool_through_a_path_entry_node_can_run() {
    let scratch = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let bin_dir = scratch.path().canonicalize().unwrap().join("bin");
    assert!(
        bin_dir.to_string_lossy().starts_with(r"\\?\"),
        "{bin_dir:?}"
    );
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::write(bin_dir.join("lpm-probe-tool.cmd"), "@echo %~dp0\r\n").unwrap();
    let parent: super::sandbox_env::ChildEnvironment = std::env::vars_os().collect();

    for project_bins in [true, false] {
        let envs = super::script_execution::build_lifecycle_environment(
            &parent,
            project.path(),
            scratch.path(),
            Some(&bin_dir),
            project_bins,
            None,
            None,
            None,
        );
        let path = envs
            .iter()
            .find(|(name, _)| name == "PATH")
            .map(|(_, value)| value.clone())
            .unwrap();
        assert_eq!(
            std::env::split_paths(&path).next(),
            Some(lpm_common::symlink::windows_plain_path(&bin_dir)),
        );

        let (shell, args) = platform_shell_invocation("lpm-probe-tool").unwrap();
        let output = std::process::Command::new(shell)
            .args(args)
            .current_dir(project.path())
            .env_clear()
            .envs(envs)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let found_in = String::from_utf8_lossy(&output.stdout);
        let found_in = found_in.trim();
        assert!(
            !found_in.starts_with(r"\\?\"),
            "project_bins={project_bins}: {found_in}"
        );
        assert!(
            Path::new(found_in).join("lpm-probe-tool.cmd").is_file(),
            "project_bins={project_bins}: {found_in}"
        );
    }
}

#[cfg(unix)]
#[test]
fn platform_shell_invocation_uses_sh_on_unix() {
    let (prog, args) = platform_shell_invocation("node install.js").unwrap();
    assert_eq!(prog, std::path::Path::new("/bin/sh"));
    assert_eq!(
        args,
        vec!["-c".to_string(), "node install.js".to_string()],
        "POSIX hosts must use an absolute shell path so package-local PATH entries cannot intercept lifecycle execution"
    );
}

/// the lifecycle PATH must use the host's
/// native separator and a non-empty fallback for the case where
/// the caller didn't pass through a parent PATH. The previous
/// helper inlined POSIX `:` + `/usr/bin:/bin`, producing
/// `node_modules\.bin:<parent>` on Windows — a single malformed
/// entry that no PATH lookup would resolve.
#[cfg(windows)]
#[test]
fn build_lifecycle_path_uses_semicolon_and_system32_on_windows() {
    let project = std::path::PathBuf::from(r"C:\proj");
    // With an inherited parent PATH.
    let with_parent = build_lifecycle_path(
        &project,
        None,
        Some(std::ffi::OsStr::new(
            r"C:\OtherTool\bin;C:\Windows\System32",
        )),
    )
    .into_string()
    .unwrap();
    assert!(
        with_parent.starts_with(r"C:\proj\node_modules\.bin;"),
        "node_modules\\.bin must lead the PATH with a `;` separator: {with_parent}"
    );
    assert!(
        with_parent.contains(r"C:\OtherTool\bin"),
        "inherited parent PATH must be appended: {with_parent}"
    );

    // Without an inherited parent PATH (fallback path).
    let fallback = build_lifecycle_path(&project, None, None)
        .into_string()
        .unwrap();
    assert!(
        fallback.starts_with(r"C:\proj\node_modules\.bin;"),
        "fallback PATH must still lead with node_modules\\.bin: {fallback}"
    );
    assert!(
        fallback.contains(r"C:\Windows\System32"),
        "fallback must include System32 so cmd.exe / where.exe resolve: {fallback}"
    );
    assert!(
        !fallback.contains("/usr/bin"),
        "fallback must NOT leak POSIX defaults on Windows: {fallback}"
    );
}

#[cfg(unix)]
#[test]
fn build_lifecycle_path_uses_colon_and_usr_bin_on_unix() {
    let project = std::path::PathBuf::from("/proj");
    let with_parent = build_lifecycle_path(
        &project,
        None,
        Some(std::ffi::OsStr::new("/opt/tool/bin:/usr/local/bin")),
    )
    .into_string()
    .unwrap();
    assert!(
        with_parent.starts_with("/proj/node_modules/.bin:"),
        "node_modules/.bin must lead with `:` separator: {with_parent}"
    );

    let fallback = build_lifecycle_path(&project, None, None)
        .into_string()
        .unwrap();
    assert!(
        fallback.starts_with("/proj/node_modules/.bin:/usr/bin:/bin"),
        "fallback must keep the historical POSIX shape: {fallback}"
    );
}

/// A workspace member's scripts find the root's tools after their own, as
/// npm and pnpm put the root's `node_modules/.bin` on a member's `PATH`.
#[cfg(unix)]
#[test]
fn a_workspace_members_lifecycle_path_has_the_roots_tools_after_its_own() {
    let path = build_lifecycle_path(
        std::path::Path::new("/ws/packages/lib"),
        Some(std::path::Path::new("/ws")),
        Some(std::ffi::OsStr::new("/usr/bin")),
    );
    assert_eq!(
        path,
        "/ws/packages/lib/node_modules/.bin:/ws/node_modules/.bin:/usr/bin"
    );
}

/// `@myorg/*` glob must match exactly the `@myorg` scope —
/// `@myorg-evil/pkg` is a different scope and must NOT inherit
/// the trust. Previously the `starts_with("@myorg")` check let a
/// lookalike scope bypass the lifecycle approval gate.
#[test]
fn trusted_scope_glob_requires_exact_scope_boundary() {
    let scopes = vec!["@myorg/*".to_string()];

    // Real members of the trusted scope.
    assert!(name_matches_trusted_scope("@myorg/build-helper", &scopes));
    assert!(name_matches_trusted_scope("@myorg/x", &scopes));

    // Lookalike scopes that previously matched via starts_with —
    // must NOT match after the fix.
    assert!(
        !name_matches_trusted_scope("@myorg-evil/pkg", &scopes),
        "@myorg-evil is a distinct scope and must not inherit @myorg trust",
    );
    assert!(
        !name_matches_trusted_scope("@myorganization/pkg", &scopes),
        "@myorganization is a distinct scope and must not inherit @myorg trust",
    );
    assert!(
        !name_matches_trusted_scope("@myorg", &scopes),
        "bare `@myorg` (no member) must not match `@myorg/*`",
    );
}

#[test]
fn trusted_scope_exact_pattern_still_matches() {
    let scopes = vec!["exact-pkg".to_string()];
    assert!(name_matches_trusted_scope("exact-pkg", &scopes));
    assert!(!name_matches_trusted_scope("exact-pkg-evil", &scopes));
    assert!(!name_matches_trusted_scope("other-pkg", &scopes));
}

#[cfg(unix)]
#[test]
fn publish_lifecycle_rejects_replaced_directory_before_sandbox_configuration() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let member = root.join("member");
    let outside = root.join("outside");
    let runtime = root.join("runtime");
    for path in [&member, &outside, &runtime] {
        std::fs::create_dir(path).unwrap();
    }
    let retained =
        cap_std::fs::Dir::open_ambient_dir(&member, cap_std::ambient_authority()).unwrap();
    std::fs::rename(&member, root.join("original-member")).unwrap();
    std::os::unix::fs::symlink(&outside, &member).unwrap();
    let result = super::script_execution::execute_publish_lifecycle_script(
        "printf marker > \"$INIT_CWD/outside-ran\"",
        "fixture",
        "1.0.0",
        &member,
        &retained,
        &[("INIT_CWD".into(), member.as_os_str().to_owned())],
        &super::script_execution::PublishReads::default(),
        &runtime,
        &runtime,
        &runtime,
        std::time::Duration::from_secs(5),
        Some("the command again"),
    );
    assert!(
        !outside.join("outside-ran").exists(),
        "sandbox granted the replacement directory write access: {result:?}"
    );
    assert!(result.is_err(), "replaced source directory was accepted");
}

#[test]
fn legacy_build_order_traverses_unscripted_alias_and_peer_dependencies() {
    let packages = ["a-consumer", "z-helper"].map(|name| ScriptablePackage {
        instance_id: None,
        name: name.into(),
        version: "1.0.0".into(),
        integrity: None,
        wrapper_id: None,
        store_path: name.into(),
        pristine_path: "pristine".into(),
        source_integrity: "sha512-unused".into(),
        graph_key_digest: None,
        scripts: HashMap::new(),
        is_built: false,
        build_marker_key: None,
        is_trusted: true,
        trust_reason: TrustReason::StrictBinding,
        is_exclusively_optional: false,
    });
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.packages = vec![
        lpm_lockfile::LockedPackage {
            name: "a-consumer".into(),
            version: "1.0.0".into(),
            dependencies: vec!["bridge@1.0.0".into()],
            alias_dependencies: vec![["bridge".into(), "b-middle".into()]],
            ..Default::default()
        },
        lpm_lockfile::LockedPackage {
            name: "b-middle".into(),
            version: "1.0.0".into(),
            peers: vec!["z-helper@1.0.0".into()],
            ..Default::default()
        },
        lpm_lockfile::LockedPackage {
            name: "z-helper".into(),
            version: "1.0.0".into(),
            ..Default::default()
        },
    ];
    let layers = package_build_layers(packages.iter().collect(), &lockfile);
    assert_eq!(layers.len(), 2);
    assert_eq!(layers[0][0].name, "z-helper");
    assert_eq!(layers[1][0].name, "a-consumer");
}

#[test]
fn a_green_run_keeps_only_the_machines_entries_of_an_inherited_path() {
    let project = tempfile::tempdir().unwrap();
    let project_dir = project.path();
    let machine = tempfile::tempdir().unwrap();
    let scratch_bin = machine.path().join("scratch-bin");
    let first_machine_bin = machine.path().join("bin");
    let last_machine_bin = machine.path().join("sbin");
    let other_projects_bin = machine.path().join("other-project/node_modules/.bin");
    let project_bin = project_dir.join("node_modules/.bin");
    // The project's own tools, such as a Python environment kept in it.
    let project_tools = project_dir.join(".venv/bin");
    let lpm_state_bin = project_dir.join(".lpm/tools/bin");
    for directory in [
        &scratch_bin,
        &first_machine_bin,
        &last_machine_bin,
        &other_projects_bin,
        &project_bin,
        &project_tools,
        &lpm_state_bin,
    ] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let inherited = std::env::join_paths([
        project_bin.clone(),
        first_machine_bin.clone(),
        PathBuf::new(),
        PathBuf::from("."),
        PathBuf::from("relative/bin"),
        project_tools.clone(),
        lpm_state_bin,
        other_projects_bin,
        last_machine_bin.clone(),
    ])
    .unwrap();
    let mut parent = super::sandbox_env::ChildEnvironment::new();
    parent.insert("PATH".into(), inherited);
    parent.insert("NoDefaultCurrentDirectoryInExePath".into(), "0".into());
    let values = |envs: &[(std::ffi::OsString, std::ffi::OsString)], name: &str| {
        envs.iter()
            .filter(|(key, _)| key.to_string_lossy().eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
            .collect::<Vec<_>>()
    };
    let path_of = |envs: &[(std::ffi::OsString, std::ffi::OsString)]| {
        let paths = values(envs, "PATH");
        assert_eq!(paths.len(), 1, "{envs:?}");
        std::env::split_paths(&paths[0]).collect::<Vec<_>>()
    };

    let green = super::script_execution::build_lifecycle_environment(
        &parent,
        project_dir,
        machine.path(),
        Some(&scratch_bin),
        false,
        None,
        None,
        None,
    );
    assert_eq!(
        path_of(&green),
        [
            scratch_bin.clone(),
            first_machine_bin.clone(),
            project_tools,
            last_machine_bin.clone()
        ]
    );
    assert_eq!(values(&green, "NoDefaultCurrentDirectoryInExePath"), ["1"]);

    let approved = super::script_execution::build_lifecycle_environment(
        &parent,
        project_dir,
        machine.path(),
        Some(&scratch_bin),
        true,
        None,
        None,
        None,
    );
    let approved_path = path_of(&approved);
    assert_eq!(approved_path[..2], [scratch_bin, project_bin]);
    assert_eq!(approved_path.last(), Some(&last_machine_bin));
    assert!(
        approved_path.contains(&first_machine_bin),
        "{approved_path:?}"
    );
    assert_eq!(
        values(&approved, "NoDefaultCurrentDirectoryInExePath"),
        ["0"]
    );
}

#[test]
fn a_green_run_whose_inherited_path_names_no_machine_directory_searches_no_empty_entry() {
    let project = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let project_bin = project.path().join("node_modules/.bin");
    std::fs::create_dir_all(&project_bin).unwrap();

    for inherited in [project_bin.as_os_str(), std::ffi::OsStr::new("")] {
        let mut parent = super::sandbox_env::ChildEnvironment::new();
        parent.insert("PATH".into(), inherited.to_owned());
        let green = super::script_execution::build_lifecycle_environment(
            &parent,
            project.path(),
            scratch.path(),
            Some(scratch.path()),
            false,
            None,
            None,
            None,
        );
        let path = green
            .iter()
            .find(|(key, _)| key == "PATH")
            .map(|(_, value)| value.clone())
            .unwrap();

        let entries: Vec<PathBuf> = std::env::split_paths(&path).collect();
        // The shell reads an empty entry as the current directory, which is
        // the package's.
        assert!(
            entries
                .iter()
                .all(|entry| entry.is_absolute() && entry != &project_bin),
            "{path:?}"
        );
        assert_eq!(entries[0], scratch.path());
        assert!(
            entries.len() > 1,
            "the system directories stand in: {path:?}"
        );
    }
}

#[test]
fn a_binding_gyp_package_that_names_no_install_script_gets_the_implied_build() {
    let package = tempfile::tempdir().unwrap();
    let manifest = package.path().join("package.json");
    std::fs::write(&manifest, r#"{"name":"native","version":"1.0.0"}"#).unwrap();
    assert!(read_lifecycle_scripts(&manifest).unwrap().is_none());

    std::fs::write(package.path().join("binding.gyp"), "{}").unwrap();

    assert_eq!(
        read_lifecycle_scripts(&manifest).unwrap(),
        Some(HashMap::from([(
            "install".to_string(),
            "node-gyp rebuild".to_string()
        )]))
    );
}

#[test]
fn a_binding_gyp_package_keeps_the_install_script_it_names() {
    let package = tempfile::tempdir().unwrap();
    let manifest = package.path().join("package.json");
    std::fs::write(
        &manifest,
        r#"{"name":"native","version":"1.0.0","scripts":{"install":"node-gyp-build"}}"#,
    )
    .unwrap();
    std::fs::write(package.path().join("binding.gyp"), "{}").unwrap();

    assert_eq!(
        read_lifecycle_scripts(&manifest).unwrap(),
        Some(HashMap::from([(
            "install".to_string(),
            "node-gyp-build".to_string()
        )]))
    );
}

/// What `scope` offers a script whose `PATH` leads to a Node with npm.
fn tools_beside_a_node_with_npm(
    scope: lifecycle_tools::ToolScope<'_>,
) -> (tempfile::TempDir, lifecycle_tools::LifecycleTools) {
    let root = tempfile::tempdir().unwrap();
    let node_bin = bundled_node_gyp::tests::node_with_npm(&root.path().join("node"), "11.2.0", "");
    let scratch = root.path().join("scratch");
    std::fs::create_dir(&scratch).unwrap();
    let tools = lifecycle_tools::LifecycleTools::prepare(
        root.path(),
        None,
        root.path(),
        &scratch,
        scope,
        Some(node_bin.as_os_str()),
        &Default::default(),
        None,
    )
    .unwrap();
    (root, tools)
}

fn green_scope<'a>(
    registry_packages: &'a RegistryPackages,
    scripts: &'a HashMap<String, String>,
) -> lifecycle_tools::ToolScope<'a> {
    lifecycle_tools::ToolScope::GreenTools {
        registry_packages,
        project_publishers: &[],
        scripts,
    }
}

#[test]
fn an_approved_script_is_offered_the_node_gyp_of_the_npm_beside_node() {
    let (_root, tools) = tools_beside_a_node_with_npm(lifecycle_tools::ToolScope::Dependencies);

    let offered = tools.node_gyp.as_ref().expect("npm's node-gyp is offered");
    assert!(offered.script.ends_with("node-gyp/bin/node-gyp.js"));
    assert!(tools.bins.iter().any(|bin| bin.name == "node-gyp"));
    assert!(tools.sandbox_read_dirs().contains(&offered.command_dir));
    assert_ne!(offered.command_dir, tools.bin_dir);
}

#[test]
fn a_green_script_is_offered_node_gyp_only_when_its_commands_lead_to_it() {
    let registry_packages = RegistryPackages::default();
    for (script, offered) in [
        ("node-gyp rebuild", true),
        ("node-gyp-build", true),
        ("tsc", false),
    ] {
        let scripts = HashMap::from([("install".to_string(), script.to_string())]);

        let (_root, tools) =
            tools_beside_a_node_with_npm(green_scope(&registry_packages, &scripts));

        assert_eq!(tools.node_gyp.is_some(), offered, "{script}");
    }
}

/// The value of each variable named `name`, as a script's environment
/// lists them: one that is set twice shows twice.
fn values_of(envs: &[(std::ffi::OsString, std::ffi::OsString)], name: &str) -> Vec<PathBuf> {
    envs.iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| PathBuf::from(value))
        .collect()
}

#[test]
fn the_offered_node_gyp_follows_every_package_command_and_precedes_the_callers_path() {
    let (root, tools) = tools_beside_a_node_with_npm(lifecycle_tools::ToolScope::Dependencies);
    let project = root.path().join("project");
    let caller = root.path().join("caller-bin");
    let parent = HashMap::from([
        ("PATH".into(), caller.clone().into_os_string()),
        (
            "npm_config_node_gyp".into(),
            "/elsewhere/node-gyp.js".into(),
        ),
    ]);
    let offered = tools.node_gyp.as_ref().unwrap();
    // A script's `PATH` names LPM's own directories without the prefix a
    // resolved path carries on Windows.
    let plain = |path: &Path| lpm_common::symlink::windows_plain_path(path);
    let environment = |project_bins| {
        super::script_execution::build_lifecycle_environment(
            &parent,
            &project,
            Path::new("/tmp"),
            Some(&tools.bin_dir),
            project_bins,
            tools.node_gyp.as_ref(),
            None,
            None,
        )
    };

    let approved = environment(true);
    let path: Vec<_> = std::env::split_paths(&values_of(&approved, "PATH")[0]).collect();
    assert_eq!(
        path,
        [
            plain(&tools.bin_dir),
            project.join("node_modules").join(".bin"),
            plain(&offered.command_dir),
            caller.clone(),
        ]
    );
    assert_eq!(
        values_of(&approved, "npm_config_node_gyp"),
        std::slice::from_ref(&offered.script),
        "the caller's own setting is replaced, not kept beside it"
    );

    let green = environment(false);
    let path: Vec<_> = std::env::split_paths(&values_of(&green, "PATH")[0]).collect();
    assert_eq!(
        path,
        [plain(&tools.bin_dir), plain(&offered.command_dir), caller]
    );
}

#[test]
fn a_sandboxed_script_that_can_download_keeps_node_headers_where_it_may_write() {
    let home_dir = tempfile::tempdir().unwrap();
    let home = home_dir.path();
    let empty_env = super::sandbox_env::ChildEnvironment::new();
    let online = lpm_sandbox::SandboxOptions::default();
    let offline = lpm_sandbox::SandboxOptions::with_deny_outbound_network(true);
    let chosen = |mode, options, version| {
        super::script_execution::sandboxed_headers_dir(mode, options, home, &empty_env, version)
    };

    let redirected = cfg!(any(target_os = "macos", windows)).then(|| home.join(".node-gyp"));
    assert_eq!(
        chosen(lpm_sandbox::SandboxMode::Enforce, &online, None),
        redirected
    );
    assert_eq!(
        chosen(lpm_sandbox::SandboxMode::Enforce, &offline, None),
        None
    );
    assert_eq!(
        chosen(lpm_sandbox::SandboxMode::Disabled, &online, None),
        None
    );
    assert_eq!(
        chosen(lpm_sandbox::SandboxMode::LogOnly, &online, None),
        None
    );

    // Once cached headers exist in the platform cache directory, strict mode
    // selects that directory deterministically without needing network access.
    let candidate_roots =
        super::script_execution::node_gyp_header_candidate_roots(home, &empty_env);
    let primary_root = candidate_roots[0].clone();
    std::fs::create_dir_all(primary_root.join("24.24.0")).unwrap();
    std::fs::write(primary_root.join("24.24.0/installVersion"), "11\n").unwrap();
    assert_eq!(
        chosen(lpm_sandbox::SandboxMode::Enforce, &offline, None),
        Some(primary_root.clone())
    );

    // When a second candidate root holds headers matching the active Node
    // version while the primary root only has an older version, prefer the
    // active Node version's root.
    if let Some(secondary_root) = candidate_roots.get(1) {
        std::fs::create_dir_all(secondary_root.join("22.14.0")).unwrap();
        std::fs::write(secondary_root.join("22.14.0/installVersion"), "11\n").unwrap();
        assert_eq!(
            chosen(
                lpm_sandbox::SandboxMode::Enforce,
                &offline,
                Some("v22.14.0"),
            ),
            Some(secondary_root.clone())
        );
        assert_eq!(
            chosen(lpm_sandbox::SandboxMode::Enforce, &offline, Some("24.24.0"),),
            Some(primary_root)
        );
    }

    // Symlinked header roots must be rejected so strict sandbox never widens
    // read access through an attacker-controlled symlink.
    #[cfg(unix)]
    {
        let symlink_home = tempfile::tempdir().unwrap();
        let target_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(target_dir.path().join("24.24.0")).unwrap();
        std::fs::write(target_dir.path().join("24.24.0/installVersion"), "11\n").unwrap();
        let first_root = super::script_execution::node_gyp_header_candidate_roots(
            symlink_home.path(),
            &empty_env,
        )
        .into_iter()
        .next()
        .unwrap();
        std::fs::create_dir_all(first_root.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target_dir.path(), &first_root).unwrap();
        assert_eq!(
            super::script_execution::sandboxed_headers_dir(
                lpm_sandbox::SandboxMode::Enforce,
                &offline,
                symlink_home.path(),
                &empty_env,
                Some("24.24.0"),
            ),
            None,
            "symlinked node-gyp header cache root must never be selected"
        );
    }
}

#[test]
fn isolated_npm_configs_use_distinct_empty_files_in_lifecycle_tmpdir() {
    let scratch = tempfile::tempdir().unwrap();
    let configs = super::script_execution::prepare_isolated_npm_configs(scratch.path()).unwrap();
    assert_ne!(configs.userconfig, configs.globalconfig);
    assert!(configs.userconfig.is_file());
    assert!(configs.globalconfig.is_file());
    assert_eq!(std::fs::read(&configs.userconfig).unwrap(), b"");
    assert_eq!(std::fs::read(&configs.globalconfig).unwrap(), b"");

    let parent = HashMap::new();
    let envs = super::script_execution::build_lifecycle_environment(
        &parent,
        scratch.path(),
        scratch.path(),
        None,
        true,
        None,
        None,
        Some(&configs),
    );
    assert_eq!(
        values_of(&envs, "NPM_CONFIG_USERCONFIG"),
        std::slice::from_ref(&configs.userconfig)
    );
    assert_eq!(
        values_of(&envs, "NPM_CONFIG_GLOBALCONFIG"),
        std::slice::from_ref(&configs.globalconfig)
    );

    // When sandboxing is disabled (`isolated_npm_configs = None`), host npmrc
    // variables must pass through untouched instead of being replaced by scratch files.
    let mut host_env = HashMap::new();
    let host_npmrc = scratch.path().join("host-user.npmrc");
    host_env.insert(
        std::ffi::OsString::from("NPM_CONFIG_USERCONFIG"),
        host_npmrc.clone().into_os_string(),
    );
    let no_sandbox_envs = super::script_execution::build_lifecycle_environment(
        &host_env,
        scratch.path(),
        scratch.path(),
        None,
        true,
        None,
        None,
        None,
    );
    assert_eq!(
        values_of(&no_sandbox_envs, "NPM_CONFIG_USERCONFIG"),
        std::slice::from_ref(&host_npmrc)
    );
}

#[test]
fn the_headers_folder_is_set_whoever_supplies_node_gyp_unless_the_caller_chose_one() {
    let root = tempfile::tempdir().unwrap();
    let headers_dir = root.path().join(".node-gyp");
    let environment = |parent: &HashMap<std::ffi::OsString, std::ffi::OsString>, headers| {
        super::script_execution::build_lifecycle_environment(
            parent,
            root.path(),
            Path::new("/tmp"),
            None,
            true,
            None,
            headers,
            None,
        )
    };

    assert_eq!(
        values_of(
            &environment(&HashMap::new(), Some(&headers_dir)),
            "npm_config_devdir"
        ),
        std::slice::from_ref(&headers_dir)
    );
    assert!(values_of(&environment(&HashMap::new(), None), "npm_config_devdir").is_empty());

    for name in ["NPM_CONFIG_DEVDIR", "npm_package_config_node_gyp_devdir"] {
        let parent = HashMap::from([(name.into(), "/elsewhere".into())]);
        let set = environment(&parent, Some(&headers_dir));
        assert_eq!(values_of(&set, name), [PathBuf::from("/elsewhere")]);
        assert_eq!(
            values_of(&set, "npm_config_devdir").len(),
            usize::from(name == "NPM_CONFIG_DEVDIR")
        );
    }
}

#[test]
fn a_build_that_leads_to_node_gyp_lacks_it_only_when_nothing_supplies_one() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("project");
    let host_bin = root.path().join("host-bin");
    let scratch = root.path().join("scratch");
    for directory in [&host_bin, &scratch] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let registry_packages = RegistryPackages::default();
    let native = HashMap::from([("install".to_string(), "node-gyp rebuild".to_string())]);
    let other = HashMap::from([("install".to_string(), "tsc".to_string())]);
    let tools = lifecycle_tools::LifecycleTools::prepare(
        root.path(),
        None,
        root.path(),
        &scratch,
        green_scope(&registry_packages, &native),
        Some(host_bin.as_os_str()),
        &Default::default(),
        None,
    )
    .unwrap();
    let lacks = |scripts| tools.lacks_node_gyp(scripts, &project, Some(host_bin.as_os_str()));

    assert!(lacks(&native));
    assert!(!lacks(&other));

    let command = if cfg!(windows) {
        "node-gyp.cmd"
    } else {
        "node-gyp"
    };
    std::fs::write(host_bin.join(command), "").unwrap();
    assert!(!lacks(&native), "the caller's own node-gyp answers");
}

/// A store entry under `links_root` for `name`, with `deps`, whose package
/// directory holds files.
fn stored_entry(
    links_root: &Path,
    name: &str,
    deps: Vec<lpm_store::v2::link_meta::LinkMetaDep>,
) -> (std::sync::Arc<lpm_store::v2::GraphKey>, std::path::PathBuf) {
    let key = std::sync::Arc::new(lpm_store::v2::GraphKey::derive(
        &lpm_store::v2::GraphKeyInputs::new(
            name,
            "1.0.0",
            lpm_store::v2::PlatformTuple::current(),
            lpm_store::v2::LinkerModeTag::Isolated,
        ),
    ));
    let link_dir = links_root.join(key.dir_name());
    let package_dir = link_dir.join("node_modules").join(name);
    std::fs::create_dir_all(&package_dir).unwrap();
    std::fs::write(
        package_dir.join("package.json"),
        format!(r#"{{"name":"{name}","version":"1.0.0"}}"#),
    )
    .unwrap();
    let sri = lpm_store::compute_sri_hash(name.as_bytes());
    lpm_store::v2::LinkMeta::new(
        &key,
        sri.as_str(),
        format!("objects/{sri}"),
        deps,
        std::sync::Arc::new(lpm_store::v2::LinkMetaPlatform {
            os: "darwin".into(),
            cpu: "arm64".into(),
            libc: None,
        }),
    )
    .write_to(&link_dir)
    .unwrap();
    (key, package_dir)
}

/// A linked store entry for `name` in the store at `store_dir`, whose link
/// leads to `directory`.
fn linked_entry(
    store_dir: &Path,
    name: &str,
    directory: &Path,
) -> std::sync::Arc<lpm_store::v2::GraphKey> {
    let key = std::sync::Arc::new(lpm_store::v2::GraphKey::derive(
        &lpm_store::v2::GraphKeyInputs::new(
            name,
            "1.0.0",
            lpm_store::v2::PlatformTuple::current(),
            lpm_store::v2::LinkerModeTag::Isolated,
        ),
    ));
    lpm_store::v2::Store::at(store_dir.to_path_buf())
        .populate_linked_directory_entry(lpm_store::v2::LinkedDirectoryEntryRequest {
            graph_key: std::sync::Arc::clone(&key),
            source_sri: lpm_store::compute_sri_hash(format!("linked {name}").as_bytes()),
            directory: directory.to_path_buf(),
            platform: std::sync::Arc::new(lpm_store::v2::LinkMetaPlatform {
                os: "darwin".into(),
                cpu: "arm64".into(),
                libc: None,
            }),
        })
        .unwrap();
    key
}

/// A registry `consumer` in a store whose dependency `helper` is a linked
/// entry for the workspace member at `ws/packages/helper` (its publish
/// directory `dist` when `publish_dir`), whose own install linked `leaf`
/// from the store and holds a link to a stray folder elsewhere.
struct LinkedMemberFixture {
    root: tempfile::TempDir,
    links_root: PathBuf,
    consumer_key: std::sync::Arc<lpm_store::v2::GraphKey>,
    consumer_dir: PathBuf,
    /// The member's package directory, canonical.
    member: PathBuf,
    /// The folder the linked entry links to, canonical.
    linked_folder: PathBuf,
    leaf_dir: PathBuf,
    stray: PathBuf,
    /// The workspace member `helper2`, canonical, when the member's install
    /// linked it through its linked store entry.
    sibling: Option<PathBuf>,
}

impl LinkedMemberFixture {
    fn new(publish_dir: bool) -> Self {
        Self::with_folder_at("ws/packages/helper", publish_dir)
    }

    /// A consumer whose dependency `helper` is a linked entry to the folder
    /// at `relative` below the fixture's root.
    fn with_folder_at(relative: &str, publish_dir: bool) -> Self {
        Self::build(relative, publish_dir, None)
    }

    /// A consumer that depends on the stored `leaf` itself too, beside its
    /// linked `helper`.
    fn with_stored_leaf() -> Self {
        Self::build("ws/packages/helper", false, Some("leaf"))
    }

    /// A consumer that depends on the stored `leaf` under its own name,
    /// `consumer`, which links it inside the consumer's own folder.
    fn with_leaf_named_like_the_consumer() -> Self {
        Self::build("ws/packages/helper", false, Some("consumer"))
    }

    /// A consumer whose linked member `helper` loads the member `helper2`,
    /// which the member's own install linked through `helper2`'s linked
    /// store entry.
    fn with_linked_sibling() -> Self {
        Self::with_sibling(false)
    }

    /// A consumer whose linked `helper` loads `helper2` as in
    /// [`Self::with_linked_sibling`], and which depends on `helper2` itself
    /// too, through the same linked store entry. The consumer's edges are
    /// walked by name, so `helper`'s install reaches `helper2` first.
    #[cfg(unix)]
    fn with_linked_sibling_the_consumer_needs_too() -> Self {
        Self::with_sibling(true)
    }

    fn with_sibling(consumer_needs_it: bool) -> Self {
        let mut fixture = Self::new(false);
        let sibling = fixture.root.path().join("ws/packages/helper2");
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(
            sibling.join("package.json"),
            r#"{"name":"helper2","version":"1.0.0"}"#,
        )
        .unwrap();
        let sibling = sibling.canonicalize().unwrap();
        let key = linked_entry(&fixture.root.path().join("store"), "helper2", &sibling);
        lpm_common::create_dir_symlink_or_junction(
            &fixture
                .links_root
                .join(key.dir_name())
                .join("node_modules/helper2"),
            &fixture.member.join("node_modules/helper2"),
        )
        .unwrap();
        if consumer_needs_it {
            let consumer_links = fixture.consumer_dir.parent().unwrap();
            let link_dir = consumer_links.parent().unwrap();
            let mut meta = lpm_store::v2::LinkMeta::read_from(link_dir).unwrap();
            meta.deps.push(lpm_store::v2::link_meta::LinkMetaDep {
                local: "helper2".into(),
                target_graph_key: key.digest_hex(),
                target_name: "helper2".into(),
                target_version: "1.0.0".into(),
            });
            meta.write_to(link_dir).unwrap();
            lpm_common::create_dir_symlink_or_junction(
                Path::new(&format!("../../{}/node_modules/helper2", key.dir_name())),
                &consumer_links.join("helper2"),
            )
            .unwrap();
        }
        fixture.sibling = Some(sibling);
        fixture
    }

    /// `helper2`'s linked store entry, by its link, canonical.
    fn sibling_entry_link(&self) -> PathBuf {
        let through = std::fs::read_link(self.member.join("node_modules/helper2")).unwrap();
        through
            .parent()
            .unwrap()
            .canonicalize()
            .unwrap()
            .join("helper2")
    }

    /// `leaf_as` names the consumer's dependency on the stored `leaf`, when
    /// it has one.
    fn build(relative: &str, publish_dir: bool, leaf_as: Option<&str>) -> Self {
        let root = tempfile::tempdir().unwrap();
        let store = lpm_store::v2::Store::at(root.path().join("store"));
        let links_root = store.paths().links_root();
        std::fs::create_dir_all(&links_root).unwrap();

        let (leaf_key, leaf_dir) = stored_entry(&links_root, "leaf", Vec::new());
        let member = root.path().join(relative);
        std::fs::create_dir_all(member.join("node_modules")).unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"helper","version":"1.0.0"}"#,
        )
        .unwrap();
        lpm_common::create_dir_symlink_or_junction(&leaf_dir, &member.join("node_modules/leaf"))
            .unwrap();
        let stray = root.path().join("elsewhere");
        std::fs::create_dir_all(&stray).unwrap();
        lpm_common::create_dir_symlink_or_junction(&stray, &member.join("node_modules/stray"))
            .unwrap();
        if publish_dir {
            std::fs::create_dir_all(member.join("dist")).unwrap();
            std::fs::write(
                member.join("dist/package.json"),
                r#"{"name":"helper","version":"1.0.0"}"#,
            )
            .unwrap();
        }
        let member = member.canonicalize().unwrap();
        let linked_folder = if publish_dir {
            member.join("dist")
        } else {
            member.clone()
        };
        let helper_key = linked_entry(&root.path().join("store"), "helper", &linked_folder);

        let mut consumer_deps = vec![lpm_store::v2::link_meta::LinkMetaDep {
            local: "helper".into(),
            target_graph_key: helper_key.digest_hex(),
            target_name: "helper".into(),
            target_version: "1.0.0".into(),
        }];
        if let Some(local) = leaf_as {
            consumer_deps.push(lpm_store::v2::link_meta::LinkMetaDep {
                local: local.into(),
                target_graph_key: leaf_key.digest_hex(),
                target_name: "leaf".into(),
                target_version: "1.0.0".into(),
            });
        }
        let (consumer_key, consumer_dir) = stored_entry(&links_root, "consumer", consumer_deps);
        let consumer_links = consumer_dir.parent().unwrap();
        lpm_common::create_dir_symlink_or_junction(
            Path::new(&format!(
                "../../{}/node_modules/helper",
                helper_key.dir_name()
            )),
            &consumer_links.join("helper"),
        )
        .unwrap();
        match leaf_as {
            Some("leaf") => lpm_common::create_dir_symlink_or_junction(
                Path::new(&format!("../../{}/node_modules/leaf", leaf_key.dir_name())),
                &consumer_links.join("leaf"),
            )
            .unwrap(),
            Some(local) => {
                let own = consumer_dir.join("node_modules");
                std::fs::create_dir_all(&own).unwrap();
                lpm_common::create_dir_symlink_or_junction(&leaf_dir, &own.join(local)).unwrap();
            }
            None => {}
        }
        let leaf_dir = leaf_dir.canonicalize().unwrap();
        let stray = stray.canonicalize().unwrap();
        Self {
            root,
            links_root,
            consumer_key,
            consumer_dir,
            member,
            linked_folder,
            leaf_dir,
            stray,
            sibling: None,
        }
    }

    fn workspace_folders(&self) -> lifecycle_tools::WorkspaceFolders {
        let mut folders = HashMap::new();
        folders.insert(self.member.clone(), self.member.clone());
        folders.insert(self.linked_folder.clone(), self.member.clone());
        if let Some(sibling) = &self.sibling {
            folders.insert(sibling.clone(), sibling.clone());
        }
        lifecycle_tools::WorkspaceFolders::from_folders(folders)
    }

    fn prepare(
        &self,
        folders: &lifecycle_tools::WorkspaceFolders,
    ) -> Result<lifecycle_tools::LifecycleTools, String> {
        self.prepare_with_scope(folders, lifecycle_tools::ToolScope::Dependencies)
    }

    fn prepare_with_scope(
        &self,
        folders: &lifecycle_tools::WorkspaceFolders,
        scope: lifecycle_tools::ToolScope<'_>,
    ) -> Result<lifecycle_tools::LifecycleTools, String> {
        let scratch = self.root.path().join("scratch");
        let _ = std::fs::create_dir(&scratch);
        lifecycle_tools::LifecycleTools::prepare(
            &self.consumer_dir,
            Some(&self.consumer_key.digest_hex()),
            &self.links_root,
            &scratch,
            scope,
            None,
            folders,
            None,
        )
    }
}

#[test]
fn a_lifecycle_package_depending_on_a_linked_member_reads_the_member_and_what_it_installed() {
    let fixture = LinkedMemberFixture::new(false);

    let tools = fixture
        .prepare(&fixture.workspace_folders())
        .expect("a linked member is a dependency the script may read");

    assert_eq!(
        tools.workspace_read_dirs,
        vec![lpm_sandbox::WorkspaceReadDir {
            dir: fixture.member.clone(),
            excluded: Vec::new(),
            names_checked_below: fixture.member.clone(),
        }]
    );
    let read_dirs = tools.sandbox_read_dirs();
    assert!(
        !read_dirs.contains(&fixture.member),
        "the member is read as a workspace folder: {read_dirs:?}"
    );
    assert!(
        read_dirs.contains(&fixture.leaf_dir),
        "the member's own dependency is readable: {read_dirs:?}"
    );
    assert!(
        !read_dirs.contains(&fixture.stray)
            && !tools
                .workspace_read_dirs
                .iter()
                .any(|folder| folder.dir == fixture.stray),
        "a folder the member's install didn't link stays unreadable"
    );
}

/// The store directory holding the fixture's consumer's own dependency
/// links.
fn consumer_links(fixture: &LinkedMemberFixture) -> PathBuf {
    fixture
        .consumer_dir
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap()
}

/// The link of the linked store entry the fixture's consumer reaches its
/// helper through.
fn linked_entry_link(fixture: &LinkedMemberFixture) -> PathBuf {
    let slot = fixture.consumer_dir.parent().unwrap().join("helper");
    let entry_link = slot
        .parent()
        .unwrap()
        .join(std::fs::read_link(&slot).unwrap());
    entry_link
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap()
        .join("helper")
}

#[test]
fn a_script_resolves_the_links_to_the_stored_and_linked_dependencies_it_reads() {
    let fixture = LinkedMemberFixture::with_stored_leaf();

    let links = fixture
        .prepare(&fixture.workspace_folders())
        .unwrap()
        .dependency_links;

    for link in [
        consumer_links(&fixture).join("helper"),
        consumer_links(&fixture).join("leaf"),
        linked_entry_link(&fixture),
    ] {
        assert!(
            links.contains(&link),
            "Node takes each dependency's real path through {}: {links:?}",
            link.display()
        );
    }
}

#[test]
fn a_dependency_named_like_its_package_is_resolved_through_the_package_s_own_folder() {
    let fixture = LinkedMemberFixture::with_leaf_named_like_the_consumer();
    let own = fixture.consumer_dir.canonicalize().unwrap();

    let tools = fixture.prepare(&fixture.workspace_folders()).unwrap();

    let read_dirs = tools.sandbox_read_dirs();
    assert!(read_dirs.contains(&fixture.leaf_dir), "{read_dirs:?}");
    assert!(
        !read_dirs
            .iter()
            .any(|dir| dir.starts_with(&own) && *dir != own),
        "nothing the package's scripts can change is read as a folder of its own: {read_dirs:?}"
    );
    assert!(
        !tools
            .dependency_links
            .iter()
            .any(|link| link.starts_with(&own)),
        "a link inside the package's own folder is the folder's to grant: {:?}",
        tools.dependency_links
    );
    assert!(
        tools
            .dependency_links
            .contains(&consumer_links(&fixture).join("helper")),
        "{:?}",
        tools.dependency_links
    );
}

#[test]
fn a_link_only_to_a_withheld_folder_adds_nothing_to_resolve() {
    let fixture = LinkedMemberFixture::with_stored_leaf();

    let tools = fixture
        .prepare(&link_folders(
            &fixture,
            &[],
            "proj",
            "proj",
            Some("home"),
            "lpm",
        ))
        .unwrap();

    assert_eq!(
        tools.dependency_links,
        [consumer_links(&fixture).join("leaf")],
        "only the stored dependency's link: the withheld folder's link and its store entry's stay closed"
    );
    assert!(
        !tools
            .sandbox_read_dirs()
            .iter()
            .any(|dir| dir.starts_with(&fixture.member)),
        "{:?}",
        tools.sandbox_read_dirs()
    );
}

#[test]
fn a_script_resolves_the_store_entry_a_linked_member_reaches_another_member_through() {
    let fixture = LinkedMemberFixture::with_linked_sibling();
    let entry_link = fixture.sibling_entry_link();

    let read = fixture.prepare(&fixture.workspace_folders()).unwrap();
    let mut no_sibling = HashMap::new();
    no_sibling.insert(fixture.member.clone(), fixture.member.clone());
    let unread = fixture
        .prepare(&lifecycle_tools::WorkspaceFolders::from_folders(no_sibling))
        .unwrap();

    assert!(
        read.workspace_read_dirs
            .iter()
            .any(|folder| Some(&folder.dir) == fixture.sibling.as_ref()),
        "{:?}",
        read.workspace_read_dirs
    );
    assert!(
        read.dependency_links.contains(&entry_link),
        "Node takes helper2's real path through its store entry's link: {:?}",
        read.dependency_links
    );
    assert!(
        !unread.dependency_links.contains(&entry_link),
        "{:?}",
        unread.dependency_links
    );
}

#[test]
fn a_script_reads_no_store_directory_just_to_reach_the_links_in_it() {
    let fixture = LinkedMemberFixture::with_stored_leaf();

    let read_dirs = fixture
        .prepare(&fixture.workspace_folders())
        .unwrap()
        .sandbox_read_dirs();

    assert!(read_dirs.contains(&fixture.leaf_dir), "{read_dirs:?}");
    for holder in [
        consumer_links(&fixture),
        linked_entry_link(&fixture).parent().unwrap().to_path_buf(),
    ] {
        assert!(
            !read_dirs.contains(&holder),
            "{} holds links and the package's own folder: {read_dirs:?}",
            holder.display()
        );
    }
}

#[cfg(unix)]
#[test]
fn a_lifecycle_package_reads_a_linked_members_publish_directory_and_what_its_project_installed() {
    let fixture = LinkedMemberFixture::new(true);

    let tools = fixture.prepare(&fixture.workspace_folders()).unwrap();

    assert_eq!(
        tools.workspace_read_dirs,
        vec![lpm_sandbox::WorkspaceReadDir {
            dir: fixture.linked_folder.clone(),
            excluded: Vec::new(),
            names_checked_below: fixture.linked_folder.clone(),
        }]
    );
    let read_dirs = tools.sandbox_read_dirs();
    assert!(
        read_dirs.contains(&fixture.leaf_dir),
        "the member's project installed its dependencies beside the publish directory"
    );
    assert!(
        read_dirs.contains(&fixture.member.join("node_modules")),
        "the script can reach them through the project's node_modules: {read_dirs:?}"
    );
}

#[cfg(unix)]
#[test]
fn a_linked_workspace_root_leaves_out_the_projects_nested_in_it() {
    let fixture = LinkedMemberFixture::new(false);
    let root = fixture
        .member
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let other = root.join("packages/other");
    let mut folders = HashMap::new();
    folders.insert(fixture.member.clone(), fixture.member.clone());
    folders.insert(other.clone(), other.clone());
    folders.insert(root.clone(), root.clone());
    // The member's own install links the workspace root.
    std::os::unix::fs::symlink(&root, fixture.member.join("node_modules/root")).unwrap();

    let tools = fixture
        .prepare(&lifecycle_tools::WorkspaceFolders::from_folders(folders))
        .unwrap();

    let root_grant = tools
        .workspace_read_dirs
        .iter()
        .find(|folder| folder.dir == root)
        .expect("the root the member links is read");
    assert_eq!(
        root_grant.excluded,
        vec![other],
        "the member is granted as its own folder, the other project is withheld"
    );
}

/// Folders for a fixture whose project is at `project` with the tree root
/// `tree_root`, declaring the `link:` folders `declared`, with `home` and
/// `lpm_home`; every path is below the fixture's root.
fn link_folders(
    fixture: &LinkedMemberFixture,
    declared: &[&Path],
    project: &str,
    tree_root: &str,
    home: Option<&str>,
    lpm_home: &str,
) -> lifecycle_tools::WorkspaceFolders {
    let root = fixture.root.path().canonicalize().unwrap();
    for dir in [project, tree_root, lpm_home].into_iter().chain(home) {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    lifecycle_tools::WorkspaceFolders::with_declared_links(
        HashMap::new(),
        declared.iter().map(|dir| dir.to_path_buf()).collect(),
        root.join(project),
        root.join(tree_root),
        home.map(|home| root.join(home)),
        root.join(lpm_home),
    )
}

/// The reasons `tools` withheld linked folders for.
#[cfg(unix)]
fn withheld_reasons(tools: &lifecycle_tools::LifecycleTools) -> Vec<&'static str> {
    tools
        .withheld_links
        .iter()
        .map(|(_, reason)| *reason)
        .collect()
}

#[cfg(unix)]
#[test]
fn a_link_folder_the_project_declares_is_read_with_what_its_own_install_linked() {
    let fixture = LinkedMemberFixture::new(false);

    let tools = fixture
        .prepare(&link_folders(
            &fixture,
            &[&fixture.member],
            "proj",
            "proj",
            Some("home"),
            "lpm",
        ))
        .expect("a declared `link:` folder is a dependency the script may read");

    assert_eq!(
        tools.workspace_read_dirs,
        vec![lpm_sandbox::WorkspaceReadDir {
            dir: fixture.member.clone(),
            excluded: Vec::new(),
            names_checked_below: fixture.root.path().canonicalize().unwrap(),
        }]
    );
    let read_dirs = tools.sandbox_read_dirs();
    assert!(
        read_dirs.contains(&fixture.leaf_dir),
        "the folder's own dependency is readable: {read_dirs:?}"
    );
    assert!(
        !read_dirs.contains(&fixture.stray),
        "a folder the folder's install didn't link stays unreadable: {read_dirs:?}"
    );
    assert!(tools.withheld_links.is_empty());
}

#[cfg(unix)]
#[test]
fn a_link_folder_no_project_declares_grants_the_script_nothing_and_says_so() {
    let fixture = LinkedMemberFixture::new(false);

    let tools = fixture
        .prepare(&link_folders(
            &fixture,
            &[],
            "proj",
            "proj",
            Some("home"),
            "lpm",
        ))
        .expect("the script still runs without the folder");

    assert!(
        tools.workspace_read_dirs.is_empty(),
        "{:?}",
        tools.workspace_read_dirs
    );
    let read_dirs = tools.sandbox_read_dirs();
    assert!(!read_dirs.contains(&fixture.leaf_dir), "{read_dirs:?}");
    assert!(
        tools.bins.is_empty(),
        "an unreadable folder offers no command"
    );
    assert_eq!(withheld_reasons(&tools), ["not declared by the project"]);
}

#[cfg(unix)]
#[test]
fn a_declared_link_folder_is_read_even_when_a_linked_folder_s_install_reaches_it_first() {
    let fixture = LinkedMemberFixture::with_linked_sibling_the_consumer_needs_too();
    let sibling = fixture.sibling.clone().unwrap();

    let tools = fixture
        .prepare(&link_folders(
            &fixture,
            &[&fixture.member, &sibling],
            "proj",
            "proj",
            Some("home"),
            "lpm",
        ))
        .unwrap();

    let granted: Vec<&Path> = tools
        .workspace_read_dirs
        .iter()
        .map(|folder| folder.dir.as_path())
        .collect();
    assert_eq!(
        granted,
        [fixture.member.as_path(), sibling.as_path()],
        "the project declares both folders, so the script reads both, whichever way the walk reaches them"
    );
    for link in [
        consumer_links(&fixture).join("helper2"),
        fixture.sibling_entry_link(),
    ] {
        assert!(
            tools.dependency_links.contains(&link),
            "{}: {:?}",
            link.display(),
            tools.dependency_links
        );
    }
    assert!(
        tools.withheld_links.is_empty(),
        "{:?}",
        tools.withheld_links
    );
}

#[cfg(unix)]
#[test]
fn a_link_folder_only_a_linked_folder_s_install_reaches_is_withheld_and_said_so() {
    let fixture = LinkedMemberFixture::with_linked_sibling();
    let sibling = fixture.sibling.clone().unwrap();

    let tools = fixture
        .prepare(&link_folders(
            &fixture,
            &[&fixture.member],
            "proj",
            "proj",
            Some("home"),
            "lpm",
        ))
        .unwrap();

    assert!(
        !tools
            .workspace_read_dirs
            .iter()
            .any(|folder| folder.dir == sibling),
        "{:?}",
        tools.workspace_read_dirs
    );
    assert!(
        !tools
            .dependency_links
            .contains(&fixture.sibling_entry_link()),
        "{:?}",
        tools.dependency_links
    );
    assert_eq!(
        tools.withheld_links,
        [(sibling, "not declared by the project")],
        "the script can't load what the linked folder loads, and the run says why"
    );
}

#[cfg(unix)]
#[test]
fn a_declared_link_folder_outside_the_project_in_a_protected_place_grants_nothing() {
    const PROTECTED: &str = "outside the project and in a protected place";
    const HOLDS: &str = "it is, or holds, the project, the home directory or LPM's own directory";
    for (folder, project, home, lpm_home, reason) in [
        (
            "home/Library/Application Support/App",
            "home/Projects/repo",
            "home",
            "lpm",
            PROTECTED,
        ),
        (
            "home/AppData/Roaming/App",
            "home/Projects/repo",
            "home",
            "lpm",
            PROTECTED,
        ),
        (
            "home/work/.gnupg",
            "home/Projects/repo",
            "home",
            "lpm",
            PROTECTED,
        ),
        ("home/.config/tool", "work/proj", "home", "lpm", PROTECTED),
        ("home/Projects", "home/Projects/repo", "home", "lpm", HOLDS),
        (
            "lpm/tool",
            "work/proj",
            "home",
            "lpm",
            "inside LPM's own directory",
        ),
        (
            "work/tool",
            "elsewhere/proj",
            "work/tool/inner",
            "lpm",
            HOLDS,
        ),
        (
            "work/tool",
            "elsewhere/proj",
            "home",
            "work/tool/inner",
            HOLDS,
        ),
        ("work/secrets/tool", "work/proj", "home", "lpm", PROTECTED),
    ] {
        let fixture = LinkedMemberFixture::with_folder_at(folder, false);

        let tools = fixture
            .prepare(&link_folders(
                &fixture,
                &[&fixture.member],
                project,
                project,
                Some(home),
                lpm_home,
            ))
            .expect("the script still runs without the folder");

        assert!(
            tools.workspace_read_dirs.is_empty(),
            "{folder} for {project} with home {home} and LPM home {lpm_home}: {:?}",
            tools.workspace_read_dirs
        );
        assert_eq!(withheld_reasons(&tools), [reason], "{folder}");
    }
}

#[cfg(unix)]
#[test]
fn a_declared_link_holding_the_project_tree_or_inside_lpm_home_grants_nothing() {
    const HOLDS: &str = "it is, or holds, the project, the home directory or LPM's own directory";
    const IN_LPM_HOME: &str = "inside LPM's own directory";
    for (folder, project, tree_root, home, lpm_home, reason) in [
        ("proj", "proj", "proj", "home", "lpm", HOLDS),
        ("ws", "ws/packages/app", "ws", "home", "lpm", HOLDS),
        ("ws/packages", "ws/packages/app", "ws", "home", "lpm", HOLDS),
        (
            "proj/lpm-data",
            "proj",
            "proj",
            "home",
            "proj/lpm-data",
            HOLDS,
        ),
        (
            "proj/lpm-data/sub",
            "proj",
            "proj",
            "home",
            "proj/lpm-data",
            IN_LPM_HOME,
        ),
        (
            "ws/.lpm-home/security",
            "ws",
            "ws",
            "home",
            "ws/.lpm-home",
            IN_LPM_HOME,
        ),
        ("ws/vendor", "ws", "ws", "home", "ws/vendor/lpm", HOLDS),
        ("ws/.home", "ws", "ws", "ws/.home", "lpm", HOLDS),
        (
            "ws/.home/.config/tool",
            "ws",
            "ws",
            "ws/.home",
            "lpm",
            "outside the project and in a protected place",
        ),
    ] {
        let fixture = LinkedMemberFixture::with_folder_at(folder, false);

        let tools = fixture
            .prepare(&link_folders(
                &fixture,
                &[&fixture.member],
                project,
                tree_root,
                Some(home),
                lpm_home,
            ))
            .expect("the script still runs without the folder");

        assert!(
            tools.workspace_read_dirs.is_empty(),
            "{folder} for {project} in {tree_root}, home {home}, LPM home {lpm_home}: {:?}",
            tools.workspace_read_dirs
        );
        assert_eq!(withheld_reasons(&tools), [reason], "{folder}");
    }
}

#[cfg(unix)]
#[test]
fn a_script_without_an_approval_reads_no_linked_folder_inside_the_project_either() {
    let fixture = LinkedMemberFixture::with_folder_at("ws/vendor/tool", false);
    let registry_packages = RegistryPackages::default();
    let scripts = HashMap::new();

    let tools = fixture
        .prepare_with_scope(
            &link_folders(
                &fixture,
                &[&fixture.member],
                "ws",
                "ws",
                Some("home"),
                "lpm",
            ),
            green_scope(&registry_packages, &scripts),
        )
        .unwrap();

    assert!(tools.workspace_read_dirs.is_empty());
    assert_eq!(
        withheld_reasons(&tools),
        ["the script runs without an approval"]
    );
}

#[cfg(unix)]
#[test]
fn a_protected_place_is_known_by_what_it_is_not_by_the_name_it_is_given() {
    let fixture = LinkedMemberFixture::with_folder_at("home/.config/tool", false);
    let root = fixture.root.path().canonicalize().unwrap();
    // HOME names the home through a link, as a bind mount names it twice.
    std::os::unix::fs::symlink(root.join("home"), root.join("alias")).unwrap();

    let tools = fixture
        .prepare(&link_folders(
            &fixture,
            &[&fixture.member],
            "work/proj",
            "work/proj",
            Some("alias"),
            "lpm",
        ))
        .unwrap();

    assert!(
        tools.workspace_read_dirs.is_empty(),
        "{:?}",
        tools.workspace_read_dirs
    );
    assert_eq!(
        withheld_reasons(&tools),
        ["outside the project and in a protected place"]
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_declared_link_folder_named_through_the_data_volume_is_judged_where_it_lives() {
    let fixture = LinkedMemberFixture::with_folder_at("home/.config/tool", false);
    let root = fixture.root.path().canonicalize().unwrap();
    let through_data_volume =
        Path::new("/System/Volumes/Data").join(fixture.member.strip_prefix("/").unwrap());
    assert!(
        through_data_volume.is_dir(),
        "{} names the folder too",
        through_data_volume.display()
    );
    let folders = link_folders(
        &fixture,
        &[&through_data_volume],
        "work/proj",
        "work/proj",
        Some("home"),
        "lpm",
    );

    assert_eq!(
        folders.link_folder_access(&through_data_volume, true),
        Err("outside the project and in a protected place")
    );
    assert!(root.join("home/.config/tool").is_dir());
}

#[cfg(unix)]
#[test]
fn a_checkout_two_levels_into_the_home_reaches_its_siblings_but_not_the_homes_hiding_places() {
    const PROTECTED: &str = "outside the project and in a protected place";
    for (folder, tree_root, readable) in [
        (
            "home/.t3/worktrees/repo/b/lib",
            "home/.t3/worktrees/repo/a",
            Some("home/.t3/worktrees/repo"),
        ),
        (
            "home/Library/Mobile Documents/com~apple~CloudDocs/lib",
            "home/Library/Mobile Documents/com~apple~CloudDocs/proj",
            Some("home/Library/Mobile Documents/com~apple~CloudDocs"),
        ),
        ("home/.config/gh", "home/.config/x", None),
        ("home/.t3/userdata", "home/.t3/worktrees/repo/a", None),
        (
            "home/Library/Application Support/App",
            "home/Library/Mobile Documents/com~apple~CloudDocs/proj",
            None,
        ),
    ] {
        let fixture = LinkedMemberFixture::with_folder_at(folder, false);
        let root = fixture.root.path().canonicalize().unwrap();

        let tools = fixture
            .prepare(&link_folders(
                &fixture,
                &[&fixture.member],
                tree_root,
                tree_root,
                Some("home"),
                "lpm",
            ))
            .unwrap();

        match readable {
            Some(names_checked_below) => {
                assert_eq!(
                    tools
                        .workspace_read_dirs
                        .iter()
                        .map(|folder| &folder.names_checked_below)
                        .collect::<Vec<_>>(),
                    [&root.join(names_checked_below)],
                    "{folder} from {tree_root}: {:?}",
                    tools.withheld_links
                );
            }
            None => assert_eq!(withheld_reasons(&tools), [PROTECTED], "{folder}"),
        }
    }
}

#[cfg(unix)]
#[test]
fn lpm_home_inside_a_linked_workspace_project_is_kept_from_the_script() {
    let fixture = LinkedMemberFixture::new(false);
    let lpm_home = fixture.member.join("lpm-home");
    std::fs::create_dir_all(&lpm_home).unwrap();
    let mut projects = HashMap::new();
    projects.insert(fixture.member.clone(), fixture.member.clone());
    let root = fixture.root.path().canonicalize().unwrap();
    let folders = lifecycle_tools::WorkspaceFolders::with_declared_links(
        projects,
        HashSet::new(),
        fixture.member.clone(),
        fixture.member.clone(),
        Some(root.join("home")),
        lpm_home.clone(),
    );

    let tools = fixture.prepare(&folders).unwrap();

    assert_eq!(
        tools.workspace_read_dirs.len(),
        1,
        "{:?}",
        tools.workspace_read_dirs
    );
    assert!(
        tools.workspace_read_dirs[0].excluded.contains(&lpm_home),
        "{:?}",
        tools.workspace_read_dirs
    );
}

#[cfg(unix)]
#[test]
fn a_declared_link_folder_outside_the_project_needs_a_manifest_a_known_home_and_an_approval() {
    let fixture = LinkedMemberFixture::with_folder_at("work/tool", false);
    std::fs::remove_file(fixture.member.join("package.json")).unwrap();
    let tools = fixture
        .prepare(&link_folders(
            &fixture,
            &[&fixture.member],
            "proj",
            "proj",
            Some("home"),
            "lpm",
        ))
        .unwrap();
    assert!(tools.workspace_read_dirs.is_empty());
    assert_eq!(
        withheld_reasons(&tools),
        ["outside the project and has no package.json"]
    );

    let fixture = LinkedMemberFixture::with_folder_at("work/tool", false);
    let tools = fixture
        .prepare(&link_folders(
            &fixture,
            &[&fixture.member],
            "proj",
            "proj",
            None,
            "lpm",
        ))
        .unwrap();
    assert!(
        tools.workspace_read_dirs.is_empty(),
        "with no known home, nothing outside is read"
    );
    assert_eq!(
        withheld_reasons(&tools),
        ["outside the project, and the home directory is unknown"]
    );

    let registry_packages = RegistryPackages::default();
    let scripts = HashMap::new();
    let tools = fixture
        .prepare_with_scope(
            &link_folders(
                &fixture,
                &[&fixture.member],
                "proj",
                "proj",
                Some("home"),
                "lpm",
            ),
            green_scope(&registry_packages, &scripts),
        )
        .unwrap();
    assert!(
        tools.workspace_read_dirs.is_empty(),
        "a script that runs on its green tier reads no link outside the project"
    );
}

#[cfg(unix)]
#[test]
fn a_declared_link_folder_inside_the_project_is_judged_by_its_path_below_the_tree_root() {
    for (folder, tree_root, readable) in [
        (
            "home/.t3/worktrees/proj/vendor/tool",
            "home/.t3/worktrees/proj",
            true,
        ),
        ("secrets/ws/vendor/tool", "secrets/ws", true),
        ("ws/vendor/manifestless", "ws", true),
        ("ws/secrets/tool", "ws", false),
        ("ws/vendor/.git/tool", "ws", false),
    ] {
        let fixture = LinkedMemberFixture::with_folder_at(folder, false);
        if folder.ends_with("manifestless") {
            std::fs::remove_file(fixture.member.join("package.json")).unwrap();
        }

        let tools = fixture
            .prepare(&link_folders(
                &fixture,
                &[&fixture.member],
                tree_root,
                tree_root,
                Some("home"),
                "lpm",
            ))
            .unwrap();

        assert_eq!(
            tools.workspace_read_dirs.len(),
            usize::from(readable),
            "{folder} below {tree_root}: {:?}",
            tools.workspace_read_dirs
        );
        if readable {
            let root = fixture.root.path().canonicalize().unwrap();
            assert_eq!(
                tools.workspace_read_dirs[0].names_checked_below,
                root.join(tree_root)
            );
        } else {
            assert_eq!(
                withheld_reasons(&tools),
                ["inside the project in a folder that holds secrets"],
                "{folder}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn a_workspace_member_is_read_whatever_its_own_folder_is_named() {
    let fixture = LinkedMemberFixture::with_folder_at("ws/packages/secrets", false);
    let mut folders = HashMap::new();
    folders.insert(fixture.member.clone(), fixture.member.clone());

    let tools = fixture
        .prepare(&lifecycle_tools::WorkspaceFolders::from_folders(folders))
        .unwrap();

    assert_eq!(
        tools.workspace_read_dirs,
        vec![lpm_sandbox::WorkspaceReadDir {
            dir: fixture.member.clone(),
            excluded: Vec::new(),
            names_checked_below: fixture.member,
        }]
    );
}

#[cfg(unix)]
#[test]
fn a_dependency_on_a_link_folder_that_does_not_exist_yet_has_nothing_to_read() {
    let fixture = LinkedMemberFixture::new(false);
    std::fs::remove_dir_all(&fixture.member).unwrap();

    let tools = fixture
        .prepare(&link_folders(
            &fixture,
            &[&fixture.member],
            "proj",
            "proj",
            Some("home"),
            "lpm",
        ))
        .expect("a link to a folder that doesn't exist yet is no failure");

    assert!(tools.workspace_read_dirs.is_empty());
    assert!(tools.bins.is_empty());
    assert!(
        tools.withheld_links.is_empty(),
        "nothing is there to withhold"
    );
}

#[cfg(unix)]
#[test]
fn a_direct_link_folder_without_a_manifest_offers_no_command() {
    let fixture = LinkedMemberFixture::with_folder_at("proj/vendor/generated", false);
    std::fs::remove_file(fixture.member.join("package.json")).unwrap();

    let tools = fixture
        .prepare(&link_folders(
            &fixture,
            &[&fixture.member],
            "proj",
            "proj",
            Some("home"),
            "lpm",
        ))
        .expect("a folder without a manifest is no failure");

    assert!(tools.bins.is_empty());
    assert_eq!(
        tools.workspace_read_dirs.len(),
        1,
        "{:?}",
        tools.workspace_read_dirs
    );
}

#[test]
fn build_denied_package_is_excluded_even_under_allow_script_policy_and_all() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"name":"app","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("pnpm-workspace.yaml"),
        "ignoredBuiltDependencies:\n  - denied-pkg\n",
    )
    .unwrap();
    let policy = SecurityPolicy::from_package_json(&dir.path().join("package.json"));
    let scripts = HashMap::from([("postinstall".to_string(), "node install.js".to_string())]);
    let reason = evaluate_trust(
        dir.path(),
        "denied-pkg",
        "1.0.0",
        None,
        &scripts,
        &policy,
        dir.path(),
        ScriptPolicy::Allow,
        false,
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    );
    assert_eq!(reason, TrustReason::BuildDenied);
    assert!(!reason.is_trusted());

    let denied = ScriptablePackage {
        instance_id: None,
        name: "denied-pkg".into(),
        version: "1.0.0".into(),
        integrity: None,
        wrapper_id: None,
        store_path: "denied-pkg".into(),
        pristine_path: "pristine".into(),
        source_integrity: "sha512-unused".into(),
        graph_key_digest: None,
        scripts: scripts.clone(),
        is_built: false,
        build_marker_key: None,
        is_trusted: false,
        trust_reason: reason,
        is_exclusively_optional: false,
    };
    let untrusted = ScriptablePackage {
        instance_id: None,
        name: "other-pkg".into(),
        version: "1.0.0".into(),
        integrity: None,
        wrapper_id: None,
        store_path: "other-pkg".into(),
        pristine_path: "pristine".into(),
        source_integrity: "sha512-unused".into(),
        graph_key_digest: None,
        scripts,
        is_built: false,
        build_marker_key: None,
        is_trusted: false,
        trust_reason: TrustReason::Untrusted,
        is_exclusively_optional: false,
    };
    let scriptable = vec![denied, untrusted];

    let allow_selected = widen_to_build_by_policy(&scriptable, false, ScriptPolicy::Allow);
    assert_eq!(allow_selected.len(), 1);
    assert_eq!(allow_selected[0].name, "other-pkg");

    let all_selected = widen_to_build_by_policy(&scriptable, true, ScriptPolicy::Deny);
    assert_eq!(all_selected.len(), 1);
    assert_eq!(all_selected[0].name, "other-pkg");
}

#[test]
fn managed_runtime_bins_prepend_before_host_path_and_expand_bin_read_roots() {
    let mut env = sandbox_env::ChildEnvironment::new();
    let host_bin = PathBuf::from("/usr/local/bin");
    env.insert(
        std::ffi::OsString::from("PATH"),
        host_bin.as_os_str().to_os_string(),
    );
    let managed_unix_bin = PathBuf::from("/home/u/.lpm/runtimes/node/v20.18.0/bin");
    let managed_flat_bin = PathBuf::from("/home/u/.lpm/runtimes/node/v20.18.0-win");

    prepend_managed_runtime_bins_to_env(
        &mut env,
        &[managed_unix_bin.clone(), managed_flat_bin.clone()],
    );
    let paths: Vec<PathBuf> =
        std::env::split_paths(env.get(std::ffi::OsStr::new("PATH")).unwrap()).collect();
    assert_eq!(
        paths,
        vec![managed_unix_bin.clone(), managed_flat_bin.clone(), host_bin]
    );

    let read_roots =
        managed_runtime_sandbox_read_roots(&[managed_unix_bin.clone(), managed_flat_bin.clone()]);
    assert_eq!(
        read_roots,
        vec![
            PathBuf::from("/home/u/.lpm/runtimes/node/v20.18.0"),
            managed_flat_bin,
        ]
    );

    let mut no_path_env = sandbox_env::ChildEnvironment::new();
    prepend_managed_runtime_bins_to_env(&mut no_path_env, std::slice::from_ref(&managed_unix_bin));
    let fallback_paths: Vec<PathBuf> =
        std::env::split_paths(no_path_env.get(std::ffi::OsStr::new("PATH")).unwrap()).collect();
    assert_eq!(fallback_paths[0], managed_unix_bin);
    assert!(
        fallback_paths.len() > 1,
        "absent PATH must retain system fallback dirs after managed runtime bins: {fallback_paths:?}"
    );
}

#[cfg(unix)]
#[test]
fn build_key_lock_acquires_through_symlinked_store_and_rejects_world_writable_target() {
    use std::os::unix::fs::PermissionsExt as _;

    let parent = tempfile::tempdir().unwrap();
    let lpm_root = parent.path().join("lpm-home");
    let ext_store = parent.path().join("ext-store");
    std::fs::create_dir_all(&lpm_root).unwrap();
    std::fs::create_dir_all(&ext_store).unwrap();
    std::fs::set_permissions(&ext_store, std::fs::Permissions::from_mode(0o775)).unwrap();
    std::os::unix::fs::symlink(&ext_store, lpm_root.join("store")).unwrap();

    let paths = lpm_store::v2::StoreV2Paths::at(lpm_root.join("store/v2"));
    let _lock = acquire_build_key_lock_for_root(Some(&lpm_root), &paths, "0123456789abcdef")
        .expect("build key lock must succeed through a user-owned symlinked store");
    assert!(
        ext_store
            .join("v2/build-locks/0123456789abcdef.lock")
            .is_file()
    );
    assert_eq!(
        std::fs::symlink_metadata(&ext_store)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::symlink_metadata(ext_store.join("v2/build-locks"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    // A world-writable store symlink target is refused even if `build-locks` already exists.
    let lpm_root_ww = parent.path().join("lpm-home-ww");
    let ext_ww = parent.path().join("ext-ww");
    std::fs::create_dir_all(&lpm_root_ww).unwrap();
    std::fs::create_dir_all(ext_ww.join("v2/build-locks")).unwrap();
    std::fs::set_permissions(&ext_ww, std::fs::Permissions::from_mode(0o777)).unwrap();
    std::os::unix::fs::symlink(&ext_ww, lpm_root_ww.join("store")).unwrap();

    let ww_paths = lpm_store::v2::StoreV2Paths::at(lpm_root_ww.join("store/v2"));
    assert!(
        acquire_build_key_lock_for_root(Some(&lpm_root_ww), &ww_paths, "0123456789abcdef").is_err(),
        "world-writable symlinked store must be refused for build key locks"
    );
}

#[test]
fn patch_prevalidation_preserves_prior_build_outputs_when_patch_is_missing_corrupt_or_drifted() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    let pristine = dir.path().join("pristine");
    let live_pkg =
        project.join("node_modules/.lpm/native@1.0.0+0123456789abcdef/node_modules/native");
    std::fs::create_dir_all(project.join("patches")).unwrap();
    std::fs::create_dir_all(&pristine).unwrap();
    std::fs::create_dir_all(live_pkg.join("build")).unwrap();
    std::fs::write(pristine.join("index.js"), b"pristine\n").unwrap();
    std::fs::write(live_pkg.join("index.js"), b"patched\n").unwrap();
    std::fs::write(live_pkg.join("build/addon.node"), b"compiled-binary").unwrap();

    let parsed = crate::patch_engine::parse_persisted_patch_key("native@1.0.0").unwrap();

    // 1. Baseline integrity drift must fail before touching live_pkg.
    let drifted_patch = lpm_lockfile::LockfilePatch {
        path: "patches/native.patch".to_string(),
        sha256: "0000".to_string(),
        original_integrity: Some("sha512-different".to_string()),
        applied: std::collections::BTreeMap::new(),
    };
    let drifted_ref = &drifted_patch;
    let err = restore_pristine_and_reapply_lockfile_patches(
        &project,
        &live_pkg,
        &pristine,
        None,
        "native",
        "1.0.0",
        "sha512-actual",
        &[("native@1.0.0", &parsed, &drifted_ref)],
    )
    .unwrap_err();
    assert!(err.contains("patch baseline drift"));
    assert_eq!(
        std::fs::read(live_pkg.join("build/addon.node")).unwrap(),
        b"compiled-binary",
        "baseline drift must not wipe prior build outputs"
    );

    // 2. Missing patch file must fail before touching live_pkg.
    let missing_patch = lpm_lockfile::LockfilePatch {
        path: "patches/missing.patch".to_string(),
        sha256: "0000".to_string(),
        original_integrity: Some("sha512-actual".to_string()),
        applied: std::collections::BTreeMap::new(),
    };
    let missing_ref = &missing_patch;
    let err = restore_pristine_and_reapply_lockfile_patches(
        &project,
        &live_pkg,
        &pristine,
        None,
        "native",
        "1.0.0",
        "sha512-actual",
        &[("native@1.0.0", &parsed, &missing_ref)],
    )
    .unwrap_err();
    assert!(err.contains("failed to load patch"));
    assert_eq!(
        std::fs::read(live_pkg.join("build/addon.node")).unwrap(),
        b"compiled-binary",
        "missing patch must not wipe prior build outputs"
    );

    // 3. Patch file with mismatched sha256 must fail before touching live_pkg.
    std::fs::write(
        project.join("patches/native.patch"),
        b"--- a/index.js\n+++ b/index.js\n",
    )
    .unwrap();
    let bad_checksum_patch = lpm_lockfile::LockfilePatch {
        path: "patches/native.patch".to_string(),
        sha256: "deadbeef".to_string(),
        original_integrity: Some("sha512-actual".to_string()),
        applied: std::collections::BTreeMap::new(),
    };
    let bad_checksum_ref = &bad_checksum_patch;
    let err = restore_pristine_and_reapply_lockfile_patches(
        &project,
        &live_pkg,
        &pristine,
        None,
        "native",
        "1.0.0",
        "sha512-actual",
        &[("native@1.0.0", &parsed, &bad_checksum_ref)],
    )
    .unwrap_err();
    assert!(err.contains("changed since lockfile was written"));
    assert_eq!(
        std::fs::read(live_pkg.join("build/addon.node")).unwrap(),
        b"compiled-binary",
        "mismatched patch checksum must not wipe prior build outputs"
    );
}

#[cfg(unix)]
#[test]
fn linux_rebuild_runs_the_selected_custom_node_when_system_node_is_also_available() {
    use std::os::unix::fs::PermissionsExt as _;

    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let project = temp.path().join("app");
    let custom_prefix = home.join(".local/share/fnm/node-versions/v24.24.0/installation");
    let custom_bin = custom_prefix.join("bin");
    let system_bin = temp.path().join("sysbin");
    for dir in [
        &custom_bin,
        &custom_prefix.join("lib/node_modules"),
        &system_bin,
        &project,
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }
    for dir in [&custom_bin, &system_bin] {
        let exe = dir.join("node");
        std::fs::write(&exe, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path_env = std::env::join_paths([&custom_bin, &system_bin]).unwrap();

    let resolved =
        super::resolve_selected_lifecycle_runtime(&path_env, &[], &home, &project, None).unwrap();
    let canon_prefix = custom_prefix.canonicalize().unwrap();
    assert!(
        resolved
            .read_roots
            .iter()
            .any(|root| root == &custom_prefix || root == &canon_prefix),
        "custom Node prefix must be granted read access: {:?}",
        resolved.read_roots
    );
    assert!(
        !resolved.read_roots.iter().any(|root| root == &home),
        "must never widen runtime read roots to home directory"
    );
}

#[cfg(unix)]
#[test]
fn custom_node_in_home_local_bin_does_not_climb_to_home_local_or_project() {
    use std::os::unix::fs::PermissionsExt as _;

    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let project = temp.path().join("app");
    let local_bin = home.join(".local/bin");
    let local_share = home.join(".local/share");
    let direct_home_dir = home.join("custom-node/bin");
    let project_bin = project.join("tools/bin");
    for dir in [&local_bin, &local_share, &direct_home_dir, &project_bin] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::create_dir_all(home.join(".local/lib/node_modules")).unwrap();
    std::fs::create_dir_all(home.join("custom-node/lib/node_modules")).unwrap();

    for dir in [&local_bin, &direct_home_dir, &project_bin] {
        let exe = dir.join("node");
        std::fs::write(&exe, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let local_path = std::env::join_paths([&local_bin]).unwrap();
    let local_res =
        super::resolve_selected_lifecycle_runtime(&local_path, &[], &home, &project, None).unwrap();
    assert!(
        !local_res
            .read_roots
            .iter()
            .any(|root| root == &home.join(".local")
                || root == &home.join(".local").canonicalize().unwrap()),
        "must never climb from ~/.local/bin into ~/.local: {:?}",
        local_res.read_roots
    );
    assert!(
        local_res
            .read_roots
            .iter()
            .any(|root| root == &local_bin || root == &local_bin.canonicalize().unwrap()),
        "must grant narrow ~/.local/bin directory: {:?}",
        local_res.read_roots
    );

    let home_child_path = std::env::join_paths([&direct_home_dir]).unwrap();
    let home_child_res =
        super::resolve_selected_lifecycle_runtime(&home_child_path, &[], &home, &project, None)
            .unwrap();
    assert!(
        !home_child_res
            .read_roots
            .iter()
            .any(|root| root == &home.join("custom-node")
                || root == &home.join("custom-node").canonicalize().unwrap()),
        "must never climb from ~/custom-node/bin into direct child of $HOME: {:?}",
        home_child_res.read_roots
    );

    let project_path = std::env::join_paths([&project_bin]).unwrap();
    let project_res =
        super::resolve_selected_lifecycle_runtime(&project_path, &[], &home, &project, None)
            .unwrap();
    assert!(
        project_res.read_roots.is_empty(),
        "must never grant extra runtime read roots inside project_dir: {:?}",
        project_res.read_roots
    );
}

#[cfg(unix)]
#[test]
fn ambient_path_skips_directories_dangling_symlinks_and_non_executable_files() {
    use std::os::unix::fs::PermissionsExt as _;

    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let project = temp.path().join("app");
    let dir_entry = temp.path().join("dir-entry");
    let dangling_entry = temp.path().join("dangling-entry");
    let non_exec_entry = temp.path().join("non-exec-entry");
    let real_prefix = temp.path().join("opt-node/v22");
    let real_bin = real_prefix.join("bin");
    for dir in [
        &home,
        &project,
        &dir_entry.join("node"),
        &dangling_entry,
        &non_exec_entry,
        &real_bin,
        &real_prefix.join("lib/node_modules"),
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::os::unix::fs::symlink(
        temp.path().join("does-not-exist"),
        dangling_entry.join("node"),
    )
    .unwrap();
    let non_exec = non_exec_entry.join("node");
    std::fs::write(&non_exec, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();

    let real_node = real_bin.join("node");
    std::fs::write(&real_node, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&real_node, std::fs::Permissions::from_mode(0o755)).unwrap();

    let path_env =
        std::env::join_paths([&dir_entry, &dangling_entry, &non_exec_entry, &real_bin]).unwrap();
    let resolved =
        super::resolve_selected_lifecycle_runtime(&path_env, &[], &home, &project, None).unwrap();
    assert_eq!(
        resolved.selected_node,
        Some(real_node.canonicalize().unwrap())
    );
}

#[cfg(unix)]
#[test]
fn unavailable_selected_node_fails_without_falling_back_to_another_runtime() {
    use std::os::unix::fs::PermissionsExt as _;

    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let project = temp.path().join("app");
    let broken_bin = temp.path().join("broken/bin");
    let fallback_bin = temp.path().join("fallback/bin");
    for dir in [&home, &project, &broken_bin, &fallback_bin] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let non_exec = broken_bin.join("node");
    std::fs::write(&non_exec, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();

    let fallback = fallback_bin.join("node");
    std::fs::write(&fallback, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&fallback, std::fs::Permissions::from_mode(0o755)).unwrap();

    let path_env = std::env::join_paths([&fallback_bin]).unwrap();
    let err = super::resolve_selected_lifecycle_runtime(
        &path_env,
        std::slice::from_ref(&broken_bin),
        &home,
        &project,
        None,
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("not executable") && msg.contains("refusing to fall back"),
        "expected refusal without fallback, got: {msg}"
    );
}

#[cfg(unix)]
#[test]
fn approved_dependency_uses_the_node_selected_by_volta() {
    use std::os::unix::fs::PermissionsExt as _;

    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let project = temp.path().join("app");
    let volta_home = home.join(".volta");
    let volta_bin = volta_home.join("bin");
    for dir in [&volta_bin, &project] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let shim_bin = volta_bin.join("volta-shim");
    std::fs::write(&shim_bin, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&shim_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&shim_bin, volta_bin.join("node")).unwrap();

    let path_env = std::env::join_paths([&volta_bin]).unwrap();
    let resolved =
        super::resolve_selected_lifecycle_runtime(&path_env, &[], &home, &project, None).unwrap();
    assert_eq!(resolved.volta_home.as_deref(), Some(volta_home.as_path()));
    assert!(
        !resolved.read_roots.contains(&volta_home)
            && !resolved
                .read_roots
                .contains(&volta_home.canonicalize().unwrap()),
        "must never grant ~/.volta itself as a read root: {:?}",
        resolved.read_roots
    );
    for expected in [
        volta_home.join("bin"),
        volta_home.join("tools/user"),
        volta_home.join("tools/image"),
        volta_home.join("tools/inventory"),
    ] {
        assert!(
            resolved.read_roots.contains(&expected),
            "missing Volta read root {}: {:?}",
            expected.display(),
            resolved.read_roots
        );
    }

    // A non-Volta prefix containing a `volta-shim` binary (such as Homebrew)
    // must NOT be misidentified as `VOLTA_HOME=/opt/homebrew`.
    let fake_brew = temp.path().join("homebrew");
    let fake_brew_bin = fake_brew.join("bin");
    std::fs::create_dir_all(&fake_brew_bin).unwrap();
    let brew_shim = fake_brew_bin.join("volta-shim");
    std::fs::write(&brew_shim, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&brew_shim, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&brew_shim, fake_brew_bin.join("node")).unwrap();
    let brew_path = std::env::join_paths([&fake_brew_bin]).unwrap();
    let brew_res =
        super::resolve_selected_lifecycle_runtime(&brew_path, &[], &home, &project, None).unwrap();
    assert_eq!(
        brew_res.volta_home, None,
        "non-Volta bin directory must not be misidentified as VOLTA_HOME"
    );
}

#[test]
fn signal_death_is_not_treated_as_skippable_optional_exit() {
    let obs = super::script_execution::PhaseObservation::default();
    assert!(
        !super::script_execution::PhaseFailure::exited(None, obs.clone()).is_child_exit(),
        "signal termination (exit_code=None) must never be treated as a skippable optional exit"
    );
    assert!(
        super::script_execution::PhaseFailure::exited(Some(1), obs).is_child_exit(),
        "normal non-zero child exit must be recognized"
    );
}

#[test]
fn withheld_puppeteer_configuration_is_reported_before_browser_download() {
    let project = tempfile::tempdir().unwrap();
    let cfg = project.path().join(".puppeteerrc.cjs");
    std::fs::write(&cfg, "module.exports = { skipDownload: true };\n").unwrap();

    let withheld = super::withheld_puppeteer_configs("puppeteer", project.path(), &[]);
    assert_eq!(withheld, vec![".puppeteerrc.cjs".to_string()]);

    let allowed = super::withheld_puppeteer_configs("puppeteer", project.path(), &[cfg]);
    assert!(allowed.is_empty());

    assert!(
        super::withheld_puppeteer_configs("other-pkg", project.path(), &[]).is_empty(),
        "non-puppeteer packages must not emit puppeteer config warnings"
    );
}

#[test]
fn prisma_generation_failure_reports_the_unavailable_schema_and_recovery_command() {
    let project = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(project.path().join("prisma")).unwrap();
    std::fs::write(
        project.path().join("prisma/schema.prisma"),
        "datasource db {}",
    )
    .unwrap();

    let pkg = synthetic_scriptable("@prisma/client", false, true);
    let mut obs = super::script_execution::PhaseObservation::default();
    obs.observe_line("Error: EACCES: permission denied, open '/proj/prisma/schema.prisma'");

    let warnings = super::collect_post_success_warnings(
        &pkg,
        "postinstall",
        project.path(),
        SandboxMode::Enforce,
        &lpm_sandbox::SandboxPosture::Strict,
        &lpm_sandbox::SandboxOptions::default(),
        false,
        &[],
        &[],
        &obs,
    );
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].code, "prisma_client_generation_restricted");
    assert_eq!(warnings[0].confidence, "observed_output");
    assert!(
        warnings[0]
            .remediation
            .as_deref()
            .is_some_and(|r| r.contains("lpm exec prisma generate"))
    );

    // When `sandboxReadAllow` already covers `prisma/schema.prisma` and no
    // denial was observed, do not emit a false-positive withheld warning.
    let no_obs = super::script_execution::PhaseObservation::default();
    let granted_warnings = super::collect_post_success_warnings(
        &pkg,
        "postinstall",
        project.path(),
        SandboxMode::Enforce,
        &lpm_sandbox::SandboxPosture::Strict,
        &lpm_sandbox::SandboxOptions::default(),
        false,
        &[project.path().join("prisma/schema.prisma")],
        &[],
        &no_obs,
    );
    assert!(
        granted_warnings.is_empty(),
        "explicit sandboxReadAllow grant must suppress known-limitation warning: {granted_warnings:?}"
    );
}

#[test]
fn hook_installers_report_when_repository_hooks_cannot_be_written() {
    let project = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(project.path().join(".git")).unwrap();

    for (name, expected_cmd) in [
        ("lefthook", "lpm exec lefthook install"),
        ("simple-git-hooks", "lpm exec simple-git-hooks"),
        ("husky", "lpm exec husky install"),
    ] {
        let pkg = synthetic_scriptable(name, false, true);
        let mut obs = super::script_execution::PhaseObservation::default();
        obs.observe_line("fatal: not a git repository");
        let warnings = super::collect_post_success_warnings(
            &pkg,
            "postinstall",
            project.path(),
            SandboxMode::Enforce,
            &lpm_sandbox::SandboxPosture::Strict,
            &lpm_sandbox::SandboxOptions::default(),
            false,
            &[],
            &[],
            &obs,
        );
        assert_eq!(warnings.len(), 1, "{name}");
        assert_eq!(warnings[0].code, "git_hooks_not_installed");
        assert!(
            warnings[0]
                .remediation
                .as_deref()
                .is_some_and(|r| r.contains(expected_cmd)),
            "{name}: {:?}",
            warnings[0].remediation
        );
    }

    // Explicit `sandboxWriteDirs` covering `.git` suppresses the heuristic warning.
    let pkg = synthetic_scriptable("lefthook", false, true);
    let granted = super::collect_post_success_warnings(
        &pkg,
        "postinstall",
        project.path(),
        SandboxMode::Enforce,
        &lpm_sandbox::SandboxPosture::Strict,
        &lpm_sandbox::SandboxOptions::default(),
        false,
        &[],
        &[project.path().join(".git")],
        &super::script_execution::PhaseObservation::default(),
    );
    assert!(granted.is_empty());
}

#[test]
fn sandboxed_binary_installer_failure_reports_relevant_write_restrictions() {
    let project = tempfile::tempdir().unwrap();

    for (name, line, expected) in [
        (
            "bun",
            "Your package manager doesn't seem to support bun",
            "own package directory",
        ),
        (
            "supabase",
            "EACCES: permission denied, symlink '/proj/node_modules/.bin/supabase'",
            "node_modules/.bin",
        ),
        (
            "opencode-ai",
            "EACCES: permission denied, mkdir '/home/dev/.local/share/opencode'",
            "~/.local",
        ),
        (
            "opencode-ai",
            "Failed to install the right opencode binary for your platform",
            "~/.local",
        ),
    ] {
        let pkg = synthetic_scriptable(name, false, true);
        let mut obs = super::script_execution::PhaseObservation::default();
        obs.observe_line(line);
        let (hints, warnings) = super::collect_failure_hints_and_warnings(
            &pkg,
            "postinstall",
            project.path(),
            SandboxMode::Enforce,
            &lpm_sandbox::SandboxPosture::Strict,
            &lpm_sandbox::SandboxOptions::default(),
            false,
            &[],
            &obs,
        );
        assert!(
            hints.iter().any(|h| h.contains(expected)),
            "{name} hints: {hints:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "sandbox_write_restricted"),
            "{name} warnings: {warnings:?}"
        );
    }

    // Unrelated failures without matching signals must not emit hardcoded blame.
    let empty_obs = super::script_execution::PhaseObservation::default();
    for name in ["bun", "supabase", "opencode-ai"] {
        let pkg = synthetic_scriptable(name, false, true);
        let (hints, warnings) = super::collect_failure_hints_and_warnings(
            &pkg,
            "postinstall",
            project.path(),
            SandboxMode::Enforce,
            &lpm_sandbox::SandboxPosture::Strict,
            &lpm_sandbox::SandboxOptions::default(),
            false,
            &[],
            &empty_obs,
        );
        assert!(
            hints.is_empty() && warnings.is_empty(),
            "{name} unrelated failure should not emit hardcoded sandbox blame: {hints:?} {warnings:?}"
        );
    }
}

#[test]
fn download_failure_with_zero_exit_reports_the_unprepared_binary() {
    let project = tempfile::tempdir().unwrap();
    let pkg = synthetic_scriptable("mongodb-memory-server", false, true);
    let mut obs = super::script_execution::PhaseObservation::default();
    obs.observe_line("Mongodb-Memory-Server* failed to find an binary:");
    obs.observe_line(" EACCES: permission denied, mkdir '/proj/node_modules/.cache'");

    let warnings = super::collect_post_success_warnings(
        &pkg,
        "postinstall",
        project.path(),
        SandboxMode::Enforce,
        &lpm_sandbox::SandboxPosture::Strict,
        &lpm_sandbox::SandboxOptions::default(),
        false,
        &[],
        &[],
        &obs,
    );
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].code, "dependency_binary_download_failed");
    assert_eq!(warnings[0].confidence, "observed_output");
    assert!(warnings[0].message.contains("node_modules/.cache"));

    // Under strict sandbox with a pure network error, report strict network denial
    // rather than misblaming `node_modules/.cache`; under Degraded posture, do not
    // claim strict network denial.
    let mut net_obs = super::script_execution::PhaseObservation::default();
    net_obs.observe_line("Error: getaddrinfo EAI_AGAIN fastdl.mongodb.org");
    let strict_warnings = super::collect_post_success_warnings(
        &pkg,
        "postinstall",
        project.path(),
        SandboxMode::Enforce,
        &lpm_sandbox::SandboxPosture::Strict,
        &lpm_sandbox::SandboxOptions::with_deny_outbound_network(true),
        false,
        &[],
        &[],
        &net_obs,
    );
    assert_eq!(strict_warnings.len(), 1);
    assert!(
        strict_warnings[0]
            .message
            .contains("strict sandbox mode denied outbound network")
    );

    let degraded_warnings = super::collect_post_success_warnings(
        &pkg,
        "postinstall",
        project.path(),
        SandboxMode::Enforce,
        &lpm_sandbox::SandboxPosture::Degraded {
            kernel: "5.15.0".into(),
            abi: "v1",
            missing: "network-containment",
        },
        &lpm_sandbox::SandboxOptions::with_deny_outbound_network(true),
        false,
        &[],
        &[],
        &net_obs,
    );
    assert!(
        degraded_warnings.is_empty(),
        "degraded posture must never claim strict network denial: {degraded_warnings:?}"
    );

    // `connect EPERM` / `connect EACCES` under strict sandbox must hit the
    // strict-network branch, not misblame `node_modules/.cache` writes.
    let mut eperm_net = super::script_execution::PhaseObservation::default();
    eperm_net.observe_line("Error: connect EPERM 198.51.100.10:443");
    let eperm_warnings = super::collect_post_success_warnings(
        &pkg,
        "postinstall",
        project.path(),
        SandboxMode::Enforce,
        &lpm_sandbox::SandboxPosture::Strict,
        &lpm_sandbox::SandboxOptions::with_deny_outbound_network(true),
        false,
        &[],
        &[],
        &eperm_net,
    );
    assert_eq!(eperm_warnings.len(), 1);
    assert!(
        eperm_warnings[0]
            .message
            .contains("strict sandbox mode denied outbound network"),
        "connect EPERM must blame strict outbound network denial, got: {:?}",
        eperm_warnings[0]
    );
}

#[test]
fn strict_network_failure_includes_the_effective_sandbox_restriction() {
    let project = tempfile::tempdir().unwrap();
    let pkg = synthetic_scriptable("ffmpeg-static", false, true);
    let mut obs = super::script_execution::PhaseObservation::default();
    obs.observe_line("Error: getaddrinfo EAI_AGAIN github.com");

    let (hints, _) = super::collect_failure_hints_and_warnings(
        &pkg,
        "install",
        project.path(),
        SandboxMode::Enforce,
        &lpm_sandbox::SandboxPosture::Strict,
        &lpm_sandbox::SandboxOptions::with_deny_outbound_network(true),
        false,
        &[],
        &obs,
    );
    assert!(
        hints
            .iter()
            .any(|h| h.contains("Strict sandbox mode denied outbound network access")),
        "expected strict network denial hint, got: {hints:?}"
    );

    // A plain script error with no network signal must NOT blame network denial.
    let (plain_hints, _) = super::collect_failure_hints_and_warnings(
        &pkg,
        "install",
        project.path(),
        SandboxMode::Enforce,
        &lpm_sandbox::SandboxPosture::Strict,
        &lpm_sandbox::SandboxOptions::with_deny_outbound_network(true),
        false,
        &[],
        &super::script_execution::PhaseObservation::default(),
    );
    assert!(
        !plain_hints
            .iter()
            .any(|h| h.contains("denied outbound network")),
        "plain exit without network error must not claim network denial: {plain_hints:?}"
    );
}

#[test]
fn degraded_network_containment_does_not_claim_network_denial() {
    let project = tempfile::tempdir().unwrap();
    let pkg = synthetic_scriptable("ffmpeg-static", false, true);
    let mut obs = super::script_execution::PhaseObservation::default();
    obs.observe_line("Error: getaddrinfo EAI_AGAIN github.com");

    for (mode, posture) in [
        (
            SandboxMode::Enforce,
            lpm_sandbox::SandboxPosture::Degraded {
                kernel: "5.15.0".into(),
                abi: "v1",
                missing: "network-containment",
            },
        ),
        (SandboxMode::LogOnly, lpm_sandbox::SandboxPosture::Strict),
        (SandboxMode::Disabled, lpm_sandbox::SandboxPosture::Disabled),
    ] {
        let (hints, _) = super::collect_failure_hints_and_warnings(
            &pkg,
            "install",
            project.path(),
            mode,
            &posture,
            &lpm_sandbox::SandboxOptions::with_deny_outbound_network(true),
            false,
            &[],
            &obs,
        );
        assert!(
            !hints.iter().any(|h| h.contains("denied outbound network")),
            "must never claim network denial in {mode:?}/{posture:?}: {hints:?}"
        );
    }
}

#[test]
fn rebuild_json_identifies_every_package_skipped_for_approval() {
    let mut blocked = synthetic_scriptable("unapproved-tool", false, false);
    blocked.store_path = PathBuf::from("/store/unapproved-tool");
    let mut built = synthetic_scriptable("ready-tool", true, true);
    built.store_path = PathBuf::from("/store/ready-tool");
    let all = [blocked, built];

    let skipped = super::collect_skipped_packages(
        all.iter().map(|p| (p, ScriptPolicy::Deny)),
        &[],
        None,
        false,
        false,
        true,
    );
    let json = rebuild_summary_envelope(
        0,
        &[],
        &[],
        &skipped,
        &[],
        false,
        &BuildCacheMetrics::default(),
    );
    assert_eq!(json["skipped_count"], 2);
    let rows = json["skipped"].as_array().unwrap();
    assert!(rows.iter().any(|r| {
        r["name"] == "unapproved-tool"
            && r["version"] == "1.0.0"
            && r["reason"] == "approval_required"
    }));
    assert!(rows.iter().any(|r| {
        r["name"] == "ready-tool" && r["version"] == "1.0.0" && r["reason"] == "already_built"
    }));
}

#[test]
fn rebuild_dry_run_distinguishes_blocked_packages_from_already_built_packages() {
    let mut pending = synthetic_scriptable("pending-trusted", false, true);
    pending.store_path = PathBuf::from("/store/pending-trusted");
    let mut blocked = synthetic_scriptable("blocked-dep", false, false);
    blocked.store_path = PathBuf::from("/store/blocked-dep");
    let mut built = synthetic_scriptable("already-built-dep", true, true);
    built.store_path = PathBuf::from("/store/already-built-dep");

    let all = [pending, blocked, built];
    let to_build = vec![&all[0]];
    let skipped = super::collect_skipped_packages(
        all.iter().map(|p| (p, ScriptPolicy::Deny)),
        &to_build,
        None,
        false,
        false,
        true,
    );
    let json = rebuild_dry_run_envelope(&to_build, &skipped, &[], &[], false);

    assert_eq!(json["dry_run"], true);
    assert_eq!(json["count"], 1);
    assert_eq!(json["skipped_count"], 2);
    let skipped_rows = json["skipped"].as_array().unwrap();
    assert!(
        skipped_rows
            .iter()
            .any(|r| { r["name"] == "blocked-dep" && r["reason"] == "approval_required" })
    );
    assert!(
        skipped_rows
            .iter()
            .any(|r| { r["name"] == "already-built-dep" && r["reason"] == "already_built" })
    );

    // When scoped to explicit targeted paths, unrelated packages are excluded from skipped[].
    let targeted: std::collections::HashSet<&Path> =
        std::collections::HashSet::from([all[2].store_path.as_path()]);
    let scoped = super::collect_skipped_packages(
        all.iter().map(|p| (p, ScriptPolicy::Deny)),
        &to_build,
        Some(&targeted),
        false,
        false,
        false,
    );
    assert_eq!(scoped.len(), 1);
    assert_eq!(scoped[0].name, "already-built-dep");
}

#[cfg(unix)]
#[test]
fn volta_home_env_pointing_to_default_dot_volta_is_accepted_and_project_volta_is_rejected() {
    use std::os::unix::fs::PermissionsExt as _;

    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let project = temp.path().join("project");
    let default_volta = home.join(".volta");
    let volta_bin = default_volta.join("bin");
    std::fs::create_dir_all(&volta_bin).unwrap();
    std::fs::create_dir_all(default_volta.join("tools/user")).unwrap();
    std::fs::create_dir_all(default_volta.join("tools/image")).unwrap();
    std::fs::create_dir_all(default_volta.join("tools/inventory")).unwrap();
    std::fs::write(default_volta.join("hooks.json"), "{}").unwrap();
    let shim = volta_bin.join("volta-shim");
    std::fs::write(&shim, "#!/bin/sh\necho v22.14.0\n").unwrap();
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
    let node_link = volta_bin.join("node");
    std::os::unix::fs::symlink(&shim, &node_link).unwrap();

    // Standard `VOLTA_HOME="$HOME/.volta"` must be accepted and grant only narrow subdirs.
    let resolved = super::resolve_selected_lifecycle_runtime(
        volta_bin.as_os_str(),
        &[],
        &home,
        &project,
        Some(&default_volta),
    )
    .unwrap();
    assert_eq!(
        resolved.volta_home.as_deref(),
        Some(default_volta.as_path())
    );
    assert!(resolved.read_roots.contains(&default_volta.join("bin")));
    assert!(
        resolved
            .read_roots
            .contains(&default_volta.join("tools/user"))
    );
    assert!(
        resolved
            .read_roots
            .contains(&default_volta.join("tools/image"))
    );
    assert!(
        resolved
            .read_roots
            .contains(&default_volta.join("tools/inventory"))
    );
    assert!(
        resolved
            .read_roots
            .contains(&default_volta.join("hooks.json"))
    );
    assert!(
        !resolved.read_roots.contains(&default_volta),
        "must never grant ~/.volta wholesale"
    );

    // Project-local `<project>/.volta` must be rejected even without `VOLTA_HOME` env.
    let proj_volta = project.join(".volta");
    let proj_volta_bin = proj_volta.join("bin");
    std::fs::create_dir_all(&proj_volta_bin).unwrap();
    std::fs::create_dir_all(proj_volta.join("tools/image")).unwrap();
    let proj_shim = proj_volta_bin.join("volta-shim");
    std::fs::write(&proj_shim, "#!/bin/sh\necho v22.14.0\n").unwrap();
    std::fs::set_permissions(&proj_shim, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&proj_shim, proj_volta_bin.join("node")).unwrap();

    let proj_resolved = super::resolve_selected_lifecycle_runtime(
        proj_volta_bin.as_os_str(),
        &[],
        &home,
        &project,
        None,
    )
    .unwrap();
    assert_eq!(
        proj_resolved.volta_home, None,
        "<project>/.volta must never be accepted as VOLTA_HOME"
    );
    assert!(
        !proj_resolved
            .read_roots
            .iter()
            .any(|p| p.starts_with(&project)),
        "must never grant read roots under project_dir: {:?}",
        proj_resolved.read_roots
    );
}

#[cfg(unix)]
#[test]
fn ambient_path_skips_symlink_loop_node_entry_and_finds_later_runtime() {
    use std::os::unix::fs::PermissionsExt as _;

    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let project = temp.path().join("project");
    let bad_dir = temp.path().join("bad-bin");
    let good_prefix = temp.path().join("good-node");
    let good_bin = good_prefix.join("bin");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(&bad_dir).unwrap();
    std::fs::create_dir_all(&good_bin).unwrap();
    std::fs::create_dir_all(good_prefix.join("lib/node_modules")).unwrap();

    // Self-referential symlink (`ELOOP`) in early PATH dir must be skipped.
    std::os::unix::fs::symlink(bad_dir.join("node"), bad_dir.join("node")).unwrap();
    let good_node = good_bin.join("node");
    std::fs::write(&good_node, "#!/bin/sh\necho v22.14.0\n").unwrap();
    std::fs::set_permissions(&good_node, std::fs::Permissions::from_mode(0o755)).unwrap();

    let joined = std::env::join_paths([&bad_dir, &good_bin]).unwrap();
    let resolved =
        super::resolve_selected_lifecycle_runtime(&joined, &[], &home, &project, None).unwrap();
    assert_eq!(
        resolved.selected_node,
        Some(good_node.canonicalize().unwrap())
    );
    assert_eq!(resolved.invocation_path, Some(good_node));
}

#[cfg(unix)]
#[test]
fn probe_active_node_version_uses_invocation_path_for_shims_and_bounds_stalls() {
    use std::os::unix::fs::PermissionsExt as _;

    let temp = tempfile::tempdir().unwrap();
    let shim_bin = temp.path().join("shims");
    std::fs::create_dir_all(&shim_bin).unwrap();
    // Shim checks `basename "$0"` == `node` (as volta-shim / mise shims do).
    let shim = shim_bin.join("volta-shim");
    std::fs::write(
        &shim,
        "#!/bin/sh\nif [ \"$(basename \"$0\")\" = \"node\" ]; then echo v22.15.1; else exit 1; fi\n",
    )
    .unwrap();
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
    let node_link = shim_bin.join("node");
    std::os::unix::fs::symlink(&shim, &node_link).unwrap();

    let env = super::sandbox_env::build_sanitized_env();
    let version = super::probe_active_node_version(Some(&node_link), &env);
    assert_eq!(version.as_deref(), Some("22.15.1"));
}

#[test]
fn optional_rebuild_cascade_matches_name_and_version_and_propagates_through_scriptless_intermediates()
 {
    let temp = tempfile::tempdir().unwrap();
    let parent_dir = temp.path().join("opt-parent");
    std::fs::create_dir_all(&parent_dir).unwrap();
    std::fs::write(
        parent_dir.join("package.json"),
        r#"{"name":"opt-parent","version":"1.0.0","optionalDependencies":{"bad-opt":"1.0.0"}}"#,
    )
    .unwrap();

    // 1. Legacy v14 lockfile without optional-dependencies metadata must read
    //    on-disk package.json and preserve opt-parent when bad-opt is optional.
    let mut legacy_lock = lpm_lockfile::Lockfile::new();
    legacy_lock.metadata.lockfile_version = 14;
    legacy_lock.packages = vec![
        lpm_lockfile::LockedPackage {
            name: "opt-parent".into(),
            version: "1.0.0".into(),
            optional: true,
            dependencies: vec!["bad-opt@1.0.0".into()],
            ..Default::default()
        },
        lpm_lockfile::LockedPackage {
            name: "bad-opt".into(),
            version: "1.0.0".into(),
            optional: true,
            ..Default::default()
        },
    ];
    let failed_ids = HashSet::new();
    let failed_coords = HashSet::from([("bad-opt".to_string(), "1.0.0".to_string())]);
    assert!(
        super::locked_pkg_failed_required_dep(
            &legacy_lock.packages[0],
            legacy_lock.metadata.lockfile_version,
            Some(&parent_dir),
            &failed_ids,
            &failed_coords,
        )
        .is_none(),
        "v14 lockfile must consult package.json optionalDependencies and preserve opt-parent"
    );
    assert!(
        super::locked_pkg_failed_required_dep(
            &legacy_lock.packages[0],
            legacy_lock.metadata.lockfile_version,
            None,
            &failed_ids,
            &failed_coords,
        )
        .is_none(),
        "v14 lockfile with unavailable package.json must fall back conservatively to not cascading"
    );

    // 2. Legacy `dependencies` entries must parse `<local>@<version>`, apply aliases,
    //    and require BOTH target name and version to match.
    let mut v15_lock = lpm_lockfile::Lockfile::new();
    v15_lock.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
    v15_lock.packages = vec![
        lpm_lockfile::LockedPackage {
            name: "opt-grandparent".into(),
            version: "1.0.0".into(),
            optional: true,
            dependencies: vec!["mid-alias@1.0.0".into()],
            alias_dependencies: vec![["mid-alias".into(), "opt-mid".into()]],
            ..Default::default()
        },
        lpm_lockfile::LockedPackage {
            name: "opt-mid".into(),
            version: "1.0.0".into(),
            optional: true,
            dependencies: vec!["@scope/opt-child@1.0.0".into()],
            ..Default::default()
        },
        lpm_lockfile::LockedPackage {
            name: "@scope/opt-child".into(),
            version: "1.0.0".into(),
            optional: true,
            ..Default::default()
        },
        lpm_lockfile::LockedPackage {
            name: "opt-other-version-consumer".into(),
            version: "1.0.0".into(),
            optional: true,
            dependencies: vec!["@scope/opt-child@2.0.0".into()],
            ..Default::default()
        },
    ];
    let mut closure_ids = HashSet::new();
    let mut closure_coords = HashSet::from([("@scope/opt-child".to_string(), "1.0.0".to_string())]);
    super::expand_failed_optional_closure_in_lockfile(
        &v15_lock,
        |_| None,
        &mut closure_ids,
        &mut closure_coords,
    );
    assert!(
        closure_coords.contains(&("opt-mid".to_string(), "1.0.0".to_string())),
        "scriptless optional intermediate opt-mid must enter failed closure"
    );
    assert!(
        closure_coords.contains(&("opt-grandparent".to_string(), "1.0.0".to_string())),
        "aliased opt-grandparent must enter failed closure transitively"
    );
    assert!(
        !closure_coords.contains(&(
            "opt-other-version-consumer".to_string(),
            "1.0.0".to_string()
        )),
        "consumer depending on a different version (@scope/opt-child@2.0.0) must not be cascaded"
    );
}
