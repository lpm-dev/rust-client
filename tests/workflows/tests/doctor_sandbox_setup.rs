//! Explicit Windows sandbox permission setup through the CLI.

#[allow(unused_imports)]
use crate::support;

#[cfg(not(windows))]
use support::{TempProject, lpm};

#[cfg(not(windows))]
#[test]
fn sandbox_setup_preview_reports_unsupported_platform_without_mutating_the_project() {
    let project = TempProject::empty(r#"{"name":"sandbox-preview","version":"1.0.0"}"#);
    let output = lpm(&project)
        .args(["doctor", "sandbox-setup", "--json"])
        .current_dir(project.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    insta::assert_json_snapshot!(value, @r#"
    {
      "success": true,
      "supported": false,
      "operation": "preview",
      "grants": [],
      "count": 0
    }
    "#);
    assert!(!project.path().join("lpm.lock").exists());
}

#[cfg(not(windows))]
#[test]
fn sandbox_setup_changes_are_refused_on_unsupported_platforms() {
    let project = TempProject::empty(r#"{"name":"sandbox-refusal","version":"1.0.0"}"#);
    for operation in ["--apply", "--remove"] {
        let output = lpm(&project)
            .args(["doctor", "sandbox-setup", operation, "--yes", "--json"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["success"], false);
        assert_eq!(value["error_code"], "sandbox");
        assert!(value["error"].as_str().unwrap().contains("only on Windows"));
    }
}

#[test]
fn sandbox_setup_apply_and_remove_are_mutually_exclusive() {
    let project = support::TempProject::empty(r#"{"name":"sandbox-conflict","version":"1.0.0"}"#);
    let output = support::lpm(&project)
        .args(["doctor", "sandbox-setup", "--apply", "--remove"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be used with"));
}

#[cfg(windows)]
#[test]
fn sandbox_setup_preview_identifies_the_user_and_exact_grants_without_applying_them() {
    let project = support::TempProject::empty(r#"{"name":"sandbox-preview","version":"1.0.0"}"#);
    let output = support::lpm(&project)
        .args(["doctor", "sandbox-setup", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(value["user_sid"].as_str().unwrap().starts_with("S-1-5-21-"));
    assert!(!value["grants"].as_array().unwrap().is_empty());
    assert_eq!(
        value["count"].as_u64().unwrap() as usize,
        value["grants"].as_array().unwrap().len()
    );
    for grant in value["grants"].as_array().unwrap() {
        assert_eq!(grant["permission"], "metadata");
        assert!(grant["path"].is_string());
        assert!(grant["configured"].is_boolean());
        assert_eq!(grant["links_need_apply"], false, "{grant}");
    }
    assert_eq!(value["apply_args"][0], "doctor");
    insta::assert_json_snapshot!(serde_json::json!({
        "success": value["success"], "supported": value["supported"],
        "operation": value["operation"], "grant_fields": ["path", "permission", "configured", "links_need_apply"],
        "has_apply_args": value["apply_args"].is_array(),
    }), @r#"
    {
      "success": true,
      "supported": true,
      "operation": "preview",
      "grant_fields": [
        "path",
        "permission",
        "configured",
        "links_need_apply"
      ],
      "has_apply_args": true
    }
    "#);
    assert!(!project.path().join("lpm.lock").exists());
}

#[cfg(windows)]
#[test]
fn sandbox_setup_json_requires_explicit_confirmation_and_rejects_invalid_users() {
    let project = support::TempProject::empty(r#"{"name":"sandbox-confirm","version":"1.0.0"}"#);
    for args in [
        vec!["--apply"],
        vec!["--remove"],
        vec!["--user-sid", "not-a-sid"],
    ] {
        let output = support::lpm(&project)
            .args(["doctor", "sandbox-setup", "--json"])
            .args(&args)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{output:?}");
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["success"], false);
        if value["error_code"] == "confirmation_required" {
            assert_ne!(args[0], "--user-sid", "{value:#}");
            assert_eq!(value["error"]["command"], "lpm doctor sandbox-setup");
            continue;
        }
        assert_eq!(value["error_code"], "sandbox", "{value:#}");
        let error = value["error"].as_str().unwrap();
        assert!(
            error.contains("administrator terminal") || error.contains("invalid target user SID"),
            "{error}"
        );
    }
}

#[test]
fn doctor_catalog_explains_the_windows_setup_requirement() {
    let project = support::TempProject::empty(r#"{"name":"sandbox-catalog","version":"1.0.0"}"#);
    let output = support::lpm(&project)
        .args([
            "doctor",
            "list",
            "--code",
            "sandbox_setup_required",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("sandbox_setup_required"));
    assert!(text.contains("sandbox-setup"));
}

/// Windows asks to elevate a program whose name holds "setup", as this test
/// binary's does, before it starts, unless its manifest says it runs as its
/// caller. The package's build script embeds one in every test binary, so
/// these tests run from an unelevated terminal.
#[cfg(all(windows, target_env = "msvc"))]
#[test]
fn this_test_binary_declares_it_runs_as_its_caller() {
    use windows_sys::Win32::System::LibraryLoader::{
        FindResourceW, GetModuleHandleW, LoadResource, LockResource, SizeofResource,
    };
    // `CREATEPROCESS_MANIFEST_RESOURCE_ID` and `RT_MANIFEST`, as integer
    // resource names.
    const MANIFEST_ID: usize = 1;
    const MANIFEST_TYPE: usize = 24;

    // SAFETY: the null name asks for this process's own module, which stays
    // loaded; the resource data it holds lives as long as the module.
    let manifest = unsafe {
        let module = GetModuleHandleW(std::ptr::null());
        assert!(!module.is_null());
        let resource = FindResourceW(
            module,
            MANIFEST_ID as *const u16,
            MANIFEST_TYPE as *const u16,
        );
        assert!(
            !resource.is_null(),
            "the test binary has no embedded manifest"
        );
        let size = SizeofResource(module, resource) as usize;
        let data = LockResource(LoadResource(module, resource));
        assert!(!data.is_null());
        String::from_utf8_lossy(std::slice::from_raw_parts(data.cast::<u8>(), size)).into_owned()
    };
    assert!(
        manifest.contains("requestedExecutionLevel") && manifest.contains("asInvoker"),
        "{manifest}"
    );
}
