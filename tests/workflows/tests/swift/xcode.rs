use super::*;

fn project() -> TempProject {
    let project = TempProject::empty(r#"{"name":"xcode-app","version":"1.0.0"}"#);
    write_xcode_project(&project, "", "MyApp");
    project
}

fn install(project: &TempProject, mock: &MockRegistry) -> assert_cmd::Command {
    let mut command = lpm_with_registry(project, &mock.url());
    configure_fake_swift(&mut command, project, &["unused"], 0);
    command.args(["install", "--yes", SWIFT_PACKAGE]);
    command
}

#[tokio::test]
async fn xcode_reinstall_repairs_missing_target_and_framework_references() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = project();
    configure_existing_registry(&project, &mock.url());
    install(&project, &mock).assert().success();
    let path = "MyApp.xcodeproj/project.pbxproj";
    let original = project.read_file(path);
    let damaged = original
        .lines()
        .filter(|line| {
            !line.trim().ends_with("/* LPMDependencies */,")
                && !line
                    .trim()
                    .ends_with("/* LPMDependencies in Frameworks */,")
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    assert_ne!(original, damaged);
    project.write_file(path, &damaged);
    install(&project, &mock).assert().success();
    let repaired = project.read_file(path);
    assert!(
        repaired
            .lines()
            .any(|line| line.trim().ends_with("/* LPMDependencies */,")),
        "app product reference missing: {repaired}"
    );
    assert!(
        repaired.lines().any(|line| line
            .trim()
            .ends_with("/* LPMDependencies in Frameworks */,")),
        "Frameworks reference missing: {repaired}"
    );
    install(&project, &mock).assert().success();
    assert_eq!(project.read_file(path), repaired);
}

fn workspace(project: &TempProject) -> &'static str {
    project.write_file(
        "Custom.xcworkspace/contents.xcworkspacedata",
        r#"<Workspace version="1.0"><FileRef location="group:MyApp.xcodeproj"/></Workspace>"#,
    );
    let lock = "Custom.xcworkspace/xcshareddata/swiftpm/Package.resolved";
    project.write_file(lock, r#"{"version":3,"pins":[{"identity":"old"}]}"#);
    lock
}

#[tokio::test]
async fn xcode_install_updates_the_containing_workspace_lockfile() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = project();
    configure_existing_registry(&project, &mock.url());
    let lock = workspace(&project);
    let log = project.path().join("xcode.log");
    install(&project, &mock)
        .env("LPM_TEST_XCODE_LOCKFILE", project.path().join(lock))
        .env("LPM_TEST_XCODE_LOG", &log)
        .assert()
        .success();
    assert!(project.read_file(lock).contains("lpmdev.acme_swift-logger"));
    let commands = std::fs::read_to_string(log).unwrap();
    assert!(
        commands.contains("-project"),
        "project resolution omitted: {commands}"
    );
    assert!(
        commands.contains("-workspace") && commands.contains("Custom QA"),
        "{commands}"
    );
}

#[tokio::test]
async fn xcode_resolution_failure_restores_workspace_lockfile_and_project() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = project();
    configure_existing_registry(&project, &mock.url());
    let lock = workspace(&project);
    let original = project.read_file(lock);
    let pbx = project.read_file("MyApp.xcodeproj/project.pbxproj");
    install(&project, &mock)
        .env("LPM_TEST_XCODE_LOCKFILE", project.path().join(lock))
        .env("LPM_TEST_XCODE_EXIT", "74")
        .assert()
        .failure();
    assert_eq!(project.read_file(lock), original);
    assert_eq!(project.read_file("MyApp.xcodeproj/project.pbxproj"), pbx);
    assert!(!project.file_exists("Packages/LPMDependencies/Package.swift"));
}

#[tokio::test]
async fn xcode_install_uses_effective_xcconfig_deployment_minima() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = project();
    configure_existing_registry(&project, &mock.url());
    let path = "MyApp.xcodeproj/project.pbxproj";
    let pbx = project.read_file(path).replace(
        "isa = PBXProject;",
        "isa = PBXProject;\n baseConfigurationReference = EEEEEEEEEEEEEEEEEEEEEEEE;",
    );
    project.write_file(path, &pbx);
    let settings = serde_json::json!({"Debug":{"IPHONEOS_DEPLOYMENT_TARGET":"17.0","SUPPORTED_PLATFORMS":"iphoneos iphonesimulator","TVOS_DEPLOYMENT_TARGET":"26.5"},"Release":{"IPHONEOS_DEPLOYMENT_TARGET":"18.0"}});
    install(&project, &mock)
        .env("LPM_TEST_XCODE_SETTINGS", settings.to_string())
        .assert()
        .success();
    let wrapper = project.read_file("Packages/LPMDependencies/Package.swift");
    assert!(wrapper.contains(".iOS(\"17.0\")"), "{wrapper}");
    assert!(
        !wrapper.contains(".tvOS("),
        "unsupported platform default leaked: {wrapper}"
    );
}

#[tokio::test]
async fn xcode_reinstall_repairs_a_deleted_frameworks_phase() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = project();
    configure_existing_registry(&project, &mock.url());
    install(&project, &mock).assert().success();
    let path = "MyApp.xcodeproj/project.pbxproj";
    let original = project.read_file(path);
    let start = original
        .find("/* Begin PBXFrameworksBuildPhase section */")
        .unwrap();
    let end = original
        .find("/* End PBXFrameworksBuildPhase section */")
        .unwrap()
        + "/* End PBXFrameworksBuildPhase section */".len();
    let damaged = format!("{}{}", &original[..start], &original[end..])
        .replace("\t\t\t\tAAAAAAAAAAAAAAAAAAAAAAAA /* Frameworks */,\n", "");
    project.write_file(path, &damaged);
    install(&project, &mock).assert().success();
    let repaired = project.read_file(path);
    assert!(repaired.contains("isa = PBXFrameworksBuildPhase;"));
    assert!(repaired.lines().any(|line| {
        line.trim()
            .ends_with("/* LPMDependencies in Frameworks */,")
    }));
    install(&project, &mock).assert().success();
    assert_eq!(project.read_file(path), repaired);
}

#[tokio::test]
async fn xcode_failed_resolution_removes_a_new_project_lockfile() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = project();
    configure_existing_registry(&project, &mock.url());
    let lock = "MyApp.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved";
    install(&project, &mock)
        .env("LPM_TEST_XCODE_LOCKFILE", project.path().join(lock))
        .env("LPM_TEST_XCODE_EXIT", "74")
        .assert()
        .failure();
    assert!(!project.file_exists(lock));
}

#[tokio::test]
async fn xcode_install_resolves_a_workspace_containing_a_nested_project() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = TempProject::empty(r#"{"name":"xcode-app","version":"1.0.0"}"#);
    write_xcode_project(&project, "App", "MyApp");
    project.write_file(
        "Custom.xcworkspace/contents.xcworkspacedata",
        r#"<Workspace version="1.0"><FileRef location="group:App/MyApp.xcodeproj"/></Workspace>"#,
    );
    configure_existing_registry(&project, &mock.url());
    let lock = "Custom.xcworkspace/xcshareddata/swiftpm/Package.resolved";
    let log = project.path().join("xcode.log");
    install(&project, &mock)
        .env("LPM_TEST_XCODE_LOCKFILE", project.path().join(lock))
        .env("LPM_TEST_XCODE_LOG", &log)
        .assert()
        .success();
    assert!(project.read_file(lock).contains("lpmdev.acme_swift-logger"));
    assert!(
        std::fs::read_to_string(log)
            .unwrap()
            .contains("Custom.xcworkspace")
    );
    assert!(!project.file_exists("Packages/LPMDependencies/Package.swift"));
}

#[tokio::test]
async fn failed_first_xcode_install_removes_only_the_wrapper_state_it_created() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = TempProject::without_package_json();
    write_xcode_project(&project, "", "MyApp");
    let original_pbx = project.read_file("MyApp.xcodeproj/project.pbxproj");
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["unused"], 1);
    command
        .env("LPM_TEST_SWIFT_RESOLVE_CREATE_BUILD_DIR", "1")
        .env(
            "LPM_TEST_SWIFT_RESOLVE_STDERR",
            "error: package lpmdev.acme_swift-logger is unsigned",
        )
        .args(["install", "--yes", "--json", SWIFT_PACKAGE])
        .assert()
        .failure();

    assert_eq!(
        project.read_file("MyApp.xcodeproj/project.pbxproj"),
        original_pbx
    );
    assert!(
        !project.path().join("Packages").exists(),
        "failed first Xcode install must remove the newly created Packages/ wrapper and .build/.swiftpm trees"
    );
}

#[tokio::test]
async fn xcode_rollback_preserves_preexisting_wrapper_configuration_and_user_files() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = TempProject::without_package_json();
    write_xcode_project(&project, "", "MyApp");
    project.write_file("Packages/UserLocal/README.md", "keep user package\n");
    project.write_file(
        "Packages/LPMDependencies/.build/keep.txt",
        "preexisting build\n",
    );
    let original_pbx = project.read_file("MyApp.xcodeproj/project.pbxproj");
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["unused"], 1);
    command
        .env("LPM_TEST_SWIFT_RESOLVE_CREATE_BUILD_DIR", "1")
        .args(["install", "--yes", "--json", SWIFT_PACKAGE])
        .assert()
        .failure();

    assert_eq!(
        project.read_file("MyApp.xcodeproj/project.pbxproj"),
        original_pbx
    );
    assert_eq!(
        project.read_file("Packages/UserLocal/README.md"),
        "keep user package\n",
        "pre-existing sibling packages under Packages/ must be preserved"
    );
    assert_eq!(
        project.read_file("Packages/LPMDependencies/.build/keep.txt"),
        "preexisting build\n",
        "pre-existing .build directory must be preserved"
    );
    assert!(
        !project
            .path()
            .join("Packages/LPMDependencies/.swiftpm")
            .exists(),
        "newly created .swiftpm directory must be removed on rollback"
    );
}

#[tokio::test]
async fn xcode_install_reports_xcode_app_target_in_json_and_human_output() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = TempProject::without_package_json();
    write_xcode_project(&project, "", "MyApp");
    configure_existing_registry(&project, &mock.url());

    let mut json_cmd = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut json_cmd, &project, &["unused"], 0);
    let json_out = json_cmd
        .args(["install", "--yes", "--json", SWIFT_PACKAGE])
        .output()
        .expect("run Xcode JSON install");
    assert!(json_out.status.success(), "{}", combined_output(&json_out));
    let json: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(json["target"], "MyApp", "{json}");
    assert_eq!(json["packages"][0]["target"], "MyApp", "{json}");
    assert_eq!(json["xcode_target"], "MyApp", "{json}");

    let project_human = TempProject::without_package_json();
    write_xcode_project(&project_human, "", "MyApp");
    configure_existing_registry(&project_human, &mock.url());
    let mut human_cmd = lpm_with_registry(&project_human, &mock.url());
    configure_fake_swift(&mut human_cmd, &project_human, &["unused"], 0);
    let human_out = human_cmd
        .args(["install", "--yes", SWIFT_PACKAGE])
        .output()
        .expect("run Xcode human install");
    let combined = combined_output(&human_out);
    assert!(human_out.status.success(), "{combined}");
    assert!(
        combined.contains("Added SwiftLogger to target MyApp"),
        "Xcode human output must report the app target, not LPMDependencies:\n{combined}"
    );
}

#[tokio::test]
async fn xcode_workspace_uninstall_removes_dependency_from_nested_project_wrapper() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = TempProject::without_package_json();
    write_xcode_project(&project, "App", "MyApp");
    project.write_file(
        "Custom.xcworkspace/contents.xcworkspacedata",
        r#"<Workspace version="1.0"><FileRef location="group:App/MyApp.xcodeproj"/></Workspace>"#,
    );
    configure_existing_registry(&project, &mock.url());
    let lock = "Custom.xcworkspace/xcshareddata/swiftpm/Package.resolved";

    let mut install_cmd = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut install_cmd, &project, &["unused"], 0);
    install_cmd
        .env("LPM_TEST_XCODE_LOCKFILE", project.path().join(lock))
        .args(["install", "--yes", SWIFT_PACKAGE])
        .assert()
        .success();
    let wrapper_path = "App/Packages/LPMDependencies/Package.swift";
    assert!(
        project
            .read_file(wrapper_path)
            .contains("lpmdev.acme_swift-logger")
    );

    let mut uninstall_cmd = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut uninstall_cmd, &project, &["unused"], 0);
    let out = uninstall_cmd
        .args(["uninstall", "--json", SWIFT_PACKAGE])
        .output()
        .expect("run uninstall from workspace root");
    assert!(out.status.success(), "{}", combined_output(&out));
    assert!(
        !project
            .read_file(wrapper_path)
            .contains("lpmdev.acme_swift-logger"),
        "nested Xcode wrapper must have the dependency removed:\n{}",
        project.read_file(wrapper_path)
    );
}
