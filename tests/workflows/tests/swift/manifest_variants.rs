use super::*;

async fn mount_variants(mock: &MockRegistry) {
    let tarball = b"unused swift package tarball";
    let mut metadata = mock.package_metadata(SWIFT_PACKAGE, SWIFT_VERSION, tarball);
    metadata["versions"][SWIFT_VERSION]["_ecosystem"] = serde_json::json!("swift");
    metadata["versions"][SWIFT_VERSION]["_swiftMeta"] = serde_json::json!({
        "products": [], "platforms": [], "requiredCapabilities": ["swift-manifest-variants-v1"],
        "manifestSet": { "schemaVersion": 1, "manifests": [
            { "filename": "Package.swift", "toolsVersion": "5.9.0", "platforms": [{"name":"ios","version":"13.0"}], "products": [{ "name": "Basic", "type": "library", "targets": ["Basic"] }] },
            { "filename": "Package@swift-6.swift", "toolsVersion": "6.0.0", "platforms": [{"name":"ios","version":"17.0"}], "products": [{ "name": "Modern", "type": "library", "targets": ["Modern"] }] }
        ]}
    });
    mock.with_package_metadata(SWIFT_PACKAGE, SWIFT_VERSION, tarball, metadata)
        .await;
}

#[tokio::test]
async fn swift_install_selects_the_library_from_the_resolving_tools_version() {
    let mock = MockRegistry::start().await;
    mount_variants(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());
    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    command
        .args([
            "install",
            SWIFT_PACKAGE,
            "--yes",
            "--json",
            "--no-audit-after-install",
        ])
        .assert()
        .success();
    let manifest = std::fs::read_to_string(project.path().join("Package.swift")).unwrap();
    assert!(manifest.contains(".product(name: \"Modern\""), "{manifest}");
    assert!(!manifest.contains(".product(name: \"Basic\""), "{manifest}");
}

#[tokio::test]
async fn swift_install_accepts_the_native_apple_vendor_version_prefix() {
    let mock = MockRegistry::start().await;
    mount_variants(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());
    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    command
        .env("LPM_TEST_SWIFT_VENDOR", "Apple ")
        .args([
            "install",
            SWIFT_PACKAGE,
            "--yes",
            "--json",
            "--no-audit-after-install",
        ])
        .assert()
        .success();
    assert!(project.read_file("Package.swift").contains("Modern"));
}

#[tokio::test]
async fn swift_install_rejects_an_incompatible_manifest_without_editing_the_project() {
    let mock = MockRegistry::start().await;
    mount_variants(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());
    let before = project.read_file("Package.swift");
    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    command
        .env("LPM_TEST_SWIFT_TOOLS_VERSION", "5.8.0")
        .args(["install", SWIFT_PACKAGE, "--yes", "--json"])
        .assert()
        .failure();
    assert_eq!(project.read_file("Package.swift"), before);
}

#[tokio::test]
async fn xcode_uses_the_selected_manifests_product_and_platform() {
    let mock = MockRegistry::start().await;
    mount_variants(&mock).await;
    let project = TempProject::empty(r#"{"name":"xcode-app","version":"1.0.0"}"#);
    write_xcode_project(&project, "", "MyApp");
    configure_existing_registry(&project, &mock.url());
    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["unused"], 0);
    command
        .args([
            "install",
            SWIFT_PACKAGE,
            "--yes",
            "--json",
            "--no-audit-after-install",
        ])
        .assert()
        .success();
    let wrapper = project.read_file("Packages/LPMDependencies/Package.swift");
    assert!(wrapper.contains("Modern"), "{wrapper}");
    assert!(wrapper.contains(".iOS(\"17.0\")"), "{wrapper}");
}

#[tokio::test]
async fn xcode_toolchain_mismatch_fails_before_wrapper_or_project_edits() {
    let mock = MockRegistry::start().await;
    mount_variants(&mock).await;
    let project = TempProject::empty(r#"{"name":"xcode-app","version":"1.0.0"}"#);
    write_xcode_project(&project, "", "MyApp");
    let before = project.read_file("MyApp.xcodeproj/project.pbxproj");
    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["unused"], 0);
    let output = command
        .env("LPM_TEST_XCODE_SWIFT_TOOLS_VERSION", "5.9.0")
        .args(["install", SWIFT_PACKAGE, "--yes", "--json"])
        .assert()
        .failure()
        .get_output()
        .clone();
    assert!(combined_output(&output).contains("different tools versions"));
    assert_eq!(project.read_file("MyApp.xcodeproj/project.pbxproj"), before);
    assert!(!project.file_exists("Packages/LPMDependencies/Package.swift"));
}

#[tokio::test]
async fn swift_install_and_uninstall_edit_only_the_active_versioned_manifest() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = TempProject::without_package_json();
    let root_manifest = r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "App",
    dependencies: [],
    targets: [
        .target(name: "App", dependencies: []),
    ]
)
"#;
    let v6_manifest = r#"// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "App",
    dependencies: [],
    targets: [
        .target(name: "App", dependencies: []),
    ]
)
"#;
    project.write_file("Package.swift", root_manifest);
    project.write_file("Package@swift-6.swift", v6_manifest);
    configure_existing_registry(&project, &mock.url());

    let mut install = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut install, &project, &["App"], 0);
    let install_out = install
        .env("LPM_TEST_SWIFT_TOOLS_VERSION", "6.4.0")
        .args(["install", "--yes", "--json", SWIFT_PACKAGE])
        .output()
        .expect("install into active Package@swift-6.swift");
    assert!(
        install_out.status.success(),
        "{}",
        combined_output(&install_out)
    );
    assert_eq!(
        project.read_file("Package.swift"),
        root_manifest,
        "inactive Package.swift must remain untouched"
    );
    assert!(
        project
            .read_file("Package@swift-6.swift")
            .contains("lpmdev.acme_swift-logger"),
        "active Package@swift-6.swift must receive the dependency"
    );
    let install_json: serde_json::Value = serde_json::from_slice(&install_out.stdout).unwrap();
    assert_eq!(install_json["success"], true);
    assert_eq!(install_json["schema_version"], 2);
    assert_eq!(install_json["count"], 1);

    let mut uninstall = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut uninstall, &project, &["App"], 0);
    let uninstall_out = uninstall
        .env("LPM_TEST_SWIFT_TOOLS_VERSION", "6.4.0")
        .args(["uninstall", "--json", SWIFT_PACKAGE])
        .output()
        .expect("uninstall from active Package@swift-6.swift");
    assert!(
        uninstall_out.status.success(),
        "{}",
        combined_output(&uninstall_out)
    );
    assert_eq!(project.read_file("Package.swift"), root_manifest);
    assert!(
        !project
            .read_file("Package@swift-6.swift")
            .contains("lpmdev.acme_swift-logger")
    );
    let uninstall_json: serde_json::Value = serde_json::from_slice(&uninstall_out.stdout).unwrap();
    assert_eq!(uninstall_json["success"], true);
    assert!(
        uninstall_json["target_set"][0]
            .as_str()
            .unwrap()
            .ends_with("Package@swift-6.swift"),
        "{uninstall_json}"
    );
}

#[tokio::test]
async fn swift_install_follows_swiftpm_versioned_manifest_precedence_and_probes_version_once() {
    let mock = MockRegistry::start().await;
    mount_variants(&mock).await;
    let project = TempProject::without_package_json();
    let manifest = "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"App\", dependencies: [], targets: [.target(name: \"App\", dependencies: [])])\n";
    project.write_file("Package.swift", manifest);
    project.write_file("Package@swift-6.swift", manifest);
    project.write_file("Package@swift-6.0.swift", manifest);
    configure_existing_registry(&project, &mock.url());

    // On Swift 6.4.0, SwiftPM selects exact major `Package@swift-6.swift` over `Package@swift-6.0.swift`
    // and probes `swift package --version` only once even when the registry package also has a manifestSet.
    let cmd_log = project.path().join("swift-commands.log");
    let mut cmd = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut cmd, &project, &["App"], 0);
    configure_fake_swift_command_log(&mut cmd, &cmd_log);
    let output = cmd
        .env("LPM_TEST_SWIFT_TOOLS_VERSION", "6.4.0")
        .args(["install", "--yes", "--json", SWIFT_PACKAGE])
        .output()
        .expect("run install with Package@swift-6 and Package@swift-6.0 on 6.4.0");
    assert!(output.status.success(), "{}", combined_output(&output));
    assert_eq!(project.read_file("Package.swift"), manifest);
    assert_eq!(project.read_file("Package@swift-6.0.swift"), manifest);
    assert!(
        project
            .read_file("Package@swift-6.swift")
            .contains("lpmdev.acme_swift-logger"),
        "Package@swift-6.swift must be edited on Swift 6.4.0"
    );
    let logged = std::fs::read_to_string(&cmd_log).unwrap();
    let version_probes = logged
        .lines()
        .filter(|line| line.contains("--version"))
        .count();
    assert_eq!(
        version_probes, 1,
        "expected a single Swift version probe per install, got {version_probes}:\n{logged}"
    );

    // On Swift 6.0.0, exact major.minor `Package@swift-6.0.swift` takes precedence over `Package@swift-6.swift`.
    let project_60 = TempProject::without_package_json();
    project_60.write_file("Package.swift", manifest);
    project_60.write_file("Package@swift-6.swift", manifest);
    project_60.write_file("Package@swift-6.0.swift", manifest);
    configure_existing_registry(&project_60, &mock.url());
    let mut cmd_60 = lpm_with_registry(&project_60, &mock.url());
    configure_fake_swift(&mut cmd_60, &project_60, &["App"], 0);
    let out_60 = cmd_60
        .env("LPM_TEST_SWIFT_TOOLS_VERSION", "6.0.0")
        .args(["install", "--yes", "--json", SWIFT_PACKAGE])
        .output()
        .expect("run install with Package@swift-6 and Package@swift-6.0 on 6.0.0");
    assert!(out_60.status.success(), "{}", combined_output(&out_60));
    assert_eq!(project_60.read_file("Package.swift"), manifest);
    assert_eq!(project_60.read_file("Package@swift-6.swift"), manifest);
    assert!(
        project_60
            .read_file("Package@swift-6.0.swift")
            .contains("lpmdev.acme_swift-logger"),
        "Package@swift-6.0.swift must be edited on Swift 6.0.0"
    );
}

#[tokio::test]
async fn swift_install_ignores_standalone_variant_without_base_package_swift() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = TempProject::without_package_json();
    let parent_manifest = "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"Parent\", dependencies: [], targets: [.target(name: \"Parent\", dependencies: [])])\n";
    let orphan_variant = "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"Orphan\", dependencies: [], targets: [.target(name: \"Orphan\", dependencies: [])])\n";
    project.write_file("Package.swift", parent_manifest);
    project.write_file("nested/Package@swift-6.swift", orphan_variant);
    configure_existing_registry(&project, &mock.url());

    let mut cmd = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut cmd, &project, &["Parent"], 0);
    let output = cmd
        .current_dir(project.path().join("nested"))
        .env("LPM_TEST_SWIFT_TOOLS_VERSION", "6.4.0")
        .args(["install", "--yes", "--json", SWIFT_PACKAGE])
        .output()
        .expect("run install from directory with standalone Package@swift-6.swift");
    assert!(output.status.success(), "{}", combined_output(&output));
    assert_eq!(
        project.read_file("nested/Package@swift-6.swift"),
        orphan_variant,
        "standalone variant-only directory must not be treated as a package root"
    );
    assert!(
        project
            .read_file("Package.swift")
            .contains("lpmdev.acme_swift-logger"),
        "install must fall back to ancestor Package.swift"
    );
}

#[tokio::test]
async fn swift_install_rejects_manifest_missing_swift_tools_version_header() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = TempProject::without_package_json();
    let headerless = "import PackageDescription\nlet package = Package(name: \"App\", dependencies: [], targets: [.target(name: \"App\", dependencies: [])])\n";
    project.write_file("Package.swift", headerless);
    configure_existing_registry(&project, &mock.url());

    let mut cmd = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut cmd, &project, &["App"], 0);
    let output = cmd
        .args(["install", "--yes", "--json", SWIFT_PACKAGE])
        .output()
        .expect("run install on manifest without swift-tools-version header");
    assert!(!output.status.success());
    assert_eq!(project.read_file("Package.swift"), headerless);
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["error_code"], "swift", "{json}");
    assert!(
        json["error"]
            .as_str()
            .unwrap()
            .contains("swift-tools-version: 5.7"),
        "{json}"
    );
}
