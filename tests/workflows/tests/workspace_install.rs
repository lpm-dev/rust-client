//! Workflow contracts for recursive workspace installation.

#[allow(unused_imports)]
use crate::support;

use support::{
    TempProject, lpm, lpm_spawnable, plain_path, store_versions, symlinks_available,
    write_npm_firewall_global_config,
};

const INSTALL_FLAGS: &[&str] = &[
    "--no-security-summary",
    "--no-skills",
    "--no-audit-after-install",
];

fn workspace_project() -> TempProject {
    let project = TempProject::empty(
        r#"{
  "name": "workspace-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{
  "name": "@fixture/core",
  "version": "1.0.0",
  "private": true
}"#,
    );
    project.write_file(
        "packages/web/package.json",
        r#"{
  "name": "@fixture/web",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "@fixture/core": "workspace:*"
  }
}"#,
    );
    project.write_file(
        "packages/unrelated/package.json",
        r#"{
  "name": "@fixture/unrelated",
  "version": "1.0.0",
  "private": true
}"#,
    );
    project
}

fn publish_directory_workspace(with_build_output: bool) -> TempProject {
    let project = TempProject::empty(
        r#"{
  "name": "publish-directory-workspace",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/library/package.json",
        r#"{
  "name": "@fixture/library",
  "version": "1.0.0",
  "publishConfig": { "directory": "build" }
}"#,
    );
    if with_build_output {
        project.write_file(
            "packages/library/build/package.json",
            r#"{
  "name": "@fixture/library",
  "version": "1.0.0",
  "main": "index.js"
}"#,
        );
        project.write_file(
            "packages/library/build/index.js",
            "module.exports = 'published';\n",
        );
    }
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "private": true,
  "dependencies": { "@fixture/library": "workspace:*" }
}"#,
    );
    project
}

fn assert_install_succeeded(output: &std::process::Output, context: &str) {
    assert!(
        output.status.success(),
        "{context}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn assert_target_installed(project: &TempProject, relative_dir: &str) {
    let root = project.path().join(relative_dir);
    assert!(
        target_has_lockfile_projection(project, relative_dir),
        "{} should have a lockfile projection",
        root.display()
    );
    assert!(
        root.join("node_modules").is_dir(),
        "{} should contain node_modules",
        root.display(),
    );
    assert!(
        root.join(".lpm/install-hash").is_file(),
        "{} should contain the install hash",
        root.display(),
    );
}

fn assert_target_not_installed(project: &TempProject, relative_dir: &str) {
    let root = project.path().join(relative_dir);
    assert!(
        !target_has_lockfile_projection(project, relative_dir),
        "{} should not have a lockfile projection",
        root.display(),
    );
    assert!(
        !root.join("node_modules").exists(),
        "{} should not contain node_modules",
        root.display(),
    );
}

fn target_has_lockfile_projection(project: &TempProject, relative_dir: &str) -> bool {
    let local_path = project.path().join(relative_dir).join("lpm.lock");
    if !relative_dir.is_empty() && local_path.is_file() {
        return true;
    }
    let Ok(lockfile) = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock")) else {
        return false;
    };
    if lockfile.metadata.lockfile_version
        < lpm_lockfile::LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS
    {
        return relative_dir.is_empty();
    }
    let importer = if relative_dir.is_empty() {
        "."
    } else {
        relative_dir
    };
    lockfile.importers.contains_key(importer)
}

#[test]
fn install_recursive_installs_workspace_root_and_every_member() {
    let project = workspace_project();
    let output = lpm(&project)
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run explicit recursive workspace install");

    assert_install_succeeded(&output, "explicit recursive install should succeed");
    for target in ["", "packages/core", "packages/web", "packages/unrelated"] {
        assert_target_installed(&project, target);
    }
}

#[test]
fn recursive_install_resolves_workspace_protocol_to_named_root_package() {
    let project = TempProject::empty(
        r#"{
  "name": "vitepress",
  "version": "1.5.0",
  "private": true
}"#,
    );
    project.write_file("pnpm-workspace.yaml", "packages:\n  - docs\n");
    project.write_file(
        "docs/package.json",
        r#"{
  "name": "docs",
  "version": "1.0.0",
  "private": true,
  "devDependencies": {
    "vitepress": "workspace:*"
  }
}"#,
    );

    let output = lpm(&project)
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive install with a member depending on the workspace root");

    assert_install_succeeded(
        &output,
        "workspace protocol should resolve a named workspace root",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("link/directory dep resolves to a path outside the project tree"),
        "a declared workspace-root source is an expected cross-project link: {stderr}",
    );
    let linked_manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("docs/node_modules/vitepress/package.json"))
            .expect("linked workspace root should expose its package manifest");
    assert_eq!(
        (
            linked_manifest["name"].as_str(),
            linked_manifest["version"].as_str(),
        ),
        (Some("vitepress"), Some("1.5.0")),
    );
}

#[test]
fn workspace_protocol_links_the_declared_publish_directory() {
    let project = publish_directory_workspace(true);

    let output = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .arg("install")
        .arg("--no-recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("install workspace package with publish directory");

    assert_install_succeeded(
        &output,
        "workspace dependency with publishConfig.directory should install",
    );
    assert_eq!(
        project.read_file("packages/app/node_modules/@fixture/library/index.js"),
        "module.exports = 'published';\n",
        "workspace dependency must expose the declared publish directory",
    );
}

#[test]
fn frozen_offline_replay_preserves_workspace_publish_directory_projection() {
    let project = publish_directory_workspace(true);
    let app_dir = project.path().join("packages/app");
    let initial = lpm(&project)
        .current_dir(&app_dir)
        .arg("install")
        .arg("--no-recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("install workspace package with publish directory");
    assert_install_succeeded(&initial, "initial workspace install should succeed");

    std::fs::remove_dir_all(app_dir.join("node_modules"))
        .expect("remove installed workspace layout before replay");
    std::fs::remove_dir_all(app_dir.join(".lpm"))
        .expect("remove materialization state before replay");

    let replay = lpm(&project)
        .current_dir(&app_dir)
        .args([
            "install",
            "--no-recursive",
            "--offline",
            "--frozen-lockfile",
        ])
        .args(INSTALL_FLAGS)
        .output()
        .expect("replay workspace publish directory from the lockfile");

    assert_install_succeeded(
        &replay,
        "frozen offline replay should preserve the workspace projection",
    );
    let link = app_dir.join("node_modules/@fixture/library");
    let link_metadata = std::fs::symlink_metadata(&link).unwrap_or_else(|error| {
        panic!(
            "frozen offline replay should recreate the workspace link at {}: {error}",
            link.display()
        )
    });
    assert!(
        link_metadata.file_type().is_symlink() || link_metadata.is_dir(),
        "replayed workspace entry should remain a directory link"
    );
    let replay_target = std::fs::read_link(&link)
        .unwrap_or_else(|error| panic!("read replayed workspace link target: {error}"));
    assert!(
        std::fs::metadata(&link).is_ok(),
        "replayed workspace link target should exist: {} -> {}",
        link.display(),
        replay_target.display()
    );
    assert_eq!(
        project.read_file("packages/app/node_modules/@fixture/library/index.js"),
        "module.exports = 'published';\n",
        "lockfile replay must expose the declared publish directory",
    );
}

#[test]
fn frozen_online_replay_preserves_workspace_publish_directory_projection() {
    let project = publish_directory_workspace(true);
    let app_dir = project.path().join("packages/app");
    let initial = lpm(&project)
        .current_dir(&app_dir)
        .arg("install")
        .arg("--no-recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("install workspace package with publish directory");
    assert_install_succeeded(&initial, "initial workspace install should succeed");

    std::fs::remove_dir_all(app_dir.join("node_modules"))
        .expect("remove installed workspace layout before replay");
    std::fs::remove_dir_all(app_dir.join(".lpm"))
        .expect("remove materialization state before replay");

    let replay = lpm(&project)
        .current_dir(&app_dir)
        .args(["install", "--no-recursive", "--frozen-lockfile"])
        .args(INSTALL_FLAGS)
        .output()
        .expect("replay workspace publish directory from the lockfile");

    assert_install_succeeded(
        &replay,
        "frozen online replay should preserve the workspace projection",
    );
    assert_eq!(
        project.read_file("packages/app/node_modules/@fixture/library/index.js"),
        "module.exports = 'published';\n",
    );
}

#[test]
fn workspace_protocol_allows_a_publish_directory_before_build_output_exists() {
    let project = publish_directory_workspace(false);
    let app_dir = project.path().join("packages/app");
    let output = lpm(&project)
        .current_dir(&app_dir)
        .arg("install")
        .arg("--no-recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("install workspace package before its publish directory is built");

    assert_install_succeeded(
        &output,
        "workspace install should allow a not-yet-built publish directory",
    );

    #[cfg(unix)]
    {
        let link = app_dir.join("node_modules/@fixture/library");
        let metadata = std::fs::symlink_metadata(&link)
            .expect("workspace publish directory should have a dangling symlink");
        assert!(metadata.file_type().is_symlink());
        let target = std::fs::read_link(&link).expect("read workspace publish directory link");
        assert!(
            target.ends_with("library/build"),
            "workspace link should target the publish directory, got {}",
            target.display()
        );
        assert!(std::fs::metadata(link).is_err());
    }
}

#[test]
fn workspace_protocol_rejects_publish_directory_parent_traversal() {
    let project = TempProject::empty(
        r#"{
  "name": "invalid-publish-directory-workspace",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/library/package.json",
        r#"{
  "name": "@fixture/library",
  "version": "1.0.0",
  "publishConfig": { "directory": "../outside" }
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "private": true,
  "dependencies": { "@fixture/library": "workspace:*" }
}"#,
    );

    let output = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .arg("install")
        .arg("--no-recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("install workspace package with invalid publish directory");

    assert!(
        !output.status.success(),
        "publish directory traversal must fail",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("publishConfig.directory") && stderr.contains("../outside"),
        "failure should identify the invalid publish directory: {stderr}",
    );
}

#[cfg(unix)]
#[test]
fn workspace_protocol_rejects_missing_publish_directory_through_symlink_escape() {
    let project = TempProject::empty(
        r#"{
  "name": "symlink-escape-publish-directory-workspace",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/library/package.json",
        r#"{
  "name": "@fixture/library",
  "version": "1.0.0",
  "publishConfig": { "directory": "projection/build" }
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "private": true,
  "dependencies": { "@fixture/library": "workspace:*" }
}"#,
    );
    let outside = project.path().join("outside");
    std::fs::create_dir_all(&outside).expect("create path outside the workspace package");
    std::os::unix::fs::symlink(&outside, project.path().join("packages/library/projection"))
        .expect("create publish-directory symlink escape");

    let output = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .arg("install")
        .arg("--no-recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("install workspace package through publish-directory symlink escape");

    assert!(!output.status.success(), "symlink escape must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("publishConfig.directory")
            && stderr.contains("resolves outside its package directory"),
        "failure should identify the publish-directory symlink escape: {stderr}",
    );
}

#[test]
fn member_install_does_not_install_workspace_root_dev_dependencies_transitively() {
    let project = TempProject::empty(
        r#"{
  "name": "workspace-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "devDependencies": {
    "build-only-package": "file:./tools/build-only-package"
  }
}"#,
    );
    project.write_file(
        "tools/build-only-package/package.json",
        r#"{ "name": "build-only-package", "version": "1.0.0" }"#,
    );
    project.write_file(
        "packages/member/package.json",
        r#"{
  "name": "workspace-member",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "workspace-root": "workspace:*"
  }
}"#,
    );

    let output = lpm(&project)
        .current_dir(project.path().join("packages/member"))
        .arg("install")
        .arg("--no-recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("install a member that consumes the workspace root");

    assert_install_succeeded(
        &output,
        "workspace-root devDependencies must not become member transitives",
    );
    let linked_manifest: serde_json::Value = serde_json::from_str(
        &project.read_file("packages/member/node_modules/workspace-root/package.json"),
    )
    .expect("linked workspace root should expose its package manifest");
    assert_eq!(linked_manifest["name"], "workspace-root");
    assert!(
        !project
            .path()
            .join("packages/member/node_modules/build-only-package")
            .exists(),
        "the root's dev dependency stays out of the member's node_modules"
    );
    let member_rows =
        lpm_lockfile::Lockfile::read_for_project(&project.path().join("packages/member"))
            .expect("the member's lockfile projection")
            .lockfile
            .packages;
    assert!(
        member_rows
            .iter()
            .all(|package| package.name != "build-only-package"),
        "the root's dev dependency stays out of the member's graph"
    );
}

#[test]
fn member_install_does_not_link_transitive_workspace_dev_dependencies() {
    let project = TempProject::empty(
        r#"{
  "name": "workspace-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/runtime/package.json",
        r#"{
  "name": "@fixture/runtime",
  "version": "1.0.0",
  "private": true,
  "devDependencies": {
    "@fixture/build-tool": "workspace:*"
  }
}"#,
    );
    project.write_file(
        "packages/build-tool/package.json",
        r#"{
  "name": "@fixture/build-tool",
  "version": "1.0.0",
  "private": true
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "@fixture/runtime": "workspace:*"
  }
}"#,
    );

    let output = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .arg("install")
        .arg("--no-recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("install a member with a consumed workspace package");

    assert_install_succeeded(
        &output,
        "consumed workspace package devDependencies must not become transitives",
    );
    assert!(
        project
            .path()
            .join("packages/app/node_modules/@fixture/runtime")
            .exists(),
        "the direct workspace runtime dependency should be linked",
    );
    assert!(
        !project
            .path()
            .join("packages/app/node_modules/@fixture/build-tool")
            .exists(),
        "the consumed workspace package devDependency must not be linked",
    );
}

#[test]
fn repeated_recursive_install_fast_exits_members_with_a_shared_workspace_root() {
    let project = TempProject::empty(
        r#"{
  "name": "shared-workspace-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    for member in ["first", "second"] {
        project.write_file(
            &format!("packages/{member}/package.json"),
            &format!(
                r#"{{
  "name": "@fixture/{member}",
  "version": "1.0.0",
  "private": true,
  "dependencies": {{
    "shared-workspace-root": "workspace:*"
  }}
}}"#,
            ),
        );
    }

    let first = lpm(&project)
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run initial recursive install with a shared workspace root");
    assert_install_succeeded(&first, "initial recursive install should succeed");
    let first_stderr = String::from_utf8_lossy(&first.stderr);
    assert!(
        !first_stderr.contains("incomplete or stale link entry"),
        "initial recursive install should keep the shared workspace-root snapshot stable: \
         {first_stderr}",
    );

    let second = lpm(&project)
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("rerun recursive install with a shared workspace root");
    assert_install_succeeded(&second, "repeated recursive install should succeed");

    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        !stderr.contains("incomplete or stale link entry"),
        "repeated recursive install should reuse the shared workspace-root link entry: {stderr}",
    );
    assert!(
        !stderr.contains("Using lockfile")
            && !stderr.contains("link/directory dep resolves to a path outside the project tree"),
        "repeated recursive install should finish before member resolution and linking: {stderr}",
    );
}

#[test]
fn recursive_short_flag_before_install_installs_the_workspace() {
    let project = workspace_project();
    let output = lpm(&project)
        .arg("-r")
        .arg("install")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive workspace install through the short flag");

    assert_install_succeeded(&output, "`lpm -r install` should succeed");
    for target in ["", "packages/core", "packages/web", "packages/unrelated"] {
        assert_target_installed(&project, target);
    }
}

#[test]
fn install_recursive_from_member_widens_to_the_owning_workspace() {
    let project = workspace_project();
    let output = lpm(&project)
        .current_dir(project.path().join("packages/web"))
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run explicit recursive install from a workspace member");

    assert_install_succeeded(
        &output,
        "explicit recursion from a member should install the owning workspace",
    );
    for target in ["", "packages/core", "packages/web", "packages/unrelated"] {
        assert_target_installed(&project, target);
    }
}

#[test]
fn install_recursive_filter_includes_workspace_dependency_closure() {
    let project = workspace_project();
    let output = lpm(&project)
        .arg("install")
        .arg("--recursive")
        .args(["--filter", "@fixture/web"])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run filtered recursive workspace install");

    assert_install_succeeded(
        &output,
        "filtered recursion should install the selected member and its dependencies",
    );
    assert_target_installed(&project, "packages/core");
    assert_target_installed(&project, "packages/web");
    assert_target_not_installed(&project, "");
    assert_target_not_installed(&project, "packages/unrelated");
}

#[test]
fn filtered_recursive_install_migrates_unselected_member_lockfiles_into_the_root_union() {
    let project = workspace_project();
    let mut legacy = lpm_lockfile::Lockfile::new();
    legacy
        .importers
        .insert(".".to_string(), lpm_lockfile::ImporterSnapshot::default());
    legacy
        .write_to_file(&project.path().join("packages/unrelated/lpm.lock"))
        .expect("seed an old member-local lockfile");
    assert!(project.path().join("packages/unrelated/lpm.lock").is_file());

    let output = lpm(&project)
        .arg("install")
        .arg("--recursive")
        .args(["--filter", "@fixture/web"])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run filtered recursive migration");
    assert_install_succeeded(&output, "filtered recursive migration should succeed");

    let lockfile = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock"))
        .expect("read migrated root lockfile");
    assert_eq!(
        lockfile
            .importers
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["packages/core", "packages/unrelated", "packages/web"],
    );
    for member in ["core", "unrelated", "web"] {
        assert!(
            !project
                .path()
                .join(format!("packages/{member}/lpm.lock"))
                .exists(),
            "{member} member lockfile should be removed after migration",
        );
    }
}

#[tokio::test]
async fn recursive_install_reads_and_commits_workspace_lockfile_under_one_transaction_lock() {
    let project = workspace_project();
    let legacy_path = project.path().join("packages/unrelated/lpm.lock");
    let mut legacy = lpm_lockfile::Lockfile::new();
    legacy
        .root_aliases
        .insert("transaction-marker".to_string(), "before-lock".to_string());
    legacy
        .write_to_file(&legacy_path)
        .expect("seed the member lockfile before lock contention");

    let transaction_lock =
        lpm_common::acquire_exclusive_lock(lpm_common::project_install_lock(project.path()))
            .expect("hold the workspace install transaction lock");
    let mut command = lpm_spawnable(&project);
    command
        .arg("install")
        .arg("--recursive")
        .args(["--filter", "@fixture/web"])
        .args(INSTALL_FLAGS);
    let mut child = command.spawn().expect("spawn contending recursive install");

    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(
        child
            .try_wait()
            .expect("inspect contending install")
            .is_none(),
        "recursive install must wait while another transaction owns the workspace lock",
    );

    legacy
        .root_aliases
        .insert("transaction-marker".to_string(), "after-lock".to_string());
    legacy
        .write_to_file(&legacy_path)
        .expect("update the member lockfile while the install waits");
    drop(transaction_lock);

    let output = child
        .wait_with_output()
        .expect("finish contending recursive install");
    assert_install_succeeded(
        &output,
        "recursive install should continue after the transaction lock is released",
    );

    let lockfile = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock"))
        .expect("read committed root lockfile");
    let unrelated = lockfile
        .project_importer("packages/unrelated")
        .expect("project the migrated unrelated importer");
    assert_eq!(
        unrelated
            .root_aliases
            .get("transaction-marker")
            .map(String::as_str),
        Some("after-lock"),
        "the transaction must preload the latest member projection after acquiring the lock",
    );
}

#[tokio::test]
async fn recursive_install_selects_members_after_acquiring_workspace_transaction_lock() {
    let project = workspace_project();
    let transaction_lock =
        lpm_common::acquire_exclusive_lock(lpm_common::project_install_lock(project.path()))
            .expect("hold the workspace install transaction lock");
    let mut command = lpm_spawnable(&project);
    command
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS);
    let mut child = command.spawn().expect("spawn contending recursive install");

    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert!(
        child
            .try_wait()
            .expect("inspect contending install")
            .is_none(),
        "recursive install must wait while another transaction owns the workspace lock",
    );

    project.write_file(
        "packages/added-while-waiting/package.json",
        r#"{
  "name": "@fixture/added-while-waiting",
  "version": "1.0.0",
  "private": true
}"#,
    );
    drop(transaction_lock);

    let output = child
        .wait_with_output()
        .expect("finish contending recursive install");
    assert_install_succeeded(
        &output,
        "recursive install should continue after the transaction lock is released",
    );
    assert_target_installed(&project, "packages/added-while-waiting");
}

#[tokio::test]
async fn member_install_migrates_members_discovered_after_acquiring_workspace_transaction_lock() {
    let project = workspace_project();
    let transaction_lock =
        lpm_common::acquire_exclusive_lock(lpm_common::project_install_lock(project.path()))
            .expect("hold the workspace install transaction lock");
    let mut command = lpm_spawnable(&project);
    command
        .current_dir(project.path().join("packages/web"))
        .arg("install")
        .args(INSTALL_FLAGS);
    let mut child = command.spawn().expect("spawn contending member install");

    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert!(
        child
            .try_wait()
            .expect("inspect contending member install")
            .is_none(),
        "member install must wait while another transaction owns the workspace lock",
    );

    project.write_file(
        "packages/added-while-waiting/package.json",
        r#"{
  "name": "@fixture/added-while-waiting",
  "version": "1.0.0",
  "private": true
}"#,
    );
    let legacy_path = project.path().join("packages/added-while-waiting/lpm.lock");
    let mut legacy = lpm_lockfile::Lockfile::new();
    legacy.root_aliases.insert(
        "transaction-marker".to_string(),
        "discovered-after-lock".to_string(),
    );
    legacy
        .write_to_file(&legacy_path)
        .expect("seed the newly discovered member lockfile");
    drop(transaction_lock);

    let output = child
        .wait_with_output()
        .expect("finish contending member install");
    assert_install_succeeded(
        &output,
        "member install should continue after the transaction lock is released",
    );
    let lockfile = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock"))
        .expect("read committed root lockfile");
    let added = lockfile
        .project_importer("packages/added-while-waiting")
        .expect("project the newly discovered member");
    assert_eq!(
        added
            .root_aliases
            .get("transaction-marker")
            .map(String::as_str),
        Some("discovered-after-lock"),
        "the transaction must inventory legacy member lockfiles after acquiring the lock",
    );
    assert!(
        !legacy_path.exists(),
        "the migrated member lockfile should be removed after the root union commits",
    );
}

#[tokio::test]
async fn workspace_mutation_migrates_members_discovered_after_acquiring_transaction_lock() {
    let project = workspace_project();
    let seed = lpm(&project)
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("seed the workspace root lockfile");
    assert_install_succeeded(&seed, "workspace seed install should succeed");

    let transaction_lock =
        lpm_common::acquire_exclusive_lock(lpm_common::project_install_lock(project.path()))
            .expect("hold the workspace install transaction lock");
    let mut command = lpm_spawnable(&project);
    command
        .current_dir(project.path().join("packages/web"))
        .args(["uninstall", "@fixture/core"]);
    let mut child = command
        .spawn()
        .expect("spawn contending workspace mutation");

    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert!(
        child
            .try_wait()
            .expect("inspect contending workspace mutation")
            .is_none(),
        "workspace mutation must wait while another transaction owns the workspace lock",
    );

    project.write_file(
        "packages/added-during-mutation/package.json",
        r#"{
  "name": "@fixture/added-during-mutation",
  "version": "1.0.0",
  "private": true
}"#,
    );
    let legacy_path = project
        .path()
        .join("packages/added-during-mutation/lpm.lock");
    let mut legacy = lpm_lockfile::Lockfile::new();
    legacy.root_aliases.insert(
        "transaction-marker".to_string(),
        "mutation-discovered-after-lock".to_string(),
    );
    legacy
        .write_to_file(&legacy_path)
        .expect("seed the member lockfile added during mutation");
    drop(transaction_lock);

    let output = child
        .wait_with_output()
        .expect("finish contending workspace mutation");
    assert_install_succeeded(
        &output,
        "workspace mutation should continue after the transaction lock is released",
    );
    let lockfile = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock"))
        .expect("read committed root lockfile");
    let added = lockfile
        .project_importer("packages/added-during-mutation")
        .expect("project the member added during mutation");
    assert_eq!(
        added
            .root_aliases
            .get("transaction-marker")
            .map(String::as_str),
        Some("mutation-discovered-after-lock"),
        "the mutation transaction must inventory legacy lockfiles after acquiring the lock",
    );
    assert!(
        !legacy_path.exists(),
        "the migrated member lockfile should be removed after the mutation commits",
    );
}

#[tokio::test]
async fn workspace_mutation_aborts_when_its_target_is_removed_while_waiting_for_the_lock() {
    let project = workspace_project();
    let seed = lpm(&project)
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("seed the workspace root lockfile");
    assert_install_succeeded(&seed, "workspace seed install should succeed");
    let lockfile_before = project.read_file("lpm.lock");
    let web_manifest_before = project.read_file("packages/web/package.json");

    let transaction_lock =
        lpm_common::acquire_exclusive_lock(lpm_common::project_install_lock(project.path()))
            .expect("hold the workspace install transaction lock");
    let mut command = lpm_spawnable(&project);
    command
        .current_dir(project.path().join("packages/web"))
        .args(["uninstall", "@fixture/core"]);
    let mut child = command
        .spawn()
        .expect("spawn contending workspace mutation");

    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert!(
        child
            .try_wait()
            .expect("inspect contending workspace mutation")
            .is_none(),
        "workspace mutation must wait while another transaction owns the workspace lock",
    );
    project.write_file(
        "package.json",
        r#"{
  "name": "workspace-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/core", "packages/unrelated"]
}"#,
    );
    drop(transaction_lock);

    let output = child
        .wait_with_output()
        .expect("finish contending workspace mutation");
    assert!(
        !output.status.success(),
        "a removed workspace target must not commit\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(
        project.read_file("packages/web/package.json"),
        web_manifest_before,
        "the removed target manifest must remain unchanged",
    );
    assert_eq!(
        project.read_file("lpm.lock"),
        lockfile_before,
        "the rejected mutation must leave the root lockfile unchanged",
    );
}

#[test]
fn recursive_filter_prod_excludes_dev_only_workspace_dependencies() {
    let project = TempProject::empty(
        r#"{
  "name": "workspace-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"@fixture/core","version":"1.0.0","private":true}"#,
    );
    project.write_file(
        "packages/tooling/package.json",
        r#"{"name":"@fixture/tooling","version":"1.0.0","private":true}"#,
    );
    project.write_file(
        "packages/web/package.json",
        r#"{
  "name": "@fixture/web",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "@fixture/core": "workspace:*"
  },
  "devDependencies": {
    "@fixture/tooling": "workspace:*"
  }
}"#,
    );

    let output = lpm(&project)
        .arg("install")
        .args(["--filter-prod", "@fixture/web"])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run production-filtered recursive workspace install");

    assert_install_succeeded(
        &output,
        "production filtering should retain only production workspace dependencies",
    );
    assert_target_installed(&project, "packages/core");
    assert_target_installed(&project, "packages/web");
    assert_target_not_installed(&project, "");
    assert_target_not_installed(&project, "packages/tooling");
}

#[test]
fn bare_install_at_workspace_root_installs_root_and_every_member() {
    let project = workspace_project();
    let output = lpm(&project)
        .arg("install")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run default workspace-root install");

    assert_install_succeeded(&output, "workspace-root bare install should recurse");
    for target in ["", "packages/core", "packages/web", "packages/unrelated"] {
        assert_target_installed(&project, target);
    }
}

#[test]
fn no_recursive_at_workspace_root_installs_only_the_root() {
    let project = workspace_project();
    let output = lpm(&project)
        .arg("install")
        .arg("--no-recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run root-only workspace install");

    assert_install_succeeded(&output, "root-only workspace install should succeed");
    assert_target_installed(&project, "");
    for target in ["packages/core", "packages/web", "packages/unrelated"] {
        assert_target_not_installed(&project, target);
    }
}

#[test]
fn workspace_root_default_filter_includes_dependency_closure() {
    let project = workspace_project();
    let output = lpm(&project)
        .arg("install")
        .args(["--filter", "@fixture/web"])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run default filtered workspace install");

    assert_install_succeeded(
        &output,
        "workspace-root default filter should install the selected dependency closure",
    );
    assert_target_installed(&project, "packages/core");
    assert_target_installed(&project, "packages/web");
    assert_target_not_installed(&project, "");
    assert_target_not_installed(&project, "packages/unrelated");
}

#[test]
fn pnpm_workspace_root_bare_install_recurses_by_default() {
    let project = TempProject::empty(
        r#"{
  "name": "pnpm-workspace-root",
  "version": "1.0.0",
  "private": true
}"#,
    );
    project.write_file("pnpm-workspace.yaml", "packages:\n  - packages/*\n");
    project.write_file(
        "packages/core/package.json",
        r#"{
  "name": "@fixture/core",
  "version": "1.0.0",
  "private": true
}"#,
    );

    let output = lpm(&project)
        .arg("install")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run pnpm-workspace root install");

    assert_install_succeeded(&output, "pnpm-workspace root install should recurse");
    assert_target_installed(&project, "");
    assert_target_installed(&project, "packages/core");
}

#[test]
fn bare_install_inside_a_member_installs_it_and_the_members_it_links() {
    let project = workspace_project();
    let output = lpm(&project)
        .current_dir(project.path().join("packages/web"))
        .arg("install")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run member-local bare install");

    assert_install_succeeded(&output, "bare install inside a member should succeed");
    assert!(project.path().join("lpm.lock").is_file());
    assert!(!project.path().join("packages/web/lpm.lock").exists());
    assert_target_installed(&project, "packages/web");
    assert_target_installed(&project, "packages/core");
    assert_target_not_installed(&project, "");
    assert_target_not_installed(&project, "packages/unrelated");
}

#[test]
fn recursive_install_rejects_standalone_project() {
    let project = TempProject::empty(
        r#"{
  "name": "standalone",
  "version": "1.0.0",
  "private": true
}"#,
    );
    let output = lpm(&project)
        .args(["--json", "install", "--recursive"])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive install outside a workspace");

    assert_eq!(
        output.status.code(),
        Some(1),
        "standalone recursive install should fail\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid JSON error envelope");
    assert_eq!(envelope["error_code"], "workspace", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("requires a workspace")),
        "error should explain the workspace requirement: {envelope}",
    );
}

#[test]
fn install_of_a_package_at_the_workspace_root_without_a_target_is_ambiguous() {
    let project = workspace_project();
    let output = lpm(&project)
        .args(["--json", "install", "left-pad"])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run targetless install at the workspace root");

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid JSON error envelope");
    assert_eq!(envelope["error_code"], "ambiguous", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.starts_with("ambiguous name: workspace root: ")),
        "the error must carry the ambiguous label once: {envelope}"
    );
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("`-w`") && error.contains("`--filter <member>`")),
        "the error must name both ways to pick a target: {envelope}"
    );
    assert!(!project.path().join("lpm.lock").exists());
}

#[test]
fn install_rejects_workspace_root_with_a_filter_as_a_usage_error() {
    let project = workspace_project();
    let output = lpm(&project)
        .args([
            "--json",
            "install",
            "left-pad",
            "-w",
            "--filter",
            "@fixture/web",
        ])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install with -w and --filter");

    assert_eq!(output.status.code(), Some(2));
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid JSON error envelope");
    assert_eq!(envelope["error_code"], "usage", "{envelope}");
    assert_eq!(envelope["kind"], "argument_conflict", "{envelope}");
}

#[test]
fn recursive_install_json_emits_one_workspace_envelope() {
    let project = workspace_project();
    let output = lpm(&project)
        .arg("--json")
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive workspace install with JSON output");

    assert_install_succeeded(&output, "recursive JSON install should succeed");
    let mut envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdout should contain one JSON value");
    assert_eq!(envelope["success"], true);
    assert_eq!(envelope["recursive"], true);
    assert_eq!(envelope["summary"]["total"], 4);
    assert_eq!(
        envelope["targets"]
            .as_array()
            .expect("targets should be an array")
            .len(),
        4,
    );

    envelope["workspace_root"] = serde_json::json!("<workspace>");
    envelope["duration_ms"] = serde_json::json!("<duration>");
    let canonical_workspace = plain_path(
        &std::fs::canonicalize(project.path()).expect("temporary workspace should canonicalize"),
    );
    for target in envelope["targets"]
        .as_array_mut()
        .expect("targets should be an array")
    {
        let path = target["path"]
            .as_str()
            .expect("target path should be a string");
        let normalized = path
            .replacen(&canonical_workspace, "<workspace>", 1)
            .replace('\\', "/");
        target["path"] = serde_json::json!(normalized);
        target["duration_ms"] = serde_json::json!("<duration>");
    }

    insta::assert_json_snapshot!("recursive_install_workspace_envelope", envelope);
}

#[test]
fn repeated_recursive_json_install_reports_up_to_date_targets() {
    let project = workspace_project();
    let seed = lpm(&project)
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("seed recursive workspace install");
    assert_install_succeeded(&seed, "seed recursive install should succeed");

    let output = lpm(&project)
        .arg("--json")
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("rerun recursive workspace install with JSON output");
    assert_install_succeeded(&output, "repeated recursive JSON install should succeed");

    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdout should contain one JSON value");
    assert_eq!(envelope["success"], true);
    assert_eq!(
        envelope["up_to_date"], true,
        "aggregate up_to_date should be true when every target fast-exits: {envelope}",
    );
    for target in envelope["targets"]
        .as_array()
        .expect("targets should be an array")
    {
        assert_eq!(
            target["up_to_date"], true,
            "every target should fast-exit on rerun: {target}",
        );
    }
}

#[test]
fn recursive_json_install_with_timing_reports_per_target_and_aggregate_phases() {
    let project = workspace_project();
    let output = lpm(&project)
        .arg("--json")
        .arg("install")
        .arg("--recursive")
        .arg("--timing")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive workspace install with timing telemetry");
    assert_install_succeeded(
        &output,
        "recursive JSON install with --timing should succeed",
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdout should contain one JSON value");
    let aggregate = envelope["timing"]
        .as_object()
        .expect("aggregate timing should be present with --timing");
    for phase in ["resolve_ms", "fetch_ms", "link_ms", "total_ms"] {
        assert!(
            aggregate.get(phase).is_some_and(serde_json::Value::is_u64),
            "aggregate timing should report {phase}: {envelope}",
        );
    }
    let targets = envelope["targets"]
        .as_array()
        .expect("targets should be an array");
    assert!(
        targets
            .iter()
            .any(|target| target["timing"].as_object().is_some()),
        "per-target timing should be embedded with --timing: {envelope}",
    );
}

#[test]
fn recursive_install_respects_workspace_concurrency_flag() {
    let project = workspace_project();
    let output = lpm(&project)
        .arg("install")
        .arg("--recursive")
        .arg("--workspace-concurrency")
        .arg("1")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive workspace install with a concurrency cap");
    assert_install_succeeded(&output, "recursive install with --workspace-concurrency 1");
    for target in ["", "packages/core", "packages/web", "packages/unrelated"] {
        assert_target_installed(&project, target);
    }

    let rejected = lpm(&project)
        .arg("install")
        .arg("--recursive")
        .arg("--workspace-concurrency")
        .arg("0")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive workspace install with an invalid concurrency");
    assert!(
        !rejected.status.success(),
        "--workspace-concurrency 0 should be rejected at the CLI layer",
    );
}

#[test]
fn recursive_install_runs_lifecycle_scripts_in_dependency_order() {
    let project = TempProject::empty(
        r#"{
  "name": "lifecycle-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "scripts": {
    "preinstall": "node record.js root"
  }
}"#,
    );
    project.write_file(
        "record.js",
        "require('fs').appendFileSync(process.argv[3] || 'lifecycle-order.txt', `${process.argv[2]}\\n`);\n",
    );
    project.write_file(
        "packages/core/package.json",
        r#"{
  "name": "@fixture/core",
  "version": "1.0.0",
  "private": true,
  "scripts": {
    "preinstall": "node ../../record.js core ../../lifecycle-order.txt"
  }
}"#,
    );
    project.write_file(
        "packages/web/package.json",
        r#"{
  "name": "@fixture/web",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "@fixture/core": "workspace:*"
  },
  "scripts": {
    "preinstall": "node ../../record.js web ../../lifecycle-order.txt"
  }
}"#,
    );

    let output = lpm(&project)
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive workspace install with root lifecycle scripts");

    assert_install_succeeded(
        &output,
        "recursive install should run every selected root lifecycle",
    );
    assert_eq!(
        project.read_file("lifecycle-order.txt"),
        "core\nweb\nroot\n",
        "workspace lifecycle scripts should run dependencies before dependents and root",
    );
}

#[test]
fn recursive_install_stops_before_root_after_member_lifecycle_failure() {
    let project = TempProject::empty(
        r#"{
  "name": "failing-lifecycle-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "scripts": {
    "preinstall": "node record.js root"
  }
}"#,
    );
    project.write_file(
        "record.js",
        "require('fs').appendFileSync(process.argv[3] || 'lifecycle-order.txt', `${process.argv[2]}\\n`);\n",
    );
    project.write_file(
        "packages/core/package.json",
        r#"{
  "name": "@fixture/core",
  "version": "1.0.0",
  "private": true,
  "scripts": {
    "preinstall": "node ../../record.js core ../../lifecycle-order.txt"
  }
}"#,
    );
    project.write_file(
        "packages/web/package.json",
        r#"{
  "name": "@fixture/web",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "@fixture/core": "workspace:*"
  },
  "scripts": {
    "preinstall": "node ../../record.js web ../../lifecycle-order.txt && node -e \"process.exit(23)\""
  }
}"#,
    );

    let output = lpm(&project)
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive workspace install with a failing member lifecycle");

    assert!(
        !output.status.success(),
        "member lifecycle failure should fail the recursive command\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(
        project.read_file("lifecycle-order.txt"),
        "core\nweb\n",
        "recursive install should stop before running the workspace root lifecycle",
    );
}

#[test]
fn recursive_install_preserves_member_trust_approval_gates() {
    let project = TempProject::empty(
        r#"{
  "name": "member-trust-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/trusted/package.json",
        r#"{
  "name": "@fixture/trusted",
  "version": "1.0.0",
  "private": true,
  "lpm": {
    "trustedDependencies": ["esbuild"]
  }
}"#,
    );

    let output = lpm(&project)
        .arg("install")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive install with unapproved member trust");

    assert!(
        !output.status.success(),
        "recursive install must not bypass member trust approval\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Security approval required") && stderr.contains("trust-bulk-approve"),
        "member trust failure should retain the approval guidance: {stderr}",
    );
    assert_target_not_installed(&project, "");
    assert_target_not_installed(&project, "packages/trusted");
}

// ─── Recursive workspace importer isolation ─────────────────────

use support::lpm_with_registry;
use support::mock_registry::{
    MockRegistry, PackumentRanges, compute_integrity, make_tarball, make_tarball_from_pkg_json,
    make_tarball_with_files,
};
use wiremock::{Mock, ResponseTemplate, matchers};

async fn mount_registry_packages(mock: &MockRegistry, packages: &[(&str, &str)]) {
    let batch = mount_registry_package_routes(mock, packages).await;
    mock.with_batch_metadata(batch).await;
}

async fn mount_registry_package_routes(
    mock: &MockRegistry,
    packages: &[(&str, &str)],
) -> Vec<serde_json::Value> {
    let mut batch = Vec::with_capacity(packages.len());
    for (name, version) in packages {
        let tarball = make_tarball(name, version);
        mock.with_package(name, version, &tarball).await;
        let integrity = compute_integrity(&tarball);
        batch.push(serde_json::json!({
            "name": name,
            "dist-tags": { "latest": version },
            "versions": {
                *version: {
                    "name": name,
                    "version": version,
                    "dist": {
                        "tarball": format!("{}/tarballs/{name}/-/{name}-{version}.tgz", mock.url()),
                        "integrity": integrity,
                    },
                    "dependencies": {}
                }
            },
            "time": { *version: "2025-01-01T00:00:00.000Z" }
        }));
    }
    batch
}

async fn mount_importer_context_packages(mock: &MockRegistry) {
    let parent_manifest = serde_json::json!({
        "name": "context-parent",
        "version": "1.0.0",
        "dependencies": {
            "context-child": "^1.0.0"
        }
    });
    let parent_tarball = make_tarball_from_pkg_json(parent_manifest, &[]);
    let child_v1_tarball = make_tarball("context-child", "1.0.0");
    let child_v11_tarball = make_tarball("context-child", "1.1.0");
    let parent_metadata = serde_json::json!({
        "name": "context-parent",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "context-parent",
                "version": "1.0.0",
                "dependencies": {
                    "context-child": "^1.0.0"
                },
                "dist": {
                    "tarball": mock.tarball_url("context-parent", "1.0.0"),
                    "integrity": compute_integrity(&parent_tarball)
                }
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    let child_metadata = serde_json::json!({
        "name": "context-child",
        "dist-tags": { "latest": "1.1.0" },
        "modified": "2099-01-01T00:00:00.000Z",
        "versions": {
            "1.0.0": {
                "name": "context-child",
                "version": "1.0.0",
                "dependencies": {},
                "dist": {
                    "tarball": mock.tarball_url("context-child", "1.0.0"),
                    "integrity": compute_integrity(&child_v1_tarball)
                }
            },
            "1.1.0": {
                "name": "context-child",
                "version": "1.1.0",
                "dependencies": {},
                "dist": {
                    "tarball": mock.tarball_url("context-child", "1.1.0"),
                    "integrity": compute_integrity(&child_v11_tarball)
                }
            }
        },
        "time": {
            "1.0.0": "2025-01-01T00:00:00.000Z",
            "1.1.0": "2099-01-01T00:00:00.000Z"
        }
    });

    mock.with_package_metadata_and_tarballs(
        "context-parent",
        parent_metadata.clone(),
        &[("1.0.0", parent_tarball)],
    )
    .await;
    mock.with_package_metadata_and_tarballs(
        "context-child",
        child_metadata.clone(),
        &[("1.0.0", child_v1_tarball), ("1.1.0", child_v11_tarball)],
    )
    .await;
    mock.with_batch_metadata(vec![parent_metadata, child_metadata])
        .await;
}

fn peer_sensitive_workspace_project() -> TempProject {
    let project = TempProject::empty(
        r#"{
  "name": "peer-sensitive-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/with-runtime/package.json",
        r#"{
  "name": "@fixture/with-runtime",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "peer-plugin": "1.0.0",
    "peer-runtime": "1.0.0"
  }
}"#,
    );
    project.write_file(
        "packages/without-runtime/package.json",
        r#"{
  "name": "@fixture/without-runtime",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "peer-plugin": "1.0.0"
  }
}"#,
    );
    project
}

fn peer_sensitive_standalone_project(with_runtime: bool) -> TempProject {
    TempProject::empty(if with_runtime {
        r#"{
  "name": "peer-sensitive-standalone-with-runtime",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "peer-plugin": "1.0.0",
    "peer-runtime": "1.0.0"
  }
}"#
    } else {
        r#"{
  "name": "peer-sensitive-standalone-without-runtime",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "peer-plugin": "1.0.0"
  }
}"#
    })
}

async fn mount_peer_sensitive_workspace_packages(mock: &MockRegistry) {
    let plugin_manifest = serde_json::json!({
        "name": "peer-plugin",
        "version": "1.0.0",
        "peerDependencies": {
            "peer-runtime": "*"
        }
    });
    let plugin_tarball = make_tarball_from_pkg_json(plugin_manifest.clone(), &[]);
    let plugin_metadata = serde_json::json!({
        "name": "peer-plugin",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "peer-plugin",
                "version": "1.0.0",
                "peerDependencies": {
                    "peer-runtime": "*"
                },
                "dist": {
                    "tarball": mock.tarball_url("peer-plugin", "1.0.0"),
                    "integrity": compute_integrity(&plugin_tarball)
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });

    let runtime_v1_tarball = make_tarball("peer-runtime", "1.0.0");
    let runtime_v2_tarball = make_tarball("peer-runtime", "2.0.0");
    let runtime_metadata = serde_json::json!({
        "name": "peer-runtime",
        "dist-tags": { "latest": "2.0.0" },
        "versions": {
            "1.0.0": {
                "name": "peer-runtime",
                "version": "1.0.0",
                "dist": {
                    "tarball": mock.tarball_url("peer-runtime", "1.0.0"),
                    "integrity": compute_integrity(&runtime_v1_tarball)
                },
                "dependencies": {}
            },
            "2.0.0": {
                "name": "peer-runtime",
                "version": "2.0.0",
                "dist": {
                    "tarball": mock.tarball_url("peer-runtime", "2.0.0"),
                    "integrity": compute_integrity(&runtime_v2_tarball)
                },
                "dependencies": {}
            }
        },
        "time": {
            "1.0.0": "2025-01-01T00:00:00.000Z",
            "2.0.0": "2025-01-01T00:00:00.000Z"
        }
    });

    mock.with_package_metadata_and_tarballs(
        "peer-plugin",
        plugin_metadata.clone(),
        &[("1.0.0", plugin_tarball)],
    )
    .await;
    mock.with_package_metadata_and_tarballs(
        "peer-runtime",
        runtime_metadata.clone(),
        &[("1.0.0", runtime_v1_tarball), ("2.0.0", runtime_v2_tarball)],
    )
    .await;
    mock.with_batch_metadata(vec![plugin_metadata, runtime_metadata])
        .await;
}

fn member_package_graph(project: &TempProject, member: &str) -> Vec<(String, String, Vec<String>)> {
    let root_path = project.path().join("lpm.lock");
    let root_lockfile = lpm_lockfile::Lockfile::read_fast(&root_path)
        .unwrap_or_else(|error| panic!("read {}: {error}", root_path.display()));
    let lockfile = if root_lockfile.metadata.lockfile_version
        >= lpm_lockfile::LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS
    {
        root_lockfile
            .project_importer(if member.is_empty() { "." } else { member })
            .unwrap_or_else(|error| panic!("project importer {member:?}: {error}"))
    } else if member.is_empty() {
        root_lockfile
    } else {
        lpm_lockfile::Lockfile::read_fast(&project.path().join(member).join("lpm.lock"))
            .unwrap_or_else(|error| panic!("read {member}/lpm.lock: {error}"))
    };
    lockfile
        .packages
        .into_iter()
        .map(|package| (package.name, package.version, package.peers))
        .collect()
}

fn member_package_version(project: &TempProject, member: &str, name: &str) -> String {
    member_package_graph(project, member)
        .into_iter()
        .find_map(|(package, version, _)| (package == name).then_some(version))
        .unwrap_or_else(|| panic!("{member}/lpm.lock should contain {name}"))
}

#[tokio::test]
async fn parallel_recursive_installs_reuse_the_workspace_peer_version_on_every_attempt() {
    let mock = MockRegistry::start().await;
    mount_peer_sensitive_workspace_packages(&mock).await;

    let standalone_with_runtime = peer_sensitive_standalone_project(true);
    let with_runtime_output = lpm_with_registry(&standalone_with_runtime, &mock.url())
        .arg("install")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run standalone install with a direct peer runtime");
    assert_install_succeeded(
        &with_runtime_output,
        "standalone install with a direct peer runtime should succeed",
    );
    let standalone_without_runtime = peer_sensitive_standalone_project(false);
    let without_runtime_output = lpm_with_registry(&standalone_without_runtime, &mock.url())
        .arg("install")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run standalone install without a direct peer runtime");
    assert_install_succeeded(
        &without_runtime_output,
        "standalone install without a direct peer runtime should succeed",
    );
    let expected_with_runtime = member_package_graph(&standalone_with_runtime, "");
    assert_eq!(
        member_package_version(&standalone_without_runtime, "", "peer-runtime"),
        "2.0.0",
        "outside a workspace the missing peer is installed at its newest version",
    );

    let member_only = peer_sensitive_workspace_project();
    let member_only_output = lpm_with_registry(&member_only, &mock.url())
        .current_dir(member_only.path().join("packages/without-runtime"))
        .arg("install")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run the member's own install");
    assert_install_succeeded(
        &member_only_output,
        "the member's own install should succeed",
    );
    let expected_without_runtime = member_package_graph(&member_only, "packages/without-runtime");
    assert_eq!(
        member_package_version(&member_only, "packages/without-runtime", "peer-runtime"),
        "1.0.0",
        "the member's own install reuses the version the other member declares",
    );

    for attempt in 1..=3 {
        let recursive = peer_sensitive_workspace_project();
        let recursive_output = lpm_with_registry(&recursive, &mock.url())
            .arg("install")
            .arg("--recursive")
            .args(INSTALL_FLAGS)
            .output()
            .unwrap_or_else(|error| panic!("run recursive install attempt {attempt}: {error}"));
        assert_install_succeeded(
            &recursive_output,
            &format!("recursive install attempt {attempt} should succeed"),
        );

        assert_eq!(
            member_package_graph(&recursive, "packages/with-runtime"),
            expected_with_runtime,
            "attempt {attempt} changed the importer graph that declares peer-runtime directly",
        );
        assert_eq!(
            member_package_version(&recursive, "packages/without-runtime", "peer-runtime"),
            "1.0.0",
            "attempt {attempt}: the missing peer reuses the version the other member declares",
        );
        assert_eq!(
            member_package_graph(&recursive, "packages/without-runtime"),
            expected_without_runtime,
            "attempt {attempt}: the recursive graph differs from the member's own install",
        );
    }
}

/// `split-low` and `split-high` peer on `split-runtime` at `<1.8.0` and
/// `>=1.5.0`; another member declares `split-runtime@1.0.0`. The
/// workspace-wide resolution binds each to a version of its own, and the
/// member with both needs `1.7.0`, which takes an expansion pass.
async fn mount_split_peer_workspace_packages(mock: &MockRegistry) {
    let runtime = mock
        .mount_package_manifest_routes(
            "split-runtime",
            "1.9.0",
            &[
                (
                    "1.0.0",
                    serde_json::json!({}),
                    Some(make_tarball("split-runtime", "1.0.0")),
                ),
                (
                    "1.7.0",
                    serde_json::json!({}),
                    Some(make_tarball("split-runtime", "1.7.0")),
                ),
                (
                    "1.9.0",
                    serde_json::json!({}),
                    Some(make_tarball("split-runtime", "1.9.0")),
                ),
            ],
        )
        .await;
    mock.with_batch_metadata(vec![runtime]).await;
    for (name, range) in [("split-low", "<1.8.0"), ("split-high", ">=1.5.0")] {
        mock.with_manifest_package(
            serde_json::json!({
                "name": name,
                "version": "1.0.0",
                "peerDependencies": { "split-runtime": range }
            }),
            &[],
        )
        .await;
    }
}

fn split_peer_workspace_project() -> TempProject {
    let project = TempProject::empty(
        r#"{
  "name": "split-peer-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/pinned/package.json",
        r#"{
  "name": "@fixture/pinned",
  "version": "1.0.0",
  "private": true,
  "dependencies": { "split-runtime": "1.0.0" }
}"#,
    );
    project.write_file(
        "packages/split/package.json",
        r#"{
  "name": "@fixture/split",
  "version": "1.0.0",
  "private": true,
  "dependencies": { "split-low": "1.0.0", "split-high": "1.0.0" }
}"#,
    );
    project
}

#[tokio::test]
async fn recursive_json_timing_reports_workspace_union_expansion_and_fallback_counts() {
    let mock = MockRegistry::start().await;
    mount_split_peer_workspace_packages(&mock).await;
    let project = split_peer_workspace_project();

    let output = lpm_with_registry(&project, &mock.url())
        .arg("install")
        .arg("--recursive")
        .arg("--json")
        .arg("--timing")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive install with workspace union telemetry");
    assert_install_succeeded(
        &output,
        "recursive install with workspace union telemetry should succeed",
    );

    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("recursive install must emit JSON");
    insta::assert_json_snapshot!(
        "recursive_workspace_union_timing",
        report["timing"]["workspace_union"]
    );
    assert_eq!(
        member_package_version(&project, "packages/split", "split-runtime"),
        "1.7.0",
        "the expansion pass added the one version both peers accept",
    );
}

#[tokio::test]
async fn a_filtered_ci_cold_replay_does_not_wait_for_packages_only_unselected_members_use() {
    let mock = MockRegistry::start().await;
    let packages = [
        ("shared-one", "1.0.0"),
        ("web-only", "2.0.0"),
        ("slow-only", "1.0.0"),
    ];
    mount_registry_packages(&mock, &packages).await;
    let project = TempProject::empty(
        r#"{
  "name": "filtered-replay-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    let members: [(&str, &[&str]); 3] = [
        ("core", &["shared-one"]),
        ("web", &["shared-one", "web-only"]),
        ("api", &["slow-only"]),
    ];
    for (member, dependencies) in members {
        let dependencies = dependencies
            .iter()
            .map(|name| format!(r#""{name}": "*""#))
            .collect::<Vec<_>>()
            .join(", ");
        project.write_file(
            &format!("packages/{member}/package.json"),
            &format!(
                r#"{{"name": "@fixture/{member}", "version": "1.0.0", "private": true, "dependencies": {{ {dependencies} }}}}"#
            ),
        );
    }
    let first = lpm_with_registry(&project, &mock.url())
        .args(["install", "--recursive"])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run the first recursive install");
    assert_install_succeeded(&first, "the first recursive install");
    for (member, _) in members {
        let _ = std::fs::remove_dir_all(
            project
                .path()
                .join("packages")
                .join(member)
                .join("node_modules"),
        );
    }
    let _ = std::fs::remove_dir_all(project.path().join("node_modules"));
    std::fs::remove_dir_all(project.home().join(".lpm").join("store")).unwrap();
    let slow = std::time::Duration::from_secs(30);
    Mock::given(matchers::method("GET"))
        .and(matchers::path(MockRegistry::tarball_path(
            "slow-only",
            "1.0.0",
        )))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(make_tarball("slow-only", "1.0.0"))
                .set_delay(slow),
        )
        .with_priority(1)
        .mount(mock.server())
        .await;

    async fn requests_for(mock: &MockRegistry, path: &str) -> usize {
        mock.server()
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path() == path)
            .count()
    }
    let slow_tarball = MockRegistry::tarball_path("slow-only", "1.0.0");
    let before_replay = requests_for(&mock, &slow_tarball).await;
    let started = std::time::Instant::now();
    let replay = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--filter",
            "@fixture/core",
            "--filter",
            "@fixture/web",
            // The prefetch's stats are reported only for complete runs, so
            // asking for them must not make a filtered run wait either.
            "--json",
            "--timing",
        ])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run the filtered CI-cold replay");
    let elapsed = started.elapsed();

    assert_install_succeeded(&replay, "the filtered CI-cold replay");
    assert!(
        elapsed < slow / 2,
        "the replay of core and web waited {elapsed:?} for a tarball only api uses"
    );
    assert!(
        requests_for(&mock, &slow_tarball).await > before_replay,
        "the replay's prefetch must have started fetching the tarball only api uses"
    );
}

#[tokio::test]
async fn a_ci_cold_workspace_replay_reports_the_extractions_its_prefetch_did() {
    let mock = MockRegistry::start().await;
    let packages = [
        ("shared-one", "1.0.0"),
        ("shared-two", "1.2.0"),
        ("core-only", "3.0.0"),
        ("web-only", "2.0.0"),
        ("api-only", "1.1.0"),
    ];
    mount_registry_packages(&mock, &packages).await;
    let project = TempProject::empty(
        r#"{
  "name": "replay-prefetch-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    let members: [(&str, &[&str]); 3] = [
        ("core", &["shared-one", "core-only"]),
        ("web", &["shared-one", "shared-two", "web-only"]),
        ("api", &["shared-two", "api-only"]),
    ];
    for (member, dependencies) in members {
        let dependencies = dependencies
            .iter()
            .map(|name| format!(r#""{name}": "*""#))
            .collect::<Vec<_>>()
            .join(", ");
        project.write_file(
            &format!("packages/{member}/package.json"),
            &format!(
                r#"{{"name": "@fixture/{member}", "version": "1.0.0", "private": true, "dependencies": {{ {dependencies} }}}}"#
            ),
        );
    }
    let first = lpm_with_registry(&project, &mock.url())
        .args(["install", "--recursive"])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run the first recursive install");
    assert_install_succeeded(&first, "the first recursive install");
    // A CI-cold replay: the lockfile, but no store and no node_modules.
    for (member, _) in members {
        let _ = std::fs::remove_dir_all(
            project
                .path()
                .join("packages")
                .join(member)
                .join("node_modules"),
        );
    }
    let _ = std::fs::remove_dir_all(project.path().join("node_modules"));
    std::fs::remove_dir_all(project.home().join(".lpm").join("store")).unwrap();

    let replay = lpm_with_registry(&project, &mock.url())
        .args(["install", "--recursive", "--json", "--timing"])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run the CI-cold recursive replay");
    assert_install_succeeded(&replay, "the CI-cold recursive replay");

    let report: serde_json::Value =
        serde_json::from_slice(&replay.stdout).expect("the replay must emit JSON");
    let prefetch = &report["timing"]["workspace_replay_prefetch"];
    assert_eq!(prefetch["kind"], "workspace_replay_prefetch", "{report:#}");
    assert_eq!(prefetch["scope"], "recursive_command", "{prefetch:#}");
    assert_eq!(prefetch["completed_count"], 5, "{prefetch:#}");
    assert_eq!(
        prefetch["breakdown"]["task_count"], 5,
        "every extraction the prefetch did must show in its breakdown: {prefetch:#}"
    );
    assert!(
        prefetch["breakdown"]["extract"]["sum_ms"].is_u64(),
        "{prefetch:#}"
    );
}

#[tokio::test]
async fn recursive_install_writes_one_root_lockfile_with_importer_projections() {
    let mock = MockRegistry::start().await;
    mount_registry_packages(&mock, &[("shared-dep", "1.0.0"), ("web-only-dep", "2.0.0")]).await;

    let project = TempProject::empty(
        r#"{
  "name": "importer-scoped-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{
  "name": "@fixture/core",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "shared-dep": "^1.0.0"
  }
}"#,
    );
    project.write_file(
        "packages/web/package.json",
        r#"{
  "name": "@fixture/web",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "shared-dep": "^1.0.0",
    "web-only-dep": "^2.0.0"
  }
}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive install against the mock registry");
    assert_install_succeeded(&output, "recursive install should succeed");

    for member in ["packages/core", "packages/web"] {
        assert_target_installed(&project, member);
    }
    assert!(
        project
            .path()
            .join("packages/core/node_modules/shared-dep")
            .exists(),
        "core must link its shared dependency",
    );
    assert!(
        project
            .path()
            .join("packages/web/node_modules/web-only-dep")
            .exists(),
        "web must link its own dependency",
    );
    assert!(
        !project
            .path()
            .join("packages/core/node_modules/web-only-dep")
            .exists(),
        "core must not receive web's dependency from the shared resolution",
    );

    assert!(
        !project.path().join("packages/core/lpm.lock").exists(),
        "core must not write a member-local lockfile",
    );
    assert!(
        !project.path().join("packages/web/lpm.lock").exists(),
        "web must not write a member-local lockfile",
    );

    let root_lock_path = project.path().join("lpm.lock");
    let root_lock = lpm_lockfile::Lockfile::read_fast(&root_lock_path)
        .unwrap_or_else(|error| panic!("read root lpm.lock: {error}"));
    assert_eq!(
        root_lock
            .importers
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        [".", "packages/core", "packages/web"],
        "the root lockfile must contain every workspace importer in path order",
    );

    let core_lock = root_lock
        .project_importer("packages/core")
        .expect("project the core importer")
        .to_toml()
        .expect("serialize the core projection");
    assert!(
        core_lock.contains("shared-dep"),
        "core lockfile must record its direct dependency: {core_lock}",
    );
    assert!(
        !core_lock.contains("web-only-dep"),
        "core lockfile must not leak web's dependency from the shared resolution: {core_lock}",
    );
    let web_lock = root_lock
        .project_importer("packages/web")
        .expect("project the web importer")
        .to_toml()
        .expect("serialize the web projection");
    assert!(
        web_lock.contains("shared-dep") && web_lock.contains("web-only-dep"),
        "web lockfile must record both of its direct dependencies: {web_lock}",
    );
}

#[tokio::test]
async fn recursive_reinstall_from_a_custom_lpm_registry_finishes_with_current_members() {
    let mock = MockRegistry::start().await;
    mount_registry_packages(
        &mock,
        &[
            ("@lpm.dev/acme.root-dep", "1.0.0"),
            ("@lpm.dev/acme.member-dep", "1.0.0"),
        ],
    )
    .await;
    let project = TempProject::empty(
        r#"{
  "name": "custom-registry-reinstall",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "@lpm.dev/acme.root-dep": "^1.0.0" }
}"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{
  "name": "@fixture/core",
  "version": "1.0.0",
  "private": true,
  "dependencies": { "@lpm.dev/acme.member-dep": "^1.0.0" }
}"#,
    );
    let install = || {
        lpm_with_registry(&project, &mock.url())
            .arg("install")
            .arg("--recursive")
            .args(INSTALL_FLAGS)
            .timeout(std::time::Duration::from_secs(60))
            .output()
            .expect("run recursive install")
    };
    assert_install_succeeded(&install(), "initial recursive install should succeed");

    assert_install_succeeded(
        &install(),
        "a recursive reinstall must finish while its members are already current",
    );
    assert!(
        project
            .path()
            .join("node_modules/@lpm.dev/acme.root-dep")
            .exists()
    );
}

#[tokio::test]
async fn recursive_reinstall_of_a_patched_root_finishes_with_current_members() {
    let mock = MockRegistry::start().await;
    let root_tarball = make_tarball_with_files(
        "root-dep",
        "1.0.0",
        &[("patched.js", b"module.exports = 'original'\n")],
    );
    mock.with_package("root-dep", "1.0.0", &root_tarball).await;
    mock.with_package("member-dep", "1.0.0", &make_tarball("member-dep", "1.0.0"))
        .await;
    let project = TempProject::empty(&format!(
        r#"{{
  "name": "patched-root-reinstall",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": {{ "root-dep": "^1.0.0" }},
  "lpm": {{
    "patchedDependencies": {{
      "root-dep@1.0.0": {{
        "path": "patches/root-dep@1.0.0.patch",
        "originalIntegrity": "{}"
      }}
    }}
  }}
}}"#,
        compute_integrity(&root_tarball),
    ));
    project.write_file(
        "patches/root-dep@1.0.0.patch",
        "--- a/patched.js\n+++ b/patched.js\n@@ -1 +1 @@\n-module.exports = 'original'\n+module.exports = 'patched'\n",
    );
    project.write_file(
        "packages/core/package.json",
        r#"{
  "name": "@fixture/core",
  "version": "1.0.0",
  "private": true,
  "dependencies": { "member-dep": "^1.0.0" }
}"#,
    );
    let install = || {
        lpm_with_registry(&project, &mock.url())
            .arg("install")
            .arg("--recursive")
            .args(INSTALL_FLAGS)
            .timeout(std::time::Duration::from_secs(60))
            .output()
            .expect("run recursive install")
    };
    assert_install_succeeded(&install(), "initial recursive install should succeed");

    assert_install_succeeded(
        &install(),
        "a patched workspace must reinstall while its members are already current",
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("node_modules/root-dep/patched.js"))
            .expect("read the patched root dependency"),
        "module.exports = 'patched'\n",
    );
}

#[test]
fn recursive_install_prunes_the_projection_for_a_removed_workspace_member() {
    let project = workspace_project();
    let initial = lpm(&project)
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run the initial recursive install");
    assert_install_succeeded(&initial, "initial recursive install should succeed");

    std::fs::remove_dir_all(project.path().join("packages/unrelated"))
        .expect("remove the unrelated workspace member");
    let refresh = lpm(&project)
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("refresh the workspace after removing a member");
    assert_install_succeeded(
        &refresh,
        "recursive install should refresh the workspace after removing a member",
    );

    let lockfile = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock"))
        .expect("read refreshed root lockfile");
    assert!(
        !lockfile.importers.contains_key("packages/unrelated"),
        "the root lockfile must prune importers that are no longer workspace members",
    );
}

#[tokio::test]
async fn member_refresh_replaces_only_its_root_lockfile_projection() {
    let mock = MockRegistry::start().await;
    mount_registry_packages(
        &mock,
        &[
            ("core-dep", "1.0.0"),
            ("core-next", "2.0.0"),
            ("web-dep", "1.0.0"),
        ],
    )
    .await;
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"core","version":"1.0.0","dependencies":{"core-dep":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","dependencies":{"web-dep":"1.0.0"}}"#,
    );
    let seed = lpm_with_registry(&project, &mock.url())
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("seed workspace union lockfile");
    assert_install_succeeded(&seed, "workspace seed install should succeed");
    let before = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock")).unwrap();
    let web_before = before.project_importer("packages/web").unwrap();

    project.write_file(
        "packages/core/package.json",
        r#"{"name":"core","version":"1.0.0","dependencies":{"core-dep":"1.0.0","core-next":"2.0.0"}}"#,
    );
    let refresh = lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/core"))
        .arg("install")
        .args(INSTALL_FLAGS)
        .output()
        .expect("refresh one member projection");
    assert_install_succeeded(&refresh, "member refresh should succeed");

    let after = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock")).unwrap();
    assert_eq!(after.project_importer("packages/web").unwrap(), web_before);
    assert!(
        after
            .project_importer("packages/core")
            .unwrap()
            .packages
            .iter()
            .any(|package| package.name == "core-next"),
    );
    assert!(!project.path().join("packages/core/lpm.lock").exists());
}

#[tokio::test]
async fn cold_recursive_install_runs_one_union_resolution_for_compatible_importers() {
    let mock = MockRegistry::start().await;
    mount_registry_packages(&mock, &[("core-dep", "1.0.0"), ("web-dep", "1.0.0")]).await;
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"core","version":"1.0.0","dependencies":{"core-dep":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","dependencies":{"web-dep":"1.0.0"}}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("RUST_LOG", "lpm=debug")
        .arg("--verbose")
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run verbose cold workspace install");
    assert_install_succeeded(&output, "cold union workspace install should succeed");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr
            .matches("workspace union resolution completed")
            .count(),
        1,
        "compatible workspace importers should share exactly one resolver traversal: {stderr}",
    );
    assert!(
        stderr.contains("importers=2"),
        "the union traversal should project both non-empty importers: {stderr}",
    );
}

#[tokio::test]
async fn json_union_workspace_install_reports_the_member_dependency_the_registry_lacks() {
    let mock = MockRegistry::start().await;
    mount_registry_packages(&mock, &[("web-dep", "1.0.0")]).await;
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"core","version":"1.0.0","dependencies":{"missing-core-dep":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","dependencies":{"web-dep":"1.0.0"}}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--recursive"])
        .args(INSTALL_FLAGS)
        .timeout(std::time::Duration::from_secs(120))
        .output()
        .expect("run a cold union workspace install with a missing dependency");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stdout}\n{stderr}");
    let json: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("one JSON envelope: {error}\n{stdout}\n{stderr}"));
    assert_eq!(json["error_code"], "resolution_failed", "{json}");
    assert_eq!(json["error"]["package"], "missing-core-dep", "{json}");
    assert_eq!(json["error"]["dependency"], "missing-core-dep", "{json}");
    assert!(
        json["error"]["reason"]
            .as_str()
            .unwrap()
            .contains("was not found"),
        "{json}"
    );
    assert!(!project.path().join("lpm.lock").exists());
}

#[test]
fn a_members_invalid_jsr_spec_fails_only_its_own_install_and_is_named_without_url_secrets() {
    for (section, spec) in [
        (
            "dependencies",
            "jsr:https://lpm-test-user:lpm-test-secret@example.invalid/x?token=lpm-test-token",
        ),
        (
            "peerDependencies",
            "jsr:https://example.invalid/y?token=lpm-test-token",
        ),
    ] {
        let project =
            TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
        project.write_file(
            "packages/core/package.json",
            &serde_json::json!({
                "name": "core",
                "version": "1.0.0",
                section: {"x": spec}
            })
            .to_string(),
        );
        project.write_file(
            "packages/web/package.json",
            r#"{"name":"web","version":"1.0.0"}"#,
        );
        let install = |member: &str| {
            lpm_with_registry(&project, "http://127.0.0.1:1")
                .current_dir(project.path().join("packages").join(member))
                .args(["--json", "install"])
                .args(INSTALL_FLAGS)
                .output()
                .expect("install a member")
        };

        let web = install("web");
        assert!(
            web.status.success(),
            "{section}: a sibling's manifest is no part of web's install\n{}",
            String::from_utf8_lossy(&web.stderr)
        );
        let core = install("core");
        for output in [&web, &core] {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            for secret in ["lpm-test-secret@", "lpm-test-token"] {
                assert!(!stdout.contains(secret), "{secret} in stdout:\n{stdout}");
                assert!(!stderr.contains(secret), "{secret} in stderr:\n{stderr}");
            }
        }
        if section == "dependencies" {
            assert_eq!(core.status.code(), Some(1), "{section}");
            let json: serde_json::Value =
                serde_json::from_slice(&core.stdout).unwrap_or_else(|error| {
                    panic!(
                        "one JSON envelope: {error}\n{}",
                        String::from_utf8_lossy(&core.stdout)
                    )
                });
            assert!(
                json["error"]
                    .as_str()
                    .unwrap()
                    .contains("has invalid spec 'jsr:https://example.invalid/x'"),
                "{section}: {json}"
            );
        }
    }
}

#[tokio::test]
async fn json_workspace_install_whose_pool_reports_fail_installs_every_member_and_commits_lpm_lock()
{
    let core_dep = "@lpm.dev/alice.core-pool";
    let web_dep = "@lpm.dev/alice.web-pool";
    let mock = MockRegistry::start().await;
    mount_registry_packages(&mock, &[(core_dep, "1.0.0"), (web_dep, "1.0.0")]).await;
    mock.with_pool_install_report_status(std::sync::Arc::new(std::sync::atomic::AtomicU16::new(
        503,
    )))
    .await;
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/core/package.json",
        &format!(r#"{{"name":"core","version":"1.0.0","dependencies":{{"{core_dep}":"1.0.0"}}}}"#),
    );
    project.write_file(
        "packages/web/package.json",
        &format!(r#"{{"name":"web","version":"1.0.0","dependencies":{{"{web_dep}":"1.0.0"}}}}"#),
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "pool-workspace-fixture")
        .env("LPM_RETRY_BACKOFF_MS_OVERRIDE", "1")
        .args(["--json", "install", "--recursive"])
        .args(INSTALL_FLAGS)
        .timeout(std::time::Duration::from_secs(120))
        .output()
        .expect("run a workspace install whose Pool reports fail");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stdout}\n{stderr}");
    let json: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("one JSON envelope: {error}\n{stdout}\n{stderr}"));
    assert_eq!(json["error_code"], "pool_attribution_unconfirmed", "{json}");
    for (member, dependency) in [("core", core_dep), ("web", web_dep)] {
        assert!(
            project
                .path()
                .join("packages")
                .join(member)
                .join("node_modules")
                .join(dependency)
                .join("package.json")
                .is_file(),
            "{member} is installed: {stderr}"
        );
    }
    let lockfile = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock")).unwrap();
    for (member, dependency) in [("packages/core", core_dep), ("packages/web", web_dep)] {
        assert!(
            lockfile
                .project_importer(member)
                .unwrap()
                .find_package(dependency)
                .is_some(),
            "{member} is committed to lpm.lock"
        );
    }
}

#[tokio::test]
async fn json_union_workspace_install_reports_a_member_that_fails_before_submitting_and_completes()
{
    let mock = MockRegistry::start().await;
    mount_registry_packages(&mock, &[("web-dep", "1.0.0")]).await;
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"core","version":"1.0.0","dependencies":{"core-dep":"^^1.0.0"}}"#,
    );
    project.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","dependencies":{"web-dep":"1.0.0"}}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("RUST_LOG", "lpm=debug")
        .args(["--json", "install", "--recursive"])
        .args(INSTALL_FLAGS)
        .timeout(std::time::Duration::from_secs(120))
        .output()
        .expect("run a union workspace install whose member manifest is invalid");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("workspace_union_enabled=true"),
        "both importers join the union: {stderr}"
    );
    assert_eq!(output.status.code(), Some(1), "{stdout}\n{stderr}");
    let json: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("one JSON envelope: {error}\n{stdout}\n{stderr}"));
    assert_eq!(json["error_code"], "package_json", "{json}");
    assert!(
        json["error"]
            .as_str()
            .unwrap()
            .contains("dep 'core-dep' in package.json has an invalid version range"),
        "{json}"
    );
    assert!(!project.path().join("lpm.lock").exists());
}

#[derive(Clone, Copy)]
enum WorkspaceUnionFixtureMode {
    DefaultUnion,
    SharedCustomTlsUnion,
    DivergentMemberPolicyIndependent,
}

async fn assert_recursive_workspace_materialization_processes_shared_registry_rows_once(
    mode: WorkspaceUnionFixtureMode,
) {
    let mock = MockRegistry::start().await;
    mount_registry_packages(&mock, &[("shared-dep", "1.0.0")]).await;
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    for member in ["first", "second"] {
        let extra = if matches!(
            mode,
            WorkspaceUnionFixtureMode::DivergentMemberPolicyIndependent
        ) && member == "second"
        {
            r#","lpm":{"autoInstallPeers":false}"#
        } else {
            ""
        };
        project.write_file(
            &format!("packages/{member}/package.json"),
            &format!(
                r#"{{"name":"{member}","version":"1.0.0","dependencies":{{"shared-dep":"1.0.0"}}{extra}}}"#,
            ),
        );
    }
    if matches!(mode, WorkspaceUnionFixtureMode::SharedCustomTlsUnion) {
        std::fs::write(project.home().join(".npmrc"), "strict-ssl=false\n")
            .expect("write shared TLS-customized npmrc");
    }

    let seed = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("seed the workspace store and lockfile");
    assert_install_succeeded(&seed, "workspace seed install should succeed");
    let expected_lockfile = project.read_file("lpm.lock");

    for path in [
        project.path().join("node_modules"),
        project.path().join("packages/first/node_modules"),
        project.path().join("packages/second/node_modules"),
        project.path().join(".lpm"),
    ] {
        if path.exists() {
            std::fs::remove_dir_all(&path)
                .unwrap_or_else(|error| panic!("remove {}: {error}", path.display()));
        }
    }
    for path in [
        project.path().join("lpm.lock"),
        project.path().join("lpm.lockb"),
    ] {
        if path.exists() {
            std::fs::remove_file(&path)
                .unwrap_or_else(|error| panic!("remove {}: {error}", path.display()));
        }
    }

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        // Disable warm-link index hits so this test specifically exercises
        // cross-member union object prevalidation and link-dispatch deduplication
        // (with WarmLinkIndex enabled, fine-ctime volumes skip both entirely).
        .env("LPM_WARM_LINK_INDEX", "0")
        .env("LPM_TIMING_DETAIL", "1")
        .env("RUST_LOG", "lpm=debug")
        .arg("--verbose")
        .arg("install")
        .arg("--recursive")
        .arg("--json")
        .arg("--timing")
        .args(INSTALL_FLAGS)
        .output()
        .expect("rerun the union workspace against the warm store");
    assert_install_succeeded(&output, "warm union workspace install should succeed");

    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("recursive install must emit JSON");
    let targets = report["targets"]
        .as_array()
        .expect("recursive report must contain targets");
    let sum_fetch_count = |field: &str| {
        targets
            .iter()
            .filter_map(|target| target["timing"]["detail"]["fetch"]["counts"][field].as_u64())
            .sum::<u64>()
    };

    assert_eq!(
        sum_fetch_count("v2_reusable_candidate_count"),
        1,
        "the shared store object should be validated once per workspace: {report:#}",
    );
    assert_eq!(
        sum_fetch_count("link_dispatch_count"),
        1,
        "the shared graph key should be dispatched once per workspace: {report:#}",
    );
    assert_eq!(project.read_file("lpm.lock"), expected_lockfile);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let expect_union_resolution = !matches!(
        mode,
        WorkspaceUnionFixtureMode::DivergentMemberPolicyIndependent
    );
    assert_eq!(
        stderr.contains("workspace union resolution completed"),
        expect_union_resolution,
        "the fixture must exercise the intended resolver mode: {stderr}",
    );
}

#[tokio::test]
async fn recursive_workspace_materialization_processes_union_rows_once() {
    assert_recursive_workspace_materialization_processes_shared_registry_rows_once(
        WorkspaceUnionFixtureMode::DefaultUnion,
    )
    .await;
}

#[tokio::test]
async fn recursive_workspace_materialization_shares_union_for_identical_tls_config() {
    assert_recursive_workspace_materialization_processes_shared_registry_rows_once(
        WorkspaceUnionFixtureMode::SharedCustomTlsUnion,
    )
    .await;
}

#[tokio::test]
async fn recursive_workspace_materialization_processes_independent_rows_once() {
    assert_recursive_workspace_materialization_processes_shared_registry_rows_once(
        WorkspaceUnionFixtureMode::DivergentMemberPolicyIndependent,
    )
    .await;
}

#[tokio::test]
async fn failed_member_refresh_keeps_the_root_lockfile_byte_identical() {
    let mock = MockRegistry::start().await;
    mount_registry_packages(&mock, &[("seed-dep", "1.0.0")]).await;
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/member/package.json",
        r#"{"name":"member","version":"1.0.0","dependencies":{"seed-dep":"1.0.0"}}"#,
    );
    let seed = lpm_with_registry(&project, &mock.url())
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("seed workspace union lockfile");
    assert_install_succeeded(&seed, "workspace seed install should succeed");
    let before = project.read_file("lpm.lock");

    project.write_file(
        "packages/member/package.json",
        r#"{"name":"member","version":"1.0.0","dependencies":{"missing-dep":"1.0.0"}}"#,
    );
    let failed = lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/member"))
        .arg("install")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run failing member refresh");
    assert!(!failed.status.success());
    assert_eq!(project.read_file("lpm.lock"), before);
    assert!(!project.path().join("packages/member/lpm.lock").exists());
}

#[tokio::test]
async fn member_add_and_uninstall_update_the_same_root_lockfile_projection() {
    let mock = MockRegistry::start().await;
    mount_registry_packages(&mock, &[("added-dep", "1.0.0")]).await;
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/member/package.json",
        r#"{"name":"member","version":"1.0.0"}"#,
    );
    let seed = lpm_with_registry(&project, &mock.url())
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("seed workspace lockfile");
    assert_install_succeeded(&seed, "workspace seed install should succeed");

    let add = lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/member"))
        .arg("install")
        .arg("added-dep@1.0.0")
        .args(INSTALL_FLAGS)
        .output()
        .expect("add dependency to workspace member");
    assert_install_succeeded(&add, "member add should succeed");
    let added = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock")).unwrap();
    assert!(
        added
            .project_importer("packages/member")
            .unwrap()
            .packages
            .iter()
            .any(|package| package.name == "added-dep"),
    );

    let uninstall = lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/member"))
        .arg("uninstall")
        .arg("added-dep")
        .output()
        .expect("uninstall dependency from workspace member");
    assert_install_succeeded(&uninstall, "member uninstall should succeed");
    let removed = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock")).unwrap();
    assert!(
        removed
            .project_importer("packages/member")
            .unwrap()
            .packages
            .is_empty(),
    );
    assert!(!project.path().join("packages/member/lpm.lock").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn failed_filtered_uninstall_restores_all_manifests_and_the_root_lockfile() {
    use std::os::unix::fs::PermissionsExt;

    let mock = MockRegistry::start().await;
    mount_registry_packages(&mock, &[("shared-dep", "1.0.0")]).await;
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/member-a/package.json",
        r#"{"name":"member-a","version":"1.0.0","dependencies":{"shared-dep":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/member-b/package.json",
        r#"{"name":"member-b","version":"1.0.0","dependencies":{"shared-dep":"1.0.0"}}"#,
    );
    let seed = lpm_with_registry(&project, &mock.url())
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("seed filtered uninstall rollback fixture");
    assert_install_succeeded(&seed, "rollback fixture install should succeed");

    let manifest_a_before = project.read_file("packages/member-a/package.json");
    let manifest_b_before = project.read_file("packages/member-b/package.json");
    let lockfile_before = project.read_file("lpm.lock");
    let member_b_modules = project.path().join("packages/member-b/node_modules");
    std::fs::set_permissions(&member_b_modules, std::fs::Permissions::from_mode(0o500)).unwrap();

    let output = lpm_with_registry(&project, &mock.url())
        .arg("uninstall")
        .arg("shared-dep")
        .args(["--filter", "member-*", "--yes"])
        .output()
        .expect("run failing filtered uninstall");
    std::fs::set_permissions(&member_b_modules, std::fs::Permissions::from_mode(0o700)).unwrap();

    assert!(
        !output.status.success(),
        "the protected second target should fail cleanup\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(
        project.read_file("packages/member-a/package.json"),
        manifest_a_before,
    );
    assert_eq!(
        project.read_file("packages/member-b/package.json"),
        manifest_b_before,
    );
    assert_eq!(project.read_file("lpm.lock"), lockfile_before);
}

#[tokio::test]
async fn recursive_install_preserves_importer_local_overrides_with_shared_metadata() {
    let mock = MockRegistry::start().await;
    mount_importer_context_packages(&mock).await;
    let project = TempProject::empty(
        r#"{
  "name": "override-context-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/old/package.json",
        r#"{
  "name": "@fixture/old-override",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "context-parent": "1.0.0"
  },
  "lpm": {
    "minimumReleaseAgeExclude": ["context-child"],
    "overrides": {
      "context-child": "1.0.0"
    }
  }
}"#,
    );
    project.write_file(
        "packages/new/package.json",
        r#"{
  "name": "@fixture/new-override",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "context-parent": "1.0.0"
  },
  "lpm": {
    "minimumReleaseAgeExclude": ["context-child"],
    "overrides": {
      "context-child": "1.1.0"
    }
  }
}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive install with importer-local overrides");
    assert_install_succeeded(&output, "recursive override install should succeed");

    assert_eq!(
        member_package_version(&project, "packages/old", "context-child"),
        "1.0.0",
    );
    assert_eq!(
        member_package_version(&project, "packages/new", "context-child"),
        "1.1.0",
    );
}

#[tokio::test]
async fn recursive_install_preserves_importer_local_release_age_policies_with_shared_metadata() {
    let mock = MockRegistry::start().await;
    mount_importer_context_packages(&mock).await;
    let project = TempProject::empty(
        r#"{
  "name": "release-age-context-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/unrestricted/package.json",
        r#"{
  "name": "@fixture/unrestricted",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "context-child": "^1.0.0"
  },
  "lpm": {
    "minimumReleaseAge": 86400,
    "minimumReleaseAgeExclude": ["context-child"]
  }
}"#,
    );
    project.write_file(
        "packages/cooldown/package.json",
        r#"{
  "name": "@fixture/cooldown",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "context-child": "^1.0.0"
  },
  "lpm": {
    "minimumReleaseAge": 86400
  }
}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive install with importer-local release-age policies");
    assert_install_succeeded(&output, "recursive release-age install should succeed");

    assert_eq!(
        member_package_version(&project, "packages/unrestricted", "context-child"),
        "1.1.0",
    );
    assert_eq!(
        member_package_version(&project, "packages/cooldown", "context-child"),
        "1.0.0",
    );
}

/// Which npm documents a mocked package serves.
#[derive(Clone, Copy, Debug)]
enum NpmDocuments {
    /// The abbreviated and full packuments.
    Packuments,
    /// Also one version document per version, and suffix ranges of the full
    /// packument, as registry.npmjs.org serves them.
    WithVersionDocuments,
}

/// Serve `name` the way registry.npmjs.org does, with its versions published
/// at `releases`, each depending on `dependencies`: only the full document
/// carries the publish times, and the abbreviated one says the package
/// changed in 2099.
async fn mount_npm_package(
    mock: &MockRegistry,
    name: &str,
    releases: &[(&str, &str)],
    dependencies: &serde_json::Value,
) {
    mount_npm_package_documents(mock, name, releases, dependencies, NpmDocuments::Packuments).await;
}

async fn mount_npm_package_documents(
    mock: &MockRegistry,
    name: &str,
    releases: &[(&str, &str)],
    dependencies: &serde_json::Value,
    documents: NpmDocuments,
) {
    let mut versions = serde_json::Map::with_capacity(releases.len());
    let mut time = serde_json::Map::with_capacity(releases.len());
    let mut tarballs = Vec::with_capacity(releases.len());
    for &(version, published_at) in releases {
        let tarball = make_tarball_from_pkg_json(
            serde_json::json!({ "name": name, "version": version, "dependencies": dependencies }),
            &[],
        );
        versions.insert(
            version.to_owned(),
            serde_json::json!({
                "name": name,
                "version": version,
                "dependencies": dependencies,
                "dist": {
                    "tarball": mock.tarball_url(name, version),
                    "integrity": compute_integrity(&tarball)
                }
            }),
        );
        time.insert(version.to_owned(), published_at.into());
        tarballs.push((version, tarball));
    }
    let latest = releases
        .iter()
        .rev()
        .find(|(version, _)| !version.contains('-'))
        .expect("at least one stable release")
        .0;
    let metadata = serde_json::json!({
        "name": name,
        "dist-tags": { "latest": latest },
        "modified": "2099-01-01T00:00:00.000Z",
        "versions": versions,
        "time": time
    });
    match documents {
        NpmDocuments::Packuments => {
            mock.with_npm_documents(&metadata).await;
        }
        NpmDocuments::WithVersionDocuments => {
            mock.with_npm_package_documents(
                &metadata,
                "2099-01-01T00:00:00.000Z",
                PackumentRanges::Suffix,
            )
            .await;
        }
    }
    for (version, tarball) in tarballs {
        Mock::given(matchers::method("GET"))
            .and(matchers::path(MockRegistry::tarball_path(name, version)))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(tarball))
            .mount(mock.server())
            .await;
    }
}

async fn mount_cooldown_package(mock: &MockRegistry, releases: &[(&str, &str)]) {
    mount_npm_package(mock, "cooldown-pkg", releases, &serde_json::json!({})).await;
}

/// A workspace whose two members both declare `dependencies` under the same
/// one-day release age.
fn workspace_sharing_a_release_age_policy(dependencies: &str) -> TempProject {
    let project = TempProject::empty(
        r#"{
  "name": "release-age-union-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    for member in ["first", "second"] {
        project.write_file(
            &format!("packages/{member}/package.json"),
            &format!(
                r#"{{
  "name": "@fixture/{member}",
  "version": "1.0.0",
  "private": true,
  "dependencies": {dependencies},
  "lpm": {{
    "minimumReleaseAge": 86400
  }}
}}"#
            ),
        );
    }
    project
}

const MEMBERS_SHARING_A_POLICY: [&str; 2] = ["packages/first", "packages/second"];

/// Install `project` recursively and return the shared resolution's
/// telemetry.
fn recursive_install_union_timing(project: &TempProject, mock: &MockRegistry) -> serde_json::Value {
    let output = lpm_with_registry(project, &mock.url())
        .arg("install")
        .arg("--recursive")
        .arg("--json")
        .arg("--timing")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive install with a shared release-age policy");
    assert_install_succeeded(&output, "recursive release-age install should succeed");
    let mut report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("recursive install must emit JSON");
    report["timing"]["workspace_union"].take()
}

#[tokio::test]
async fn recursive_install_holds_back_a_direct_dependency_inside_the_release_age_window_for_members_sharing_a_policy()
 {
    let mock = MockRegistry::start().await;
    mount_cooldown_package(
        &mock,
        &[
            ("1.0.0", "2025-01-01T00:00:00.000Z"),
            ("2.0.0", "2099-01-01T00:00:00.000Z"),
        ],
    )
    .await;
    let project = workspace_sharing_a_release_age_policy(r#"{ "cooldown-pkg": ">=1.0.0" }"#);

    let union = recursive_install_union_timing(&project, &mock);

    for member in MEMBERS_SHARING_A_POLICY {
        assert_eq!(
            member_package_version(&project, member, "cooldown-pkg"),
            "1.0.0",
            "{member} must not lock a version published inside its release-age window",
        );
    }
    assert_eq!(
        union["isolated_importer_reasons"]["release_age_policy_count"], 2,
        "each member resolves on its own once the shared pick is too new: {union:#}",
    );
}

#[tokio::test]
async fn recursive_install_keeps_members_sharing_a_release_age_policy_in_one_resolution_when_their_picks_are_old_enough()
 {
    let mock = MockRegistry::start().await;
    mount_cooldown_package(
        &mock,
        &[
            ("1.0.0", "2025-01-01T00:00:00.000Z"),
            ("2.0.0", "2025-02-01T00:00:00.000Z"),
            ("3.0.0-beta.1", "2099-01-01T00:00:00.000Z"),
        ],
    )
    .await;
    let project = workspace_sharing_a_release_age_policy(r#"{ "cooldown-pkg": ">=1.0.0" }"#);

    let union = recursive_install_union_timing(&project, &mock);

    for member in MEMBERS_SHARING_A_POLICY {
        assert_eq!(
            member_package_version(&project, member, "cooldown-pkg"),
            "2.0.0",
        );
    }
    assert_eq!(
        (
            &union["projected_importer_count"],
            &union["isolated_importer_count"]
        ),
        (&serde_json::json!(2), &serde_json::json!(0)),
        "a release newer than the window that no member picks keeps the shared resolution: {union:#}",
    );
}

#[tokio::test]
async fn recursive_install_holds_back_a_members_direct_dependency_reached_through_another_dependency_inside_the_release_age_window()
 {
    let mock = MockRegistry::start().await;
    mount_cooldown_package(
        &mock,
        &[
            ("1.0.0", "2025-01-01T00:00:00.000Z"),
            ("2.0.0", "2025-02-01T00:00:00.000Z"),
            ("2.1.0", "2099-01-01T00:00:00.000Z"),
        ],
    )
    .await;
    mount_npm_package(
        &mock,
        "bridge-pkg",
        &[("1.0.0", "2025-01-01T00:00:00.000Z")],
        &serde_json::json!({ "cooldown-pkg": "^2.0.0" }),
    )
    .await;
    let project = workspace_sharing_a_release_age_policy(
        r#"{ "cooldown-pkg": "^1.0.0", "bridge-pkg": "^1.0.0" }"#,
    );

    recursive_install_union_timing(&project, &mock);

    for member in MEMBERS_SHARING_A_POLICY {
        let mut versions: Vec<String> = member_package_graph(&project, member)
            .into_iter()
            .filter_map(|(package, version, _)| (package == "cooldown-pkg").then_some(version))
            .collect();
        versions.sort();
        assert_eq!(
            versions,
            ["1.0.0", "2.0.0"],
            "{member}'s release age covers its direct dependency wherever it appears",
        );
    }
}

#[tokio::test]
async fn recursive_install_applies_a_shared_release_age_only_to_the_member_that_depends_on_the_package_directly()
 {
    let mock = MockRegistry::start().await;
    mount_cooldown_package(
        &mock,
        &[
            ("2.0.0", "2025-02-01T00:00:00.000Z"),
            ("2.1.0", "2099-01-01T00:00:00.000Z"),
        ],
    )
    .await;
    mount_npm_package(
        &mock,
        "bridge-pkg",
        &[("1.0.0", "2025-01-01T00:00:00.000Z")],
        &serde_json::json!({ "cooldown-pkg": "^2.0.0" }),
    )
    .await;
    let project = TempProject::empty(
        r#"{
  "name": "release-age-union-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    for (member, dependency) in [("direct", "cooldown-pkg"), ("transitive", "bridge-pkg")] {
        project.write_file(
            &format!("packages/{member}/package.json"),
            &format!(
                r#"{{
  "name": "@fixture/{member}",
  "version": "1.0.0",
  "private": true,
  "dependencies": {{ "{dependency}": "^1.0.0 || ^2.0.0" }},
  "lpm": {{
    "minimumReleaseAge": 86400
  }}
}}"#
            ),
        );
    }

    let union = recursive_install_union_timing(&project, &mock);

    assert_eq!(
        member_package_version(&project, "packages/direct", "cooldown-pkg"),
        "2.0.0",
        "the release age covers the member's direct dependency",
    );
    assert_eq!(
        member_package_version(&project, "packages/transitive", "cooldown-pkg"),
        "2.1.0",
        "the release age leaves a member's transitive dependency alone",
    );
    assert_eq!(
        (
            &union["projected_importer_count"],
            &union["isolated_importer_reasons"]["release_age_policy_count"]
        ),
        (&serde_json::json!(1), &serde_json::json!(1)),
        "only the member with the too-new direct pick resolves on its own: {union:#}",
    );
}

async fn assert_recursive_install_refuses_a_shared_exact_pin_inside_the_window(
    documents: NpmDocuments,
) {
    let mock = MockRegistry::start().await;
    mount_npm_package_documents(
        &mock,
        "cooldown-pkg",
        &[
            ("1.0.0", "2025-01-01T00:00:00.000Z"),
            ("2.0.0", "2099-01-01T00:00:00.000Z"),
        ],
        &serde_json::json!({}),
        documents,
    )
    .await;
    let project = workspace_sharing_a_release_age_policy(r#"{ "cooldown-pkg": "2.0.0" }"#);

    let output = lpm_with_registry(&project, &mock.url())
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive install with an exact pin inside the release-age window");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && stderr.contains("cooldown-pkg@2.0.0"),
        "{documents:?}: a pin inside every member's release-age window must fail the install\nstderr:\n{stderr}",
    );
    for member in MEMBERS_SHARING_A_POLICY {
        assert!(
            !project
                .path()
                .join(member)
                .join("node_modules/cooldown-pkg")
                .exists(),
            "{documents:?}: {member} must not link the refused version",
        );
    }
}

#[tokio::test]
async fn recursive_install_refuses_an_exact_direct_pin_inside_the_release_age_window_for_members_sharing_a_policy()
 {
    assert_recursive_install_refuses_a_shared_exact_pin_inside_the_window(NpmDocuments::Packuments)
        .await;
}

#[tokio::test]
async fn recursive_install_refuses_a_shared_exact_pin_inside_the_window_from_a_registry_serving_version_documents()
 {
    assert_recursive_install_refuses_a_shared_exact_pin_inside_the_window(
        NpmDocuments::WithVersionDocuments,
    )
    .await;
}

#[tokio::test]
async fn recursive_install_commits_no_importer_when_root_firewall_blocks() {
    let mock = MockRegistry::start().await;
    mount_registry_packages(
        &mock,
        &[("member-allowed", "1.0.0"), ("root-blocked", "1.0.0")],
    )
    .await;
    mock.with_npm_firewall_allow_expected("member-allowed", "1.0.0", 0..=1)
        .await;
    mock.with_npm_firewall_block("root-blocked", "1.0.0").await;

    let project = TempProject::empty(
        r#"{
  "name": "firewall-ordered-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": {
    "root-blocked": "^1.0.0"
  }
}"#,
    );
    project.write_file(
        "packages/member/package.json",
        r#"{
  "name": "@fixture/member",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "member-allowed": "^1.0.0"
  }
}"#,
    );
    write_npm_firewall_global_config(&project, "enforce");

    let output = lpm_with_registry(&project, &mock.url())
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive install with a blocked root dependency");

    assert!(
        !output.status.success(),
        "root firewall block must fail recursive install\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("blocked by LPM Firewall"),
        "recursive root error must retain firewall guidance: {combined}",
    );
    assert_target_not_installed(&project, "packages/member");
    assert_target_not_installed(&project, "");
    assert_eq!(
        mock.tarball_request_count("root-blocked", "1.0.0").await,
        0,
        "firewall must block the root tarball before resolve-ahead fetch overlap",
    );
}

#[tokio::test]
async fn recursive_firewall_preflight_does_not_launch_importer_local_tarball_waterfalls() {
    let mock = MockRegistry::start().await;
    mount_registry_packages(
        &mock,
        &[("member-allowed", "1.0.0"), ("root-allowed", "1.0.0")],
    )
    .await;
    mock.with_npm_firewall_allow("member-allowed", "1.0.0")
        .await;
    mock.with_npm_firewall_allow("root-allowed", "1.0.0").await;

    let project = TempProject::empty(
        r#"{
  "name": "firewall-waterfall-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": {
    "root-allowed": "^1.0.0"
  }
}"#,
    );
    project.write_file(
        "packages/member/package.json",
        r#"{
  "name": "@fixture/firewall-waterfall-member",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "member-allowed": "^1.0.0"
  }
}"#,
    );
    write_npm_firewall_global_config(&project, "enforce");

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_TIMING_DETAIL", "1")
        .env("LPM_FETCH_OVERLAP_MIN_SELECTED", "1")
        .arg("install")
        .arg("--recursive")
        .arg("--json")
        .arg("--timing")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive install with importer-scoped firewall preflights");
    assert_install_succeeded(
        &output,
        "recursive firewall install should serialize importer-local materialization",
    );

    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("recursive install must emit JSON");
    let targets = report["targets"]
        .as_array()
        .expect("recursive report must contain targets");
    assert!(
        targets.iter().all(|target| {
            target["timing"]["detail"]["fetch"]["overlap"]["dispatched_count"].as_u64() == Some(0)
        }),
        "firewall-scoped importers must not launch competing tarball waterfalls: {report:#}"
    );
}

#[tokio::test]
async fn recursive_firewall_fetch_failure_commits_no_importer() {
    let mock = MockRegistry::start().await;
    let mut batch = mount_registry_package_routes(&mock, &[("member-allowed", "1.0.0")]).await;
    batch.push(
        mock.mount_full_package_metadata_routes(
            "root-missing-tarball",
            "1.0.0",
            &[("1.0.0", serde_json::json!({}), None)],
        )
        .await,
    );
    mock.with_batch_metadata(batch).await;
    mock.with_npm_firewall_allow("member-allowed", "1.0.0")
        .await;
    mock.with_npm_firewall_allow("root-missing-tarball", "1.0.0")
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "firewall-fetch-failure-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": {
    "root-missing-tarball": "1.0.0"
  }
}"#,
    );
    project.write_file(
        "packages/member/package.json",
        r#"{
  "name": "@fixture/firewall-fetch-failure-member",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "member-allowed": "1.0.0"
  }
}"#,
    );
    write_npm_firewall_global_config(&project, "enforce");

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive firewall install with a missing root tarball");
    assert!(
        !output.status.success(),
        "recursive install must fail when an importer cannot materialize its graph\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        combined.contains("Selected artifact unavailable")
            && combined.contains("root-missing-tarball@1.0.0"),
        "recursive install must fail at the missing root tarball: {combined}",
    );
    assert_eq!(
        mock.tarball_request_count("root-missing-tarball", "1.0.0")
            .await,
        1,
        "recursive install must fetch the missing root tarball exactly once",
    );

    assert_target_not_installed(&project, "packages/member");
    assert_target_not_installed(&project, "");
}

#[tokio::test]
async fn warm_recursive_replay_preserves_each_importers_root_links_and_bin_shims() {
    let mock = MockRegistry::start().await;
    let shared_manifest = serde_json::json!({
        "name": "shared-tool",
        "version": "1.0.0",
        "bin": {
            "shared-tool": "cli.js"
        }
    });
    let shared_tarball = make_tarball_from_pkg_json(
        shared_manifest.clone(),
        &[("cli.js", b"#!/usr/bin/env node\n")],
    );
    let shared_metadata = serde_json::json!({
        "name": "shared-tool",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "shared-tool",
                "version": "1.0.0",
                "bin": {
                    "shared-tool": "cli.js"
                },
                "dist": {
                    "tarball": mock.tarball_url("shared-tool", "1.0.0"),
                    "integrity": compute_integrity(&shared_tarball)
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    let private_tarball = make_tarball("second-only", "1.0.0");
    let private_metadata = serde_json::json!({
        "name": "second-only",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "second-only",
                "version": "1.0.0",
                "dist": {
                    "tarball": mock.tarball_url("second-only", "1.0.0"),
                    "integrity": compute_integrity(&private_tarball)
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    mock.with_package_metadata_and_tarballs(
        "shared-tool",
        shared_metadata.clone(),
        &[("1.0.0", shared_tarball)],
    )
    .await;
    mock.with_package_metadata_and_tarballs(
        "second-only",
        private_metadata.clone(),
        &[("1.0.0", private_tarball)],
    )
    .await;
    mock.with_batch_metadata(vec![shared_metadata, private_metadata])
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "warm-replay-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": {
    "shared-tool": "1.0.0"
  }
}"#,
    );
    project.write_file(
        "packages/first/package.json",
        r#"{
  "name": "@fixture/first",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "shared-tool": "1.0.0"
  }
}"#,
    );
    project.write_file(
        "packages/second/package.json",
        r#"{
  "name": "@fixture/second",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "shared-tool": "1.0.0",
    "second-only": "1.0.0"
  }
}"#,
    );

    let seed = lpm_with_registry(&project, &mock.url())
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("seed importer-local lockfiles and store entries");
    assert_install_succeeded(&seed, "initial recursive install should succeed");
    let root_lockfile_path = project.path().join("lpm.lock");
    let lockfile_modified_before_replay = std::fs::metadata(&root_lockfile_path)
        .expect("root lockfile metadata")
        .modified()
        .expect("root lockfile modification time");

    for target in ["", "packages/first", "packages/second"] {
        let node_modules = project.path().join(target).join("node_modules");
        std::fs::remove_dir_all(&node_modules).unwrap_or_else(|error| {
            panic!(
                "remove {} before warm replay: {error}",
                node_modules.display()
            )
        });
    }

    let replay = lpm_with_registry(&project, &mock.url())
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run warm recursive lockfile replay");
    assert_install_succeeded(&replay, "warm recursive replay should succeed");
    assert_eq!(
        std::fs::metadata(&root_lockfile_path)
            .expect("root lockfile metadata after replay")
            .modified()
            .expect("root lockfile modification time after replay"),
        lockfile_modified_before_replay,
        "an unchanged warm replay must not rewrite the root workspace lockfile"
    );

    for target in ["", "packages/first", "packages/second"] {
        let node_modules = project.path().join(target).join("node_modules");
        assert!(
            node_modules.join("shared-tool/package.json").is_file()
                && node_modules
                    .join(".bin")
                    .join(if cfg!(windows) {
                        "shared-tool.cmd"
                    } else {
                        "shared-tool"
                    })
                    .exists(),
            "{} must receive its own shared root link and bin shim",
            node_modules.display(),
        );
    }
    assert!(
        !project
            .path()
            .join("packages/first/node_modules/second-only")
            .exists(),
        "the first importer must not receive the second importer's private dependency",
    );
    assert!(
        project
            .path()
            .join("packages/second/node_modules/second-only/package.json")
            .is_file(),
        "the second importer must retain its private dependency",
    );
}

#[tokio::test]
async fn recursive_install_with_conflicting_member_specs_keeps_both_correct() {
    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        "contested-dep",
        "2.0.0",
        &[
            (
                "1.0.0",
                serde_json::json!({}),
                Some(make_tarball("contested-dep", "1.0.0")),
            ),
            (
                "2.0.0",
                serde_json::json!({}),
                Some(make_tarball("contested-dep", "2.0.0")),
            ),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "conflicted-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/one/package.json",
        r#"{
  "name": "@fixture/one",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "contested-dep": "1.0.0"
  }
}"#,
    );
    project.write_file(
        "packages/two/package.json",
        r#"{
  "name": "@fixture/two",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "contested-dep": "2.0.0"
  }
}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive install with conflicting member specs");
    assert_install_succeeded(&output, "conflicting member specs should still install");

    let one_manifest: serde_json::Value = serde_json::from_str(
        &project.read_file("packages/one/node_modules/contested-dep/package.json"),
    )
    .expect("member one should link contested-dep");
    assert_eq!(one_manifest["version"], "1.0.0");
    let two_manifest: serde_json::Value = serde_json::from_str(
        &project.read_file("packages/two/node_modules/contested-dep/package.json"),
    )
    .expect("member two should link contested-dep");
    assert_eq!(two_manifest["version"], "2.0.0");
}

#[test]
fn install_with_settings_only_pnpm_workspace_yaml_installs_the_standalone_project() {
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    project.write_file("pnpm-workspace.yaml", "allowBuilds:\n  esbuild: true\n");
    let output = lpm(&project)
        .arg("install")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install beside a settings-only pnpm-workspace.yaml");

    assert_install_succeeded(
        &output,
        "a pnpm-workspace.yaml without `packages` holds settings, not a workspace",
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("--recursive"),
        "the user never asked for a recursive install"
    );
    assert_target_installed(&project, "");
}

#[test]
fn recursive_install_stays_up_to_date_after_member_and_root_script_edits() {
    let project = workspace_project();
    let seed = lpm(&project)
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("seed recursive workspace install");
    assert_install_succeeded(&seed, "seed recursive install should succeed");

    project.write_file(
        "packages/core/package.json",
        r#"{"name":"@fixture/core","version":"1.0.0","private":true,"scripts":{"build":"tsc","test":"vitest"}}"#,
    );
    project.write_file(
        "package.json",
        r#"{"name":"workspace-root","version":"1.0.0","private":true,"workspaces":["packages/*"],"scripts":{"lint":"eslint ."}}"#,
    );
    let output = lpm(&project)
        .arg("--json")
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("rerun recursive workspace install after script edits");
    assert_install_succeeded(
        &output,
        "recursive install after script edits should succeed",
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdout should contain one JSON value");
    let targets = envelope["targets"]
        .as_array()
        .expect("targets should be an array");
    for name in ["workspace-root", "@fixture/core"] {
        let target = targets
            .iter()
            .find(|target| target["name"] == name)
            .unwrap_or_else(|| panic!("{name} must be an install target: {envelope}"));
        assert_eq!(
            target["up_to_date"], true,
            "edits to scripts no install step runs must leave {name} fresh: {target}",
        );
    }
    for target in targets {
        assert_eq!(target["up_to_date"], true, "{target}");
    }
}

async fn mount_peer_workspace(mock: &MockRegistry) -> TempProject {
    mount_registry_packages(
        mock,
        &[
            ("root-one", "1.0.0"),
            ("root-two", "1.0.0"),
            ("root-three", "1.0.0"),
            ("app-only", "1.0.0"),
        ],
    )
    .await;
    // The root has the most packages, so a replay at one target at a time
    // installs it first and every member links after its reconcile.
    let project = TempProject::empty(
        r#"{
  "name": "peer-workspace",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": {
    "@fixture/config": "workspace:*",
    "root-one": "1.0.0",
    "root-two": "1.0.0",
    "root-three": "1.0.0"
  }
}"#,
    );
    for (dir, value) in [("config", "config"), ("tokens", "tokens")] {
        project.write_file(
            &format!("packages/{dir}/package.json"),
            &format!(r#"{{ "name": "@fixture/{dir}", "version": "1.0.0" }}"#),
        );
        project.write_file(
            &format!("packages/{dir}/index.js"),
            &format!("module.exports = '{value}';\n"),
        );
    }
    project.write_file(
        "packages/core/package.json",
        r#"{
  "name": "@fixture/core",
  "version": "1.0.0",
  "peerDependencies": { "@fixture/tokens": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/core/index.js",
        "module.exports = 'core+' + require('@fixture/tokens');\n",
    );
    project.write_file(
        "packages/library/package.json",
        r#"{
  "name": "@fixture/library",
  "version": "1.0.0",
  "publishConfig": { "directory": "build" },
  "peerDependencies": { "@fixture/core": "workspace:*" },
  "devDependencies": { "@fixture/core": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/library/build/index.js",
        "module.exports = 'library+' + require('@fixture/core');\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": {
    "@fixture/core": "workspace:*",
    "@fixture/library": "workspace:*",
    "@fixture/tokens": "workspace:*",
    "app-only": "1.0.0"
  }
}"#,
    );
    project
}

const PEER_WORKSPACE_TARGETS: &[&str] = &[
    "",
    "packages/app",
    "packages/config",
    "packages/core",
    "packages/library",
    "packages/tokens",
];

/// Whether `target` resolves from where `consumer` is installed for the
/// project in `dir`, as the consumer's own `require` would find it.
fn resolves_from_real_path(project: &TempProject, dir: &str, consumer: &str, target: &str) -> bool {
    std::process::Command::new("node")
        .current_dir(project.path().join(dir))
        .arg("-e")
        .arg(format!(
            "const from = require('fs').realpathSync('node_modules/{consumer}');\
             require.resolve('{target}/package.json', {{ paths: [from] }});"
        ))
        .output()
        .expect("run node")
        .status
        .success()
}

fn node_require(project: &TempProject, dir: &str, specifier: &str) -> String {
    let output = std::process::Command::new("node")
        .current_dir(project.path().join(dir))
        .arg("-e")
        .arg(format!("process.stdout.write(require('{specifier}'))"))
        .output()
        .expect("run node");
    assert!(
        output.status.success(),
        "require('{specifier}') from {dir:?} failed\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn scope_entries(dir: &std::path::Path) -> Vec<String> {
    let mut entries: Vec<String> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    entries.sort();
    entries
}

fn assert_peer_workspace_layout(project: &TempProject, context: &str) {
    assert_eq!(
        scope_entries(&project.path().join("node_modules/@fixture")),
        ["config"],
        "{context}: the root's node_modules holds the root's own links and no member's",
    );
    assert_eq!(
        node_require(project, "packages/core", "@fixture/tokens"),
        "tokens",
        "{context}: a member resolves its own workspace peer",
    );
    assert_eq!(
        node_require(project, "packages/app", "@fixture/core"),
        "core+tokens",
        "{context}",
    );
    assert_eq!(
        node_require(project, "packages/app", "@fixture/library"),
        "library+core+tokens",
        "{context}: a publish directory finds its peer from its real path",
    );
}

#[tokio::test]
async fn workspace_members_resolve_their_own_workspace_peers_and_leave_the_root_to_the_root() {
    let mock = MockRegistry::start().await;
    let project = mount_peer_workspace(&mock).await;

    let fresh = lpm_with_registry(&project, &mock.url())
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run fresh recursive install");
    assert_install_succeeded(&fresh, "fresh recursive install should succeed");
    assert_peer_workspace_layout(&project, "fresh recursive install");

    for (label, extra) in [
        ("replay, one target at a time", &["--recursive"][..]),
        ("replay, four targets at once", &["--recursive"][..]),
        ("offline replay", &["--recursive", "--offline"][..]),
        (
            "replay without dev dependencies",
            &["--recursive", "--omit", "dev"][..],
        ),
    ] {
        remove_installed_trees(&project, PEER_WORKSPACE_TARGETS);
        let concurrency = if label.contains("one target") {
            "1"
        } else {
            "4"
        };
        let replay = lpm_with_registry(&project, &mock.url())
            .env("LPM_WORKSPACE_CONCURRENCY", concurrency)
            .arg("install")
            .args(extra)
            .args(INSTALL_FLAGS)
            .output()
            .expect("run recursive lockfile replay");
        assert_install_succeeded(&replay, label);
        assert_peer_workspace_layout(&project, label);
    }
}

#[tokio::test]
async fn a_member_only_install_leaves_the_roots_links_alone() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "root-declares-tokens",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "@fixture/tokens": "file:./vendor/tokens" }
}"#,
    );
    project.write_file(
        "vendor/tokens/package.json",
        r#"{ "name": "@fixture/tokens", "version": "2.0.0" }"#,
    );
    project.write_file("vendor/tokens/index.js", "module.exports = 'vendor';\n");
    project.write_file(
        "packages/tokens/package.json",
        r#"{ "name": "@fixture/tokens", "version": "1.0.0" }"#,
    );
    project.write_file("packages/tokens/index.js", "module.exports = 'tokens';\n");
    project.write_file(
        "packages/core/package.json",
        r#"{
  "name": "@fixture/core",
  "version": "1.0.0",
  "dependencies": { "@fixture/tokens": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/core/index.js",
        "module.exports = 'core+' + require('@fixture/tokens');\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/core": "workspace:*" }
}"#,
    );
    let install = |dir: &str, args: &[&str]| {
        let output = lpm_with_registry(&project, &mock.url())
            .current_dir(project.path().join(dir))
            .arg("install")
            .args(args)
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install");
        assert_install_succeeded(&output, &format!("install in {dir:?} with {args:?}"));
    };

    install("", &["--recursive"]);
    assert_eq!(node_require(&project, "", "@fixture/tokens"), "vendor");

    // app's install puts core's own install back, where core finds the
    // tokens member, and leaves the root's vendored @fixture/tokens as it is.
    remove_installed_trees(&project, &["packages/core"]);
    install("packages/app", &["--force"]);
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/core"),
        "core+tokens"
    );
    assert_eq!(node_require(&project, "", "@fixture/tokens"), "vendor");
    assert!(
        !project.path().join("node_modules/@fixture/core").exists(),
        "the root doesn't declare core"
    );

    install("", &["--recursive", "--filter", "@fixture/app", "--force"]);
    assert_eq!(node_require(&project, "", "@fixture/tokens"), "vendor");
}

#[cfg(unix)]
#[tokio::test]
async fn an_up_to_date_workspace_linked_under_the_earlier_layout_is_relinked_once() {
    let mock = MockRegistry::start().await;
    let project = mount_peer_workspace(&mock).await;
    let install = || {
        let output = lpm_with_registry(&project, &mock.url())
            .arg("install")
            .arg("--recursive")
            .args(INSTALL_FLAGS)
            .output()
            .expect("run recursive install");
        assert_install_succeeded(&output, "recursive install should succeed");
    };
    install();

    // What an earlier release left behind: member links in the root's
    // node_modules, one of them over a link the root declares, and install
    // records that don't name the workspace link layout.
    let root_scope = project.path().join("node_modules/@fixture");
    std::fs::remove_file(root_scope.join("config")).unwrap();
    std::os::unix::fs::symlink("../../packages/tokens", root_scope.join("config")).unwrap();
    std::os::unix::fs::symlink("../../packages/core", root_scope.join("core")).unwrap();
    for target in PEER_WORKSPACE_TARGETS {
        let hash_file = project.path().join(target).join(".lpm/install-hash");
        let recorded = std::fs::read_to_string(&hash_file).unwrap();
        let earlier: String = recorded
            .lines()
            .filter(|line| !line.starts_with("w:"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&hash_file, earlier).unwrap();
    }
    let sync_noop = project.path().join(".lpm/workspace-sync-noop.json");
    if let Ok(raw) = std::fs::read(&sync_noop) {
        let mut state: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        state
            .as_object_mut()
            .unwrap()
            .remove("workspace_link_layout");
        std::fs::write(&sync_noop, serde_json::to_vec(&state).unwrap()).unwrap();
    }

    install();
    assert_peer_workspace_layout(&project, "after relinking an earlier layout");
    assert_eq!(node_require(&project, "", "@fixture/config"), "config");

    let again = lpm_with_registry(&project, &mock.url())
        .arg("install")
        .arg("--recursive")
        .arg("--json")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run recursive install");
    assert_install_succeeded(&again, "recursive install after the relink should succeed");
    let report: serde_json::Value = serde_json::from_slice(&again.stdout).unwrap();
    for target in report["targets"].as_array().unwrap() {
        assert_eq!(
            target["up_to_date"], true,
            "the relink happens once: {target}"
        );
    }
}

fn write_members(project: &TempProject, members: &[(&str, &str, &str)]) {
    for (dir, manifest, index) in members {
        project.write_file(&format!("packages/{dir}/package.json"), manifest);
        if !index.is_empty() {
            project.write_file(&format!("packages/{dir}/index.js"), index);
        }
    }
}

fn install_output(
    project: &TempProject,
    mock: &MockRegistry,
    dir: &str,
    args: &[&str],
) -> std::process::Output {
    lpm_with_registry(project, &mock.url())
        .current_dir(project.path().join(dir))
        .arg("install")
        .args(args)
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install")
}

fn install_in(project: &TempProject, mock: &MockRegistry, dir: &str, args: &[&str]) {
    let output = install_output(project, mock, dir, args);
    assert_install_succeeded(&output, &format!("install in {dir:?} with {args:?}"));
}

#[tokio::test]
async fn a_projected_members_build_finds_its_workspace_dependencies_after_a_member_only_install() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "root-declares-core",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "@fixture/core": "workspace:*" }
}"#,
    );
    write_members(
        &project,
        &[
            (
                "core",
                r#"{ "name": "@fixture/core", "version": "1.0.0" }"#,
                "module.exports = 'core';\n",
            ),
            (
                "ui",
                r#"{
  "name": "@fixture/ui",
  "version": "1.0.0",
  "publishConfig": { "directory": "build" },
  "dependencies": { "@fixture/core": "workspace:*" }
}"#,
                "",
            ),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/ui": "workspace:*" }
}"#,
                "",
            ),
        ],
    );
    project.write_file(
        "packages/ui/build/index.js",
        "module.exports = 'ui+' + require('@fixture/core');\n",
    );

    install_in(&project, &mock, "packages/app", &[]);
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/ui"),
        "ui+core",
        "ui's build finds core through ui's own install",
    );
    assert!(
        !project.path().join("node_modules").exists(),
        "the root, which the member-only install leaves out, installed nothing"
    );
}

#[tokio::test]
async fn an_own_workspace_peer_never_replaces_a_dependency_the_project_declares() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "peer-and-declared",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "vendor/tokens/package.json",
        r#"{ "name": "@fixture/tokens", "version": "2.0.0" }"#,
    );
    project.write_file("vendor/tokens/index.js", "module.exports = 'vendor';\n");
    write_members(
        &project,
        &[
            (
                "tokens",
                r#"{ "name": "@fixture/tokens", "version": "1.0.0" }"#,
                "module.exports = 'tokens';\n",
            ),
            (
                "lib",
                r#"{
  "name": "@fixture/lib",
  "version": "1.0.0",
  "dependencies": { "@fixture/tokens": "workspace:*" }
}"#,
                "module.exports = 'lib+' + require('@fixture/tokens');\n",
            ),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/tokens": "file:../../vendor/tokens" },
  "peerDependencies": { "@fixture/lib": "workspace:*" }
}"#,
                "",
            ),
        ],
    );

    install_in(&project, &mock, "", &["--recursive"]);
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/tokens"),
        "vendor",
        "the app's declared tokens stays the vendored package",
    );
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/lib"),
        "lib+tokens"
    );
}

#[tokio::test]
async fn a_full_install_after_a_filtered_one_keeps_every_member_resolving() {
    let mock = MockRegistry::start().await;
    let project = mount_peer_workspace(&mock).await;
    install_in(&project, &mock, "", &["--recursive"]);
    install_in(
        &project,
        &mock,
        "",
        &["--recursive", "--filter", "@fixture/app", "--force"],
    );
    assert_eq!(
        scope_entries(&project.path().join("node_modules/@fixture")),
        ["config"],
        "the filtered install leaves the root's node_modules to the root",
    );

    install_in(&project, &mock, "", &["--recursive"]);
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/library"),
        "library+core+tokens",
    );
    assert_eq!(
        node_require(&project, "packages/core", "@fixture/tokens"),
        "tokens"
    );

    install_in(&project, &mock, "", &["--recursive", "--force"]);
    assert_peer_workspace_layout(&project, "the root's next install after a filtered one");
}

#[tokio::test]
async fn a_recursive_install_links_workspace_peers_with_automatic_peers_off() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "peers-off",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "tokens",
                r#"{ "name": "@fixture/tokens", "version": "1.0.0" }"#,
                "module.exports = 'tokens';\n",
            ),
            (
                "core",
                r#"{
  "name": "@fixture/core",
  "version": "1.0.0",
  "peerDependencies": { "@fixture/tokens": "workspace:*" },
  "lpm": { "autoInstallPeers": false }
}"#,
                "",
            ),
        ],
    );

    install_in(&project, &mock, "", &["--recursive"]);
    assert_eq!(
        node_require(&project, "packages/core", "@fixture/tokens"),
        "tokens"
    );
}

#[tokio::test]
async fn a_workspace_peer_naming_no_member_is_reported_and_fails_no_install() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "missing-peer",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "core",
                r#"{
  "name": "@fixture/core",
  "version": "1.0.0",
  "peerDependencies": { "@fixture/gone": "workspace:*" }
}"#,
                "module.exports = 'core';\n",
            ),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/core": "workspace:*" }
}"#,
                "",
            ),
        ],
    );

    let recursive = install_output(&project, &mock, "", &["--recursive"]);
    assert_install_succeeded(
        &recursive,
        "a recursive install with a missing workspace peer",
    );
    let stderr = String::from_utf8_lossy(&recursive.stderr);
    assert!(
        stderr.contains("not linking peer @fixture/gone of @fixture/core"),
        "the declaring member's install names the missing peer:\n{stderr}",
    );
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/core"),
        "core"
    );

    remove_installed_trees(&project, &["", "packages/app", "packages/core"]);
    let json = install_output(&project, &mock, "", &["--recursive", "--json"]);
    assert_install_succeeded(
        &json,
        "a recursive --json install with a missing workspace peer",
    );
    let report: serde_json::Value = serde_json::from_slice(&json.stdout)
        .unwrap_or_else(|error| panic!("stdout is one JSON report: {error}"));
    let core = report["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|target| target["name"] == "@fixture/core")
        .expect("core is a target");
    assert!(
        core["warnings"]
            .as_array()
            .is_some_and(|warnings| warnings.iter().any(|warning| warning
                .as_str()
                .is_some_and(|text| text.contains("@fixture/gone")))),
        "the JSON report names the missing peer for its target: {core}",
    );

    install_in(&project, &mock, "packages/app", &["--force"]);
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/core"),
        "core"
    );

    let member_json = install_output(&project, &mock, "packages/core", &["--force", "--json"]);
    assert_install_succeeded(&member_json, "a member-only --json install");
    let report: serde_json::Value = serde_json::from_slice(&member_json.stdout)
        .unwrap_or_else(|error| panic!("stdout is one JSON report: {error}"));
    assert!(
        report["warnings"]
            .as_array()
            .is_some_and(|warnings| warnings.iter().any(|warning| warning
                .as_str()
                .is_some_and(|text| text.contains("@fixture/gone")))),
        "{report}",
    );
    assert!(
        !String::from_utf8_lossy(&member_json.stderr).contains("@fixture/gone"),
        "{}",
        String::from_utf8_lossy(&member_json.stderr),
    );
}

#[tokio::test]
async fn a_missing_optional_workspace_peer_fails_no_install() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "optional-peer",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "lib",
                r#"{
  "name": "@fixture/lib",
  "version": "1.0.0",
  "peerDependencies": { "@fixture/theme": "workspace:*" },
  "peerDependenciesMeta": { "@fixture/theme": { "optional": true } }
}"#,
                "module.exports = 'lib';\n",
            ),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/lib": "workspace:*" }
}"#,
                "",
            ),
        ],
    );

    install_in(&project, &mock, "packages/app", &[]);
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/lib"),
        "lib"
    );
}

#[tokio::test]
async fn a_catalog_workspace_peer_is_linked() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "catalog-peer",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "catalogs": { "default": { "@fixture/tokens": "^1.0.0" } }
}"#,
    );
    write_members(
        &project,
        &[
            (
                "tokens",
                r#"{ "name": "@fixture/tokens", "version": "1.0.0" }"#,
                "module.exports = 'tokens';\n",
            ),
            (
                "core",
                r#"{
  "name": "@fixture/core",
  "version": "1.0.0",
  "peerDependencies": { "@fixture/tokens": "catalog:" }
}"#,
                "",
            ),
        ],
    );

    install_in(&project, &mock, "", &["--recursive"]);
    assert_eq!(
        node_require(&project, "packages/core", "@fixture/tokens"),
        "tokens"
    );
}

#[tokio::test]
async fn workspace_links_survive_an_auto_build_relink() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "built-probe",
            "version": "1.0.0",
            "scripts": { "postinstall": "node build.js" }
        }),
        &[(
            "build.js",
            b"require('fs').writeFileSync('built.txt', 'ok');\n",
        )],
    )
    .await;
    let project = TempProject::empty(
        r#"{
  "name": "auto-build-links",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "tokens",
                r#"{ "name": "@fixture/tokens", "version": "1.0.0" }"#,
                "module.exports = 'tokens';\n",
            ),
            (
                "library",
                r#"{
  "name": "@fixture/library",
  "version": "1.0.0",
  "publishConfig": { "directory": "build" }
}"#,
                "",
            ),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": {
    "@fixture/library": "workspace:*",
    "built-probe": "1.0.0"
  },
  "peerDependencies": { "@fixture/tokens": "workspace:*" },
  "lpm": { "trustedDependencies": ["built-probe"] }
}"#,
                "",
            ),
        ],
    );
    project.write_file(
        "packages/library/build/index.js",
        "module.exports = 'library';\n",
    );
    support::write_signed_unlock_for(
        &project,
        &project.path().join("packages/app"),
        &["sandbox-none", "trust-bulk-approve"],
    );

    for (label, extra) in [("online", &[][..]), ("offline", &["--offline"][..])] {
        if label == "offline" {
            remove_installed_trees(&project, &["packages/app"]);
        }
        install_in(
            &project,
            &mock,
            "",
            &[&["--recursive", "--auto-build", "--no-sandbox"][..], extra].concat(),
        );
        assert!(
            project.file_exists("packages/app/node_modules/built-probe/built.txt"),
            "{label}: the auto-build ran the trusted script",
        );
        assert_eq!(
            node_require(&project, "packages/app", "@fixture/tokens"),
            "tokens",
            "{label}: the own peer link survives the relink after the build",
        );
        assert_eq!(
            node_require(&project, "packages/app", "@fixture/library"),
            "library",
            "{label}: the publish-directory link survives the relink after the build",
        );
    }
}

fn remove_installed_trees(project: &TempProject, targets: &[&str]) {
    for target in targets {
        for installed in ["node_modules", ".lpm"] {
            let path = project.path().join(target).join(installed);
            if path.exists() {
                std::fs::remove_dir_all(&path)
                    .unwrap_or_else(|error| panic!("remove {}: {error}", path.display()));
            }
        }
    }
}

#[tokio::test]
async fn a_member_install_outside_a_recursive_run_keeps_its_own_workspace_peers() {
    let mock = MockRegistry::start().await;
    let project = mount_peer_workspace(&mock).await;
    install_in(&project, &mock, "", &["--recursive"]);

    install_in(&project, &mock, "packages/core", &["--force"]);
    assert_eq!(
        node_require(&project, "packages/core", "@fixture/tokens"),
        "tokens",
        "the member's own install links its workspace peer",
    );
    install_in(&project, &mock, "packages/core", &["app-only@1.0.0"]);
    assert_eq!(
        node_require(&project, "packages/core", "@fixture/tokens"),
        "tokens",
        "adding a dependency to the member keeps its workspace peer",
    );

    install_in(&project, &mock, "", &["--recursive"]);
    assert_peer_workspace_layout(&project, "a recursive install after member installs");
}

#[tokio::test]
async fn a_member_installed_on_its_own_first_resolves_its_workspace_peers() {
    let mock = MockRegistry::start().await;
    let project = mount_peer_workspace(&mock).await;

    install_in(&project, &mock, "packages/core", &[]);
    assert_eq!(
        node_require(&project, "packages/core", "@fixture/tokens"),
        "tokens"
    );

    install_in(&project, &mock, "", &["--recursive"]);
    assert_peer_workspace_layout(
        &project,
        "a recursive install after a member installed alone",
    );
}

fn root_fallback_workspace(core_publish_directory: Option<&str>) -> TempProject {
    let project = TempProject::empty(
        r#"{
  "name": "root-fallback",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*", "libs/*"]
}"#,
    );
    project.write_file(
        "packages/core/package.json",
        &core_manifest(core_publish_directory),
    );
    project.write_file("packages/core/index.js", "module.exports = 'core';\n");
    write_members(
        &project,
        &[
            (
                "ui",
                r#"{
  "name": "@fixture/ui",
  "version": "1.0.0",
  "publishConfig": { "directory": "build" },
  "dependencies": { "@fixture/core": "workspace:*" }
}"#,
                "",
            ),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/ui": "workspace:*" }
}"#,
                "",
            ),
        ],
    );
    project.write_file(
        "packages/ui/build/index.js",
        "module.exports = 'ui+' + require('@fixture/core');\n",
    );
    project
}

fn core_manifest(publish_directory: Option<&str>) -> String {
    match publish_directory {
        Some(directory) => format!(
            r#"{{ "name": "@fixture/core", "version": "1.0.0", "publishConfig": {{ "directory": "{directory}" }} }}"#
        ),
        None => r#"{ "name": "@fixture/core", "version": "1.0.0" }"#.to_owned(),
    }
}

#[tokio::test]
async fn a_member_only_install_repairs_the_root_links_it_made_once_their_member_changes() {
    let mock = MockRegistry::start().await;

    let moved = root_fallback_workspace(None);
    install_in(&moved, &mock, "packages/app", &[]);
    assert_eq!(
        node_require(&moved, "packages/app", "@fixture/ui"),
        "ui+core"
    );
    std::fs::create_dir_all(moved.path().join("libs")).unwrap();
    std::fs::rename(
        moved.path().join("packages/core"),
        moved.path().join("libs/core"),
    )
    .unwrap();
    install_in(&moved, &mock, "packages/app", &["--force"]);
    assert_eq!(
        node_require(&moved, "packages/app", "@fixture/ui"),
        "ui+core",
        "the member moved and its old directory is gone",
    );

    let excluded = root_fallback_workspace(None);
    install_in(&excluded, &mock, "packages/app", &[]);
    excluded.write_file("libs/core/package.json", &core_manifest(None));
    excluded.write_file("libs/core/index.js", "module.exports = 'new-core';\n");
    excluded.write_file(
        "package.json",
        r#"{
  "name": "root-fallback",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*", "!packages/core", "libs/*"]
}"#,
    );
    install_in(&excluded, &mock, "packages/app", &["--force"]);
    assert_eq!(
        node_require(&excluded, "packages/app", "@fixture/ui"),
        "ui+new-core",
        "the member's old directory stays behind outside the workspace",
    );

    for stale_output_stays in [false, true] {
        let renamed = root_fallback_workspace(Some("dist1"));
        if stale_output_stays {
            renamed.write_file(
                "packages/core/dist1/index.js",
                "module.exports = 'core1';\n",
            );
        }
        install_in(&renamed, &mock, "packages/app", &[]);
        renamed.write_file("packages/core/package.json", &core_manifest(Some("dist2")));
        renamed.write_file(
            "packages/core/dist2/index.js",
            "module.exports = 'core2';\n",
        );
        install_in(&renamed, &mock, "packages/app", &["--force"]);
        assert_eq!(
            node_require(&renamed, "packages/app", "@fixture/ui"),
            "ui+core2",
            "the member's publish directory changed; the earlier one stays: {stale_output_stays}",
        );
    }
}

#[tokio::test]
async fn a_member_only_install_never_replaces_a_link_the_root_declares_into_a_member() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "root-declares-shared",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "shared": "link:./packages/a" }
}"#,
    );
    for member in ["a", "b"] {
        project.write_file(
            &format!("packages/{member}/package.json"),
            &format!(
                r#"{{ "name": "@fixture/{member}", "version": "1.0.0", "publishConfig": {{ "directory": "dist" }} }}"#
            ),
        );
        project.write_file(
            &format!("packages/{member}/dist/index.js"),
            &format!("module.exports = '{member}';\n"),
        );
    }
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "shared": "link:../b" }
}"#,
    );

    install_in(&project, &mock, "", &[]);
    assert_eq!(node_require(&project, "", "shared"), "a");

    install_in(&project, &mock, "packages/app", &[]);
    assert_eq!(node_require(&project, "packages/app", "shared"), "b");
    assert_eq!(
        node_require(&project, "", "shared"),
        "a",
        "a member-only install keeps the root's declared link",
    );

    install_in(
        &project,
        &mock,
        "",
        &["--recursive", "--filter", "@fixture/app", "--force"],
    );
    assert_eq!(
        node_require(&project, "", "shared"),
        "a",
        "a filtered install keeps the root's declared link",
    );
}

#[cfg(unix)]
#[tokio::test]
async fn installs_without_the_root_never_replace_a_root_link_they_did_not_make() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "root-link-not-ours",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "tokens",
                r#"{ "name": "@fixture/tokens", "version": "1.0.0" }"#,
                "module.exports = 'tokens';\n",
            ),
            (
                "core",
                r#"{
  "name": "@fixture/core",
  "version": "1.0.0",
  "dependencies": { "@fixture/tokens": "workspace:*" }
}"#,
                "module.exports = 'core+' + require('@fixture/tokens');\n",
            ),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/core": "workspace:*" }
}"#,
                "",
            ),
        ],
    );
    project.write_file(
        "packages/app/vendor/tokens/package.json",
        r#"{ "name": "@fixture/tokens", "version": "9.0.0" }"#,
    );
    project.write_file(
        "packages/app/vendor/tokens/index.js",
        "module.exports = 'vendored';\n",
    );
    let root_scope = project.path().join("node_modules/@fixture");
    std::fs::create_dir_all(&root_scope).unwrap();
    std::os::unix::fs::symlink(
        "../../packages/app/vendor/tokens",
        root_scope.join("tokens"),
    )
    .unwrap();

    install_in(&project, &mock, "packages/app", &[]);
    assert_eq!(
        std::fs::read_link(root_scope.join("tokens")).unwrap(),
        std::path::Path::new("../../packages/app/vendor/tokens"),
        "a root link no install without the root made stays as it is",
    );
    assert_eq!(node_require(&project, "", "@fixture/tokens"), "vendored");
}

fn optional_peer_workspace(
    lib_publish_directory: bool,
    app_declares_the_peer: bool,
) -> TempProject {
    let project = TempProject::empty(
        r#"{
  "name": "optional-peer-present",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    let lib_manifest = serde_json::json!({
        "name": "@fixture/lib",
        "version": "1.0.0",
        "peerDependencies": { "@fixture/theme": "workspace:*" },
        "peerDependenciesMeta": { "@fixture/theme": { "optional": true } },
    });
    let mut lib_manifest = lib_manifest;
    if lib_publish_directory {
        lib_manifest["publishConfig"] = serde_json::json!({ "directory": "build" });
    }
    let mut app_dependencies = serde_json::json!({ "@fixture/lib": "workspace:*" });
    if app_declares_the_peer {
        app_dependencies["@fixture/theme"] = serde_json::json!("workspace:*");
    }
    project.write_file("packages/lib/package.json", &lib_manifest.to_string());
    project.write_file(
        if lib_publish_directory {
            "packages/lib/build/index.js"
        } else {
            "packages/lib/index.js"
        },
        "let theme;\ntry { theme = require('@fixture/theme'); } catch (error) { theme = 'none:' + error.code; }\nmodule.exports = 'lib+' + theme;\n",
    );
    write_members(
        &project,
        &[(
            "theme",
            r#"{ "name": "@fixture/theme", "version": "1.0.0" }"#,
            "module.exports = 'theme';\n",
        )],
    );
    project.write_file(
        "packages/app/package.json",
        &serde_json::json!({
            "name": "@fixture/app",
            "version": "1.0.0",
            "dependencies": app_dependencies,
        })
        .to_string(),
    );
    project
}

#[tokio::test]
async fn an_optional_workspace_peer_that_is_a_member_is_linked_for_its_consumers() {
    let mock = MockRegistry::start().await;
    for (lib_publish_directory, app_declares_the_peer) in [(false, true), (true, false)] {
        for (dir, args) in [("packages/app", &[][..]), ("", &["--recursive"][..])] {
            let project = optional_peer_workspace(lib_publish_directory, app_declares_the_peer);
            install_in(&project, &mock, dir, args);
            assert_eq!(
                node_require(&project, "packages/app", "@fixture/lib"),
                "lib+theme",
                "publish directory: {lib_publish_directory}, app declares the peer: \
                 {app_declares_the_peer}, install in {dir:?} with {args:?}",
            );
        }
    }
}

#[tokio::test]
async fn an_omitted_dev_dependency_leaves_its_name_to_a_required_workspace_peer() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "omitted-dev-peer",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "a",
                r#"{ "name": "@fixture/a", "version": "1.0.0" }"#,
                "module.exports = 'a';\n",
            ),
            (
                "b",
                r#"{ "name": "@fixture/b", "version": "1.0.0", "publishConfig": { "directory": "dist" } }"#,
                "",
            ),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "devDependencies": { "@fixture/a": "link:../b" },
  "peerDependencies": { "@fixture/a": "workspace:*" }
}"#,
                "",
            ),
        ],
    );
    project.write_file("packages/b/dist/index.js", "module.exports = 'b';\n");

    install_in(&project, &mock, "", &["--recursive"]);
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/a"),
        "b",
        "the declared dev dependency holds the name",
    );

    install_in(&project, &mock, "", &["--recursive", "--omit", "dev"]);
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/a"),
        "a",
        "with dev dependencies left out, the required peer holds the name",
    );
}

#[tokio::test]
async fn an_own_workspace_peer_never_replaces_a_package_the_linker_installed() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "shared-tokens", "version": "2.0.0" }),
        &[("index.js", b"module.exports = 'registry-tokens';\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "uses-tokens",
            "version": "1.0.0",
            "dependencies": { "shared-tokens": "2.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = 'uses+' + require('shared-tokens');\n",
        )],
    )
    .await;
    let project = TempProject::empty(
        r#"{
  "name": "hoisted-own-peer",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "tokens",
                r#"{ "name": "shared-tokens", "version": "1.0.0" }"#,
                "module.exports = 'workspace-tokens';\n",
            ),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "uses-tokens": "1.0.0" },
  "peerDependencies": { "shared-tokens": "workspace:*" }
}"#,
                "",
            ),
        ],
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v1")
        .args(["install", "--recursive", "--linker", "hoisted"])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install");
    assert_install_succeeded(&output, "a hoisted recursive install");
    assert!(
        project
            .path()
            .join("packages/app/node_modules/shared-tokens")
            .symlink_metadata()
            .unwrap()
            .is_dir(),
        "the hoisted linker placed the registry package under the peer's name",
    );
    assert_eq!(
        node_require(&project, "packages/app", "uses-tokens"),
        "uses+registry-tokens",
        "the package the hoisted linker placed under the peer's name stays",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("not linking peer shared-tokens of @fixture/app"),
        "the skipped peer is reported:\n{stderr}",
    );
}

#[tokio::test]
async fn an_own_workspace_peer_must_satisfy_the_engines_its_member_requires() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "own-peer-engines",
  "version": "1.0.0",
  "private": true,
  "lpm": { "engineStrict": true },
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "native",
                r#"{ "name": "workspace-native", "version": "1.0.0", "engines": { "node": ">=999.0.0" } }"#,
                "module.exports = 'native';\n",
            ),
            (
                "core",
                r#"{
  "name": "@fixture/core",
  "version": "1.0.0",
  "peerDependencies": { "workspace-native": "workspace:*" }
}"#,
                "",
            ),
            (
                "theme",
                r#"{
  "name": "@fixture/theme",
  "version": "1.0.0",
  "peerDependencies": { "workspace-native": "workspace:*" },
  "peerDependenciesMeta": { "workspace-native": { "optional": true } }
}"#,
                "",
            ),
        ],
    );
    let install = |dir: &str| {
        let mut command = lpm_with_registry(&project, &mock.url());
        support::configure_fake_node(&mut command, &project, "20.0.0");
        command
            .current_dir(project.path().join(dir))
            .arg("install")
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install")
    };

    let required = install("packages/core");
    assert!(
        !required.status.success(),
        "a required workspace peer whose engines don't match fails the install",
    );
    let stderr = String::from_utf8_lossy(&required.stderr);
    assert!(
        stderr.contains("workspace-native@1.0.0") && stderr.contains(">=999.0.0"),
        "the failure names the member and its range:\n{stderr}",
    );

    let optional = install("packages/theme");
    assert_install_succeeded(
        &optional,
        "an optional workspace peer with mismatched engines",
    );
    assert!(
        !project
            .path()
            .join("packages/theme/node_modules/workspace-native")
            .exists(),
        "the optional peer with mismatched engines is left out",
    );
}

#[tokio::test]
async fn a_workspace_peer_the_project_imports_is_no_phantom_dependency() {
    let mock = MockRegistry::start().await;
    let project = mount_peer_workspace(&mock).await;
    for (dir, args) in [
        ("", &["--recursive"][..]),
        ("packages/core", &["--force"][..]),
    ] {
        let output = install_output(&project, &mock, dir, args);
        assert_install_succeeded(&output, &format!("install in {dir:?} with {args:?}"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("phantom"),
            "core imports its own declared peer; install in {dir:?} with {args:?}:\n{stderr}",
        );
    }
}

#[tokio::test]
async fn workspace_peers_resolve_under_every_store_and_linker() {
    let mock = MockRegistry::start().await;
    for (label, store_version, linker) in [
        ("v1 store", Some("v1"), None),
        ("v3 store", Some("v3"), None),
        ("hoisted linker", None, Some("hoisted")),
    ] {
        let project = mount_peer_workspace(&mock).await;
        for dir in ["", "packages/core"] {
            let mut command = lpm_with_registry(&project, &mock.url());
            if let Some(store_version) = store_version {
                command.env("LPM_STORE_VERSION", store_version);
            }
            command
                .current_dir(project.path().join(dir))
                .arg("install")
                .args(INSTALL_FLAGS);
            if dir.is_empty() {
                command.arg("--recursive");
            } else {
                command.arg("--force");
            }
            if let Some(linker) = linker {
                command.args(["--linker", linker]);
            }
            let output = command.output().expect("run install");
            assert_install_succeeded(&output, &format!("{label}: install in {dir:?}"));
            assert_eq!(
                node_require(&project, "packages/core", "@fixture/tokens"),
                "tokens",
                "{label}: install in {dir:?}",
            );
            assert_eq!(
                node_require(&project, "packages/app", "@fixture/library"),
                "library+core+tokens",
                "{label}: install in {dir:?}",
            );
        }
    }
}

#[tokio::test]
async fn workspace_links_survive_refreshing_patched_packages_for_the_dev_entrypoint() {
    let mock = MockRegistry::start().await;
    let probe_manifest = serde_json::json!({
        "name": "probe-tool",
        "version": "1.0.0",
        "bin": { "probe-bin": "bin/probe.js" }
    });
    let probe_files: &[(&str, &[u8])] = &[(
        "bin/probe.js",
        b"#!/usr/bin/env node\nconsole.log('probe-ran');\n",
    )];
    let probe_integrity = compute_integrity(&make_tarball_from_pkg_json(
        probe_manifest.clone(),
        probe_files,
    ));
    mock.with_manifest_package(probe_manifest, probe_files)
        .await;
    let project = TempProject::empty(
        r#"{
  "name": "dev-patch-links",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0", "publishConfig": { "directory": "build" } }"#,
    );
    project.write_file(
        "packages/lib/build/index.js",
        "module.exports = 'built-lib';\n",
    );
    project.write_file(
        "packages/app/package.json",
        &serde_json::json!({
            "name": "@fixture/app",
            "version": "1.0.0",
            "scripts": { "dev": "probe-bin" },
            "dependencies": { "@fixture/lib": "workspace:*", "probe-tool": "1.0.0" },
            "lpm": {
                "patchedDependencies": {
                    "probe-tool@1.0.0": {
                        "path": "patches/probe-tool@1.0.0.patch",
                        "originalIntegrity": probe_integrity,
                    }
                }
            }
        })
        .to_string(),
    );
    project.write_file(
        "packages/app/patches/probe-tool@1.0.0.patch",
        "diff --git a/patched.js b/patched.js\n\
         new file mode 100644\n\
         --- /dev/null\n\
         +++ b/patched.js\n\
         @@ -0,0 +1 @@\n\
         +module.exports = 'patched';\n",
    );

    let output = lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/app"))
        .args(["dev", "--no-open", "--no-dashboard"])
        .output()
        .expect("run dev");
    assert_install_succeeded(&output, "dev installs and runs the patched entrypoint");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("probe-ran"),
        "{}",
        String::from_utf8_lossy(&output.stdout),
    );
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/lib"),
        "built-lib",
        "the publish-directory link survives the patched-package refresh",
    );
}

#[tokio::test]
async fn a_peer_only_member_installs_offline_without_a_lockfile() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "peer-only-offline",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "provider",
                r#"{ "name": "@fixture/provider", "version": "1.0.0" }"#,
                "module.exports = 'provider';\n",
            ),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "peerDependencies": { "@fixture/provider": "workspace:*" }
}"#,
                "",
            ),
        ],
    );

    install_in(&project, &mock, "packages/app", &["--offline"]);
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/provider"),
        "provider"
    );
}

#[tokio::test]
async fn member_installs_leave_the_roots_node_modules_to_the_roots_own_install() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "root-takes-over",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "@fixture/y": "workspace:*" }
}"#,
    );
    for (member, value) in [("x", "x"), ("other", "other")] {
        project.write_file(
            &format!("packages/{member}/package.json"),
            &format!(
                r#"{{ "name": "@fixture/{member}", "version": "1.0.0", "publishConfig": {{ "directory": "dist" }} }}"#
            ),
        );
        project.write_file(
            &format!("packages/{member}/dist/index.js"),
            &format!("module.exports = '{value}';\n"),
        );
    }
    write_members(
        &project,
        &[
            (
                "y",
                r#"{
  "name": "@fixture/y",
  "version": "1.0.0",
  "dependencies": { "@fixture/x": "workspace:*" }
}"#,
                "module.exports = 'y+' + require('@fixture/x');\n",
            ),
            (
                "m1",
                r#"{
  "name": "@fixture/m1",
  "version": "1.0.0",
  "dependencies": { "@fixture/x": "workspace:*" }
}"#,
                "",
            ),
            (
                "m2",
                r#"{
  "name": "@fixture/m2",
  "version": "1.0.0",
  "dependencies": { "@fixture/x": "link:../other" }
}"#,
                "",
            ),
        ],
    );
    let root_x = project.path().join("node_modules/@fixture/x");
    let root_y = project.path().join("node_modules/@fixture/y");

    install_in(&project, &mock, "packages/m1", &[]);
    assert!(
        root_x.symlink_metadata().is_err(),
        "a member's install links nothing in the root's node_modules"
    );

    install_in(&project, &mock, "", &["--no-recursive", "--force"]);
    let after_root = std::fs::canonicalize(&root_y).unwrap();
    assert_eq!(
        after_root,
        std::fs::canonicalize(project.path().join("packages/y")).unwrap(),
        "the root's own install links the member it declares",
    );
    assert!(
        root_x.symlink_metadata().is_err(),
        "x is y's dependency, which y's own install links"
    );
    assert_eq!(
        std::fs::canonicalize(project.path().join("packages/y/node_modules/@fixture/x")).unwrap(),
        std::fs::canonicalize(project.path().join("packages/x/dist")).unwrap(),
    );

    install_in(&project, &mock, "packages/m2", &[]);
    assert_eq!(
        std::fs::canonicalize(&root_y).unwrap(),
        after_root,
        "a link the root's own install made is the root's",
    );
    assert!(root_x.symlink_metadata().is_err());
}

#[tokio::test]
async fn the_peer_takes_the_name_an_omitted_dev_declaration_leaves() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "omitted-dev-lockfile",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "provider",
                r#"{ "name": "@fixture/provider", "version": "1.0.0" }"#,
                "module.exports = 'provider';\n",
            ),
            (
                "child",
                r#"{ "name": "@fixture/child", "version": "1.0.0" }"#,
                "module.exports = 'child';\n",
            ),
            (
                "other",
                r#"{
  "name": "@fixture/other",
  "version": "1.0.0",
  "dependencies": { "@fixture/child": "workspace:*" }
}"#,
                "module.exports = 'other+' + require('@fixture/child');\n",
            ),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "devDependencies": { "@fixture/provider": "link:../other" },
  "peerDependencies": { "@fixture/provider": "workspace:*" }
}"#,
                "",
            ),
        ],
    );

    install_in(&project, &mock, "packages/app", &["--omit", "dev"]);
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/provider"),
        "provider",
        "--omit dev: the peer takes the name"
    );

    install_in(&project, &mock, "packages/app", &[]);
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/provider"),
        "other+child",
        "a default install links the declared member, which finds its own workspace dependency"
    );
}

#[tokio::test]
async fn an_own_workspace_peer_holds_its_name_against_a_dependencys_alias() {
    let mock = MockRegistry::start().await;
    for (dir, args) in [("packages/app", &[][..]), ("", &["--recursive"][..])] {
        let project = TempProject::empty(
            r#"{
  "name": "peer-over-alias",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
        );
        write_members(
            &project,
            &[
                (
                    "provider",
                    r#"{ "name": "@fixture/provider", "version": "1.0.0" }"#,
                    "module.exports = 'provider';\n",
                ),
                (
                    "other",
                    r#"{ "name": "@fixture/other", "version": "1.0.0" }"#,
                    "module.exports = 'other';\n",
                ),
                (
                    "lib",
                    r#"{
  "name": "@fixture/lib",
  "version": "1.0.0",
  "dependencies": { "@fixture/provider": "link:../other" }
}"#,
                    "module.exports = 'lib+' + require('@fixture/provider');\n",
                ),
                (
                    "app",
                    r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/lib": "workspace:*" },
  "peerDependencies": { "@fixture/provider": "workspace:*" }
}"#,
                    "",
                ),
            ],
        );

        install_in(&project, &mock, dir, args);
        assert_eq!(
            node_require(&project, "packages/app", "@fixture/provider"),
            "provider",
            "the app's own peer; install in {dir:?} with {args:?}",
        );
        assert_eq!(
            node_require(&project, "packages/app", "@fixture/lib"),
            "lib+other",
            "lib's own alias; install in {dir:?} with {args:?}",
        );
    }
}

#[tokio::test]
async fn an_own_workspace_peer_finds_its_own_workspace_dependencies() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "peer-closure",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "x",
                r#"{ "name": "@fixture/x", "version": "1.0.0" }"#,
                "module.exports = 'x';\n",
            ),
            (
                "provider",
                r#"{
  "name": "@fixture/provider",
  "version": "1.0.0",
  "dependencies": { "@fixture/x": "workspace:*" }
}"#,
                "module.exports = 'provider+' + require('@fixture/x');\n",
            ),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "peerDependencies": { "@fixture/provider": "workspace:*" }
}"#,
                "",
            ),
        ],
    );

    install_in(&project, &mock, "packages/app", &[]);
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/provider"),
        "provider+x"
    );
}

#[tokio::test]
async fn an_optional_workspace_peer_with_mismatched_engines_is_left_out_of_a_consumers_install() {
    let mock = MockRegistry::start().await;
    for store_version in ["v1", "v2", "v3"] {
        for omit_optional in [false, true] {
            let project = TempProject::empty(
                r#"{
  "name": "optional-peer-engines",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
            );
            write_members(
                &project,
                &[
                    (
                        "native",
                        r#"{ "name": "@fixture/native", "version": "1.0.0", "engines": { "node": ">=999.0.0" } }"#,
                        "module.exports = 'native';\n",
                    ),
                    (
                        "lib",
                        r#"{
  "name": "@fixture/lib",
  "version": "1.0.0",
  "publishConfig": { "directory": "build" },
  "peerDependencies": { "@fixture/native": "workspace:*" },
  "peerDependenciesMeta": { "@fixture/native": { "optional": true } }
}"#,
                        "",
                    ),
                    (
                        "app",
                        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/lib": "workspace:*" }
}"#,
                        "",
                    ),
                ],
            );
            project.write_file("packages/lib/build/index.js", "module.exports = 'lib';\n");
            for step in ["cold", "warm", "frozen", "offline"] {
                let mut command = lpm_with_registry(&project, &mock.url());
                support::configure_fake_node(&mut command, &project, "20.0.0");
                command
                    .env("LPM_STORE_VERSION", store_version)
                    .current_dir(project.path().join("packages/app"))
                    .arg("install")
                    .args(INSTALL_FLAGS);
                if omit_optional {
                    command.args(["--omit", "optional"]);
                }
                match step {
                    "frozen" => {
                        command.arg("--frozen-lockfile");
                    }
                    "offline" => {
                        command.arg("--offline");
                    }
                    _ => {}
                }
                let output = command.output().expect("run install");
                let context =
                    format!("{store_version}, omit optional: {omit_optional}, {step} install");
                assert_install_succeeded(&output, &context);
                assert_eq!(
                    node_require(&project, "packages/app", "@fixture/lib"),
                    "lib",
                    "{context}: the consumer is linked"
                );
                assert!(
                    !resolves_from_real_path(
                        &project,
                        "packages/app",
                        "@fixture/lib",
                        "@fixture/native"
                    ),
                    "{context}: the left-out optional peer doesn't resolve from the consumer",
                );
            }
        }
    }
}

#[tokio::test]
async fn an_optional_workspace_peer_a_consumer_also_declares_optional_is_left_out_with_omit_optional()
 {
    let mock = MockRegistry::start().await;
    for store_version in ["v1", "v2", "v3"] {
        for (dir, args) in [("packages/app", &[][..]), ("", &["--recursive"][..])] {
            let project = TempProject::empty(
                r#"{
  "name": "optional-peer-declared-optional",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
            );
            write_members(
                &project,
                &[
                    (
                        "native",
                        r#"{ "name": "@fixture/native", "version": "1.0.0", "engines": { "node": ">=999.0.0" } }"#,
                        "module.exports = 'native';\n",
                    ),
                    (
                        "lib",
                        r#"{
  "name": "@fixture/lib",
  "version": "1.0.0",
  "peerDependencies": { "@fixture/native": "workspace:*" },
  "peerDependenciesMeta": { "@fixture/native": { "optional": true } }
}"#,
                        "let native;\ntry { native = require('@fixture/native'); } catch (error) { native = 'none'; }\nmodule.exports = 'lib+' + native;\n",
                    ),
                    (
                        "app",
                        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/lib": "workspace:*" },
  "optionalDependencies": { "@fixture/native": "workspace:*" }
}"#,
                        "",
                    ),
                ],
            );
            for step in ["cold", "warm", "frozen", "offline"] {
                let mut command = lpm_with_registry(&project, &mock.url());
                support::configure_fake_node(&mut command, &project, "20.0.0");
                command
                    .env("LPM_STORE_VERSION", store_version)
                    .current_dir(project.path().join(dir))
                    .arg("install")
                    .args(INSTALL_FLAGS)
                    .args(args)
                    .args(["--omit", "optional"]);
                match step {
                    "frozen" => {
                        command.arg("--frozen-lockfile");
                    }
                    "offline" => {
                        command.arg("--offline");
                    }
                    _ => {}
                }
                let output = command.output().expect("run install");
                let context = format!("{store_version}, {dir:?} {args:?}, {step} install");
                assert_install_succeeded(&output, &context);
                assert_eq!(
                    node_require(&project, "packages/app", "@fixture/lib"),
                    "lib+none",
                    "{context}: the omitted optional peer isn't installed for the consumer",
                );
            }
        }
    }
}

#[tokio::test]
async fn an_offline_install_leaving_out_optional_dependencies_keeps_a_members_workspace_peer() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "offline-omit-optional-peer",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "core",
                r#"{ "name": "@fixture/core", "version": "1.0.0" }"#,
                "module.exports = 'core';\n",
            ),
            (
                "lib",
                r#"{
  "name": "@fixture/lib",
  "version": "1.0.0",
  "peerDependencies": { "@fixture/core": "workspace:*" }
}"#,
                "module.exports = require('@fixture/core');\n",
            ),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/lib": "workspace:*" }
}"#,
                "",
            ),
        ],
    );
    for (step, extra) in [("online", &[][..]), ("offline", &["--offline"][..])] {
        let output = lpm_with_registry(&project, &mock.url())
            .current_dir(project.path().join("packages/app"))
            .arg("install")
            .args(INSTALL_FLAGS)
            .args(["--omit", "optional"])
            .args(extra)
            .output()
            .expect("run install");
        assert_install_succeeded(&output, step);
        let required = std::process::Command::new("node")
            .current_dir(project.path().join("packages/app"))
            .args(["-e", "process.stdout.write(require('@fixture/lib'))"])
            .output()
            .expect("run node");
        assert_eq!(
            String::from_utf8_lossy(&required.stdout),
            "core",
            "{step}: lib finds its required workspace peer\n{}",
            String::from_utf8_lossy(&required.stderr)
        );
    }
}

#[tokio::test]
async fn a_catalog_peer_missing_from_the_catalogs_fails_no_consumer_install() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "catalog-peer-missing",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "provider",
                r#"{ "name": "@fixture/provider", "version": "1.0.0" }"#,
                "module.exports = 'provider';\n",
            ),
            (
                "lib",
                r#"{
  "name": "@fixture/lib",
  "version": "1.0.0",
  "peerDependencies": { "@fixture/provider": "catalog:" }
}"#,
                "module.exports = 'lib';\n",
            ),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/lib": "workspace:*" }
}"#,
                "",
            ),
        ],
    );

    let lib = install_output(&project, &mock, "packages/lib", &[]);
    assert_install_succeeded(&lib, "the declaring member's install");
    assert!(
        String::from_utf8_lossy(&lib.stderr).contains("not linking peer @fixture/provider"),
        "{}",
        String::from_utf8_lossy(&lib.stderr),
    );
    install_in(&project, &mock, "packages/app", &[]);
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/lib"),
        "lib"
    );
}

#[tokio::test]
async fn a_peer_the_project_also_links_as_a_dev_dependency_keeps_that_link_with_dev_left_out() {
    let mock = MockRegistry::start().await;
    for store_version in ["v1", "v2"] {
        let project = mount_peer_workspace(&mock).await;
        let output = lpm_with_registry(&project, &mock.url())
            .env("LPM_STORE_VERSION", store_version)
            .current_dir(project.path().join("packages/library"))
            .args(["install", "--omit", "dev"])
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install");
        assert_install_succeeded(&output, store_version);
        assert_eq!(
            node_require(&project, "packages/library", "@fixture/core"),
            "core+tokens",
            "{store_version}: core, both library's peer and its devDependency, keeps \
             the dependency's link and what it resolves",
        );
    }
}

#[tokio::test]
async fn a_root_peer_naming_no_member_is_reported_once() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "root-missing-peer",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "peerDependencies": { "@fixture/gone": "workspace:*" }
}"#,
    );
    write_members(
        &project,
        &[(
            "core",
            r#"{ "name": "@fixture/core", "version": "1.0.0" }"#,
            "module.exports = 'core';\n",
        )],
    );
    let warning = "not linking peer @fixture/gone";

    install_in(&project, &mock, "", &["--recursive"]);
    let forced = install_output(&project, &mock, "", &["--recursive", "--force"]);
    assert_install_succeeded(&forced, "a forced recursive install");
    assert_eq!(
        String::from_utf8_lossy(&forced.stderr)
            .matches(warning)
            .count(),
        1,
        "{}",
        String::from_utf8_lossy(&forced.stderr),
    );

    let up_to_date = install_output(&project, &mock, "", &["--recursive"]);
    assert_install_succeeded(&up_to_date, "an up-to-date recursive install");
    assert_eq!(
        String::from_utf8_lossy(&up_to_date.stderr)
            .matches(warning)
            .count(),
        0,
        "an install with nothing to do doesn't report it again:\n{}",
        String::from_utf8_lossy(&up_to_date.stderr),
    );

    let json = install_output(&project, &mock, "", &["--recursive", "--force", "--json"]);
    assert_install_succeeded(&json, "a forced recursive --json install");
    assert_eq!(
        String::from_utf8_lossy(&json.stderr)
            .matches(warning)
            .count(),
        0,
        "{}",
        String::from_utf8_lossy(&json.stderr),
    );
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let reported: usize = report["targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|target| target["warnings"].as_array())
        .flatten()
        .filter(|text| text.as_str().is_some_and(|text| text.contains(warning)))
        .count();
    assert_eq!(reported, 1, "{report}");
}

#[tokio::test]
async fn a_json_install_that_fails_still_reports_its_workspace_peer_warnings() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "failing-json-install",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[(
            "app",
            r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "fixture-absent-package": "1.0.0" },
  "peerDependencies": { "@fixture/gone": "workspace:*" }
}"#,
            "",
        )],
    );

    let output = install_output(&project, &mock, "packages/app", &["--json"]);
    assert!(
        !output.status.success(),
        "the missing registry package fails the install"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("not linking peer @fixture/gone"),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[tokio::test]
async fn a_dev_and_peer_member_left_out_with_dev_still_finds_its_workspace_dependencies() {
    let mock = MockRegistry::start().await;
    for store_version in ["v1", "v2"] {
        let project = TempProject::empty(
            r#"{
  "name": "dev-peer-closure",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
        );
        write_members(
            &project,
            &[
                (
                    "b",
                    r#"{ "name": "@fixture/b", "version": "1.0.0" }"#,
                    "module.exports = 'b';\n",
                ),
                (
                    "a",
                    r#"{
  "name": "@fixture/a",
  "version": "1.0.0",
  "dependencies": { "@fixture/b": "workspace:*" }
}"#,
                    "module.exports = 'a+' + require('@fixture/b');\n",
                ),
                (
                    "p",
                    r#"{
  "name": "@fixture/p",
  "version": "1.0.0",
  "devDependencies": { "@fixture/a": "workspace:*" },
  "peerDependencies": { "@fixture/a": "workspace:*" }
}"#,
                    "",
                ),
            ],
        );
        let output = lpm_with_registry(&project, &mock.url())
            .env("LPM_STORE_VERSION", store_version)
            .current_dir(project.path().join("packages/p"))
            .args(["install", "--omit", "dev"])
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install");
        assert_install_succeeded(&output, store_version);
        assert_eq!(
            node_require(&project, "packages/p", "@fixture/a"),
            "a+b",
            "{store_version}",
        );
    }
}

#[tokio::test]
async fn strict_import_checks_count_own_workspace_peers_as_installed() {
    let mock = MockRegistry::start().await;
    let project = mount_peer_workspace(&mock).await;
    project.write_file(
        "packages/core/package.json",
        r#"{
  "name": "@fixture/core",
  "version": "1.0.0",
  "dependencies": { "app-only": "1.0.0" },
  "peerDependencies": { "@fixture/tokens": "workspace:*" },
  "lpm": { "strictDeps": "strict" }
}"#,
    );

    let output = install_output(&project, &mock, "packages/core", &[]);
    assert_install_succeeded(&output, "a strict member install");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("will fail at runtime"), "{stderr}");
    assert_eq!(
        node_require(&project, "packages/core", "@fixture/tokens"),
        "tokens"
    );
}

#[tokio::test]
async fn installs_that_print_no_json_report_still_show_workspace_peer_warnings() {
    let mock = MockRegistry::start().await;
    mount_registry_packages(&mock, &[("app-only", "1.0.0")]).await;
    let project = TempProject::empty(
        r#"{
  "name": "embedded-install-warnings",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    let app_manifest = r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "app-only": "1.0.0" },
  "peerDependencies": { "@fixture/gone": "workspace:*" }
}"#;
    write_members(&project, &[("app", app_manifest, "")]);
    let warning = "not linking peer @fixture/gone";

    let tidy = lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/app"))
        .args(["tidy", "--fix", "--json"])
        .output()
        .expect("run tidy");
    let tidy_report: serde_json::Value = serde_json::from_slice(&tidy.stdout)
        .unwrap_or_else(|error| panic!("stdout is one JSON report: {error}"));
    assert_eq!(
        tidy_report["fixed"], true,
        "tidy removed the unused dependency and reinstalled: {tidy_report}",
    );
    assert!(
        String::from_utf8_lossy(&tidy.stderr).contains(warning),
        "{}",
        String::from_utf8_lossy(&tidy.stderr),
    );

    remove_installed_trees(&project, &["", "packages/app"]);
    project.write_file("packages/app/package.json", app_manifest);
    let spike = lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/app"))
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_EXPERIMENTAL_INSTALLER_SPIKE", "1")
        .env("LPM_INSTALLER_SPIKE_BENCHMARK_ONLY", "1")
        .env("LPM_INSTALLER_SPIKE_GRAPH", "resolve-worklist")
        .env("LPM_INSTALLER_SPIKE_PARITY", "deny")
        .args(["install", "--json", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run experimental install");
    assert_install_succeeded(&spike, "the experimental installer");
    let report: serde_json::Value = serde_json::from_slice(&spike.stdout)
        .unwrap_or_else(|error| panic!("stdout is one JSON report: {error}"));
    assert_eq!(report["experimental"], "installer-spike", "{report}");
    assert!(
        report["warnings"]
            .as_array()
            .is_some_and(|warnings| warnings
                .iter()
                .any(|text| text.as_str().is_some_and(|text| text.contains(warning)))),
        "{report}",
    );
}

/// The workspace lockfile's version, and whether it records
/// `zz-peer-consumer`'s peer edge as optional.
fn workspace_peer_consumer_edge(project: &TempProject) -> (u32, bool) {
    let lockfile =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
            .expect("the workspace lockfile parses");
    let consumer = lockfile
        .workspace_packages
        .values()
        .chain(lockfile.packages.iter())
        .find(|package| package.name == "zz-peer-consumer")
        .expect("the consumer is locked");
    assert_eq!(consumer.peer_edges.len(), 1, "{consumer:?}");
    (
        lockfile.metadata.lockfile_version,
        consumer.peer_edges[0].optional,
    )
}

#[tokio::test]
async fn a_workspace_lockfile_from_before_optional_peer_edges_takes_a_member_with_an_optional_peer()
{
    let mock = MockRegistry::start().await;
    for manifest in [
        serde_json::json!({ "name": "zz-host", "version": "1.0.0" }),
        serde_json::json!({
            "name": "zz-plugin",
            "version": "1.0.0",
            "peerDependencies": { "zz-host": "^1.0.0" }
        }),
        serde_json::json!({
            "name": "zz-peer-consumer",
            "version": "1.0.0",
            "peerDependencies": { "zz-root-optional": "^1.0.0" },
            "peerDependenciesMeta": { "zz-root-optional": { "optional": true } }
        }),
        serde_json::json!({ "name": "zz-root-optional", "version": "1.0.0" }),
    ] {
        mock.with_manifest_package(manifest, &[]).await;
    }
    for aged_version in [13, 14] {
        for (mode, dir, args) in [
            ("member", "packages/two", &[][..]),
            ("recursive", ".", &["--recursive"][..]),
        ] {
            let context = format!("version {aged_version}, {mode} install");
            let project = TempProject::empty(
                r#"{
  "name": "older-workspace-lockfile",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
            );
            write_members(
                &project,
                &[
                    (
                        "one",
                        r#"{
  "name": "@fixture/one",
  "version": "1.0.0",
  "dependencies": { "zz-plugin": "1.0.0", "zz-host": "1.0.0" }
}"#,
                        "",
                    ),
                    (
                        "two",
                        r#"{
  "name": "@fixture/two",
  "version": "1.0.0",
  "dependencies": { "zz-host": "1.0.0" }
}"#,
                        "",
                    ),
                ],
            );
            install_in(&project, &mock, ".", &["--recursive"]);
            let path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
            let mut lockfile = lpm_lockfile::Lockfile::read_from_file(&path).unwrap();
            as_written_at(&mut lockfile, aged_version);
            project.write_file(lpm_lockfile::LOCKFILE_NAME, &lockfile.to_toml().unwrap());
            project.write_file(
                "packages/two/package.json",
                r#"{
  "name": "@fixture/two",
  "version": "1.0.0",
  "dependencies": { "zz-host": "1.0.0", "zz-peer-consumer": "1.0.0" },
  "optionalDependencies": { "zz-root-optional": "1.0.0" }
}"#,
            );

            for attempt in ["first", "second"] {
                let output = install_output(&project, &mock, dir, args);
                assert_install_succeeded(&output, &format!("{context}, {attempt} attempt"));
                assert_eq!(
                    workspace_peer_consumer_edge(&project),
                    (14, true),
                    "{context}, {attempt} attempt: packages/one's unflagged peer edges hold the \
                     union at 14, and packages/two keeps the optional edge it resolved"
                );
            }

            install_in(&project, &mock, ".", &["--recursive", "--force"]);
            assert_eq!(
                workspace_peer_consumer_edge(&project),
                (lpm_lockfile::LOCKFILE_VERSION, true),
                "{context}: resolving every importer again records the edge"
            );
        }
    }
}

#[tokio::test]
async fn a_project_with_a_lockfile_becomes_a_workspace_with_a_valid_lockfile() {
    let mock = MockRegistry::start().await;
    for manifest in [
        serde_json::json!({ "name": "zz-host", "version": "1.0.0" }),
        serde_json::json!({
            "name": "zz-plugin",
            "version": "1.0.0",
            "peerDependencies": { "zz-host": "^1.0.0" }
        }),
        serde_json::json!({ "name": "zz-app-dep", "version": "1.0.0" }),
    ] {
        mock.with_manifest_package(manifest, &[]).await;
    }
    for aged_version in [lpm_lockfile::LOCKFILE_VERSION, 13, 14] {
        let context = format!("version {aged_version}");
        let project = TempProject::empty(
            r#"{
  "name": "becomes-a-workspace",
  "version": "1.0.0",
  "private": true,
  "dependencies": { "zz-plugin": "1.0.0", "zz-host": "1.0.0" }
}"#,
        );
        install_in(&project, &mock, ".", &[]);
        let path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
        let mut lockfile = lpm_lockfile::Lockfile::read_from_file(&path).unwrap();
        as_written_at(&mut lockfile, aged_version);
        project.write_file(lpm_lockfile::LOCKFILE_NAME, &lockfile.to_toml().unwrap());

        project.write_file(
            "package.json",
            r#"{
  "name": "becomes-a-workspace",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "zz-plugin": "1.0.0", "zz-host": "1.0.0" }
}"#,
        );
        write_members(
            &project,
            &[(
                "app",
                r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "zz-app-dep": "1.0.0" } }"#,
                "",
            )],
        );
        let output = install_output(&project, &mock, ".", &["--recursive"]);
        assert_install_succeeded(&output, &format!("{context}: the first workspace install"));
        let union = lpm_lockfile::Lockfile::read_from_file(&path).expect("the union parses");
        assert!(
            union.packages.is_empty() && !union.workspace_packages.is_empty(),
            "{context}: the root's rows join the workspace union\n{}",
            project.read_file(lpm_lockfile::LOCKFILE_NAME)
        );

        project.write_file(
            "package.json",
            r#"{
  "name": "becomes-a-workspace",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "zz-host": "1.0.0" }
}"#,
        );
        let output = install_output(&project, &mock, ".", &["--recursive"]);
        assert_install_succeeded(
            &output,
            &format!("{context}: after the root drops a dependency"),
        );
    }
}

/// Remove what earlier installs left in `dirs`, so the next install replays
/// the lockfile instead of finding the tree up to date.
/// Relabel `lockfile` as an LPM writing `lockfile_version` wrote it: no
/// row an older writer resolved flags an optional peer edge.
fn as_written_at(lockfile: &mut lpm_lockfile::Lockfile, lockfile_version: u32) {
    if lockfile_version < lpm_lockfile::LOCKFILE_VERSION {
        lockfile
            .set_lockfile_version(
                lockfile_version.min(lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES),
            )
            .unwrap();
    }
    lockfile.set_lockfile_version(lockfile_version).unwrap();
}

fn clear_install_state(project: &TempProject, dirs: &[&str]) {
    for dir in dirs {
        for state in ["node_modules", ".lpm"] {
            let path = project.path().join(dir).join(state);
            if path.exists() {
                std::fs::remove_dir_all(&path).expect("remove install state");
            }
        }
    }
}

async fn mount_package_for_another_os(mock: &MockRegistry) {
    mock.with_manifest_package(
        serde_json::json!({
            "name": "zz-other-os",
            "version": "1.0.0",
            "os": ["__lpm_no_such_os__"]
        }),
        &[],
    )
    .await;
}

#[tokio::test]
async fn an_optional_workspace_peer_stays_linked_when_an_unrelated_optional_dependency_is_skipped()
{
    let mock = MockRegistry::start().await;
    mount_package_for_another_os(&mock).await;
    for store_version in ["v1", "v2", "v3"] {
        for (lib_publish_directory, app_declares_the_peer) in
            [(false, false), (false, true), (true, false)]
        {
            let project = optional_peer_workspace(lib_publish_directory, app_declares_the_peer);
            let path = project.path().join("packages/app/package.json");
            let mut app: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            app["optionalDependencies"] = serde_json::json!({ "zz-other-os": "1.0.0" });
            project.write_file("packages/app/package.json", &app.to_string());
            for (step, args) in [
                ("cold", &[][..]),
                ("warm", &[][..]),
                ("frozen", &["--frozen-lockfile"][..]),
                ("offline", &["--offline"][..]),
            ] {
                let context = format!(
                    "{store_version} {step}, publish directory: {lib_publish_directory}, \
                     app declares the peer: {app_declares_the_peer}"
                );
                clear_install_state(&project, &[".", "packages/app"]);
                let output = lpm_with_registry(&project, &mock.url())
                    .current_dir(project.path().join("packages/app"))
                    .env("LPM_STORE_VERSION", store_version)
                    .arg("install")
                    .args(args)
                    .args(INSTALL_FLAGS)
                    .output()
                    .expect("run install");
                assert_install_succeeded(&output, &context);
                assert_eq!(
                    node_require(&project, "packages/app", "@fixture/lib"),
                    "lib+theme",
                    "{context}: skipping the other OS's package leaves lib's optional peer linked"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_members_optional_peer_keeps_the_workspace_roots_provider() {
    let mock = MockRegistry::start().await;
    let versions: Vec<(&str, serde_json::Value, Option<Vec<u8>>)> = ["1.0.0", "2.0.0"]
        .into_iter()
        .map(|version| {
            let tarball = make_tarball_from_pkg_json(
                serde_json::json!({ "name": "zz-prov", "version": version }),
                &[(
                    "index.js",
                    format!("module.exports = '{version}';\n").as_bytes(),
                )],
            );
            (version, serde_json::json!({}), Some(tarball))
        })
        .collect();
    mock.mount_full_package_metadata_routes("zz-prov", "2.0.0", &versions)
        .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "zz-opt-consumer",
            "version": "1.0.0",
            "peerDependencies": { "zz-prov": "^2.0.0" },
            "peerDependenciesMeta": { "zz-prov": { "optional": true } }
        }),
        &[(
            "index.js",
            b"let provider;\ntry { provider = require('zz-prov'); } catch (error) { provider = 'missing'; }\nmodule.exports = provider;\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "zz-mid",
            "version": "1.0.0",
            "dependencies": { "zz-prov": "1.0.0" }
        }),
        &[],
    )
    .await;
    mount_package_for_another_os(&mock).await;

    // Only a recursive install that includes the root reconciles a member's
    // peers with the root's providers.
    for (skipped_dependency, omit_optional) in [(false, false), (true, false), (false, true)] {
        {
            let context = format!(
                "a skipped optional dependency: {skipped_dependency}, --omit optional: \
                 {omit_optional}"
            );
            let project = TempProject::empty(
                r#"{
  "name": "root-provided-optional-peer",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "zz-prov": "2.0.0" }
}"#,
            );
            let mut app = serde_json::json!({
                "name": "@fixture/app",
                "version": "1.0.0",
                "dependencies": { "zz-opt-consumer": "1.0.0", "zz-mid": "1.0.0" }
            });
            if skipped_dependency {
                app["optionalDependencies"] = serde_json::json!({ "zz-other-os": "1.0.0" });
            }
            project.write_file("packages/app/package.json", &app.to_string());
            let mut args = vec!["--recursive"];
            if omit_optional {
                args.extend(["--omit", "optional"]);
            }
            for (attempt, replay) in [
                ("cold", &[][..]),
                ("warm", &[][..]),
                ("frozen", &["--frozen-lockfile"][..]),
                ("offline", &["--offline"][..]),
            ] {
                if attempt != "cold" {
                    clear_install_state(&project, &[".", "packages/app"]);
                }
                let output = install_output(&project, &mock, "", &[&args[..], replay].concat());
                assert_install_succeeded(&output, &format!("{context}, {attempt}"));
                assert_eq!(
                    node_require(&project, "packages/app", "zz-opt-consumer"),
                    "2.0.0",
                    "{context}, {attempt}: the root keeps its provider, so the optional peer binds to it"
                );
            }
        }
    }
}

async fn mount_manifests(mock: &MockRegistry, manifests: Vec<serde_json::Value>) {
    for manifest in manifests {
        mock.with_manifest_package(manifest, &[]).await;
    }
}

/// `packages/one` holds a peer edge, `packages/two` and the root none.
fn workspace_with_one_peer_edge() -> TempProject {
    let project = TempProject::empty(
        r#"{
  "name": "older-workspace-lockfile",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "one",
                r#"{ "name": "@fixture/one", "version": "1.0.0", "dependencies": { "zz-plugin": "1.0.0", "zz-host": "1.0.0" } }"#,
                "",
            ),
            (
                "two",
                r#"{ "name": "@fixture/two", "version": "1.0.0", "dependencies": { "zz-host": "1.0.0" } }"#,
                "",
            ),
        ],
    );
    project
}

fn age_workspace_lockfile(project: &TempProject, lockfile_version: u32) {
    let path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
    let mut lockfile = lpm_lockfile::Lockfile::read_from_file(&path).unwrap();
    as_written_at(&mut lockfile, lockfile_version);
    project.write_file(lpm_lockfile::LOCKFILE_NAME, &lockfile.to_toml().unwrap());
}

#[tokio::test]
async fn an_unchanged_workspace_with_an_older_lockfile_is_up_to_date_on_the_next_install() {
    let mock = MockRegistry::start().await;
    mount_manifests(
        &mock,
        vec![
            serde_json::json!({ "name": "zz-host", "version": "1.0.0" }),
            serde_json::json!({
                "name": "zz-plugin",
                "version": "1.0.0",
                "peerDependencies": { "zz-host": "^1.0.0" }
            }),
        ],
    )
    .await;
    for aged_version in [13, 14] {
        let project = workspace_with_one_peer_edge();
        install_in(&project, &mock, ".", &["--recursive"]);
        age_workspace_lockfile(&project, aged_version);
        // Relabelling schema 13 as 14 changes the projections the first
        // install recorded, so the second records them again.
        let settling_installs = if aged_version == 13 { 2 } else { 1 };
        for _ in 0..settling_installs {
            install_in(&project, &mock, ".", &["--recursive"]);
        }
        let settled = project.read_file(lpm_lockfile::LOCKFILE_NAME);
        assert_eq!(
            lpm_lockfile::Lockfile::from_toml(&settled)
                .unwrap()
                .metadata
                .lockfile_version,
            lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
            "version {aged_version}: packages/one's peer edges hold the union at 14"
        );

        for (dir, args) in [
            (".", &["--recursive"][..]),
            ("packages/two", &[][..]),
            ("packages/one", &[][..]),
        ] {
            let output = lpm_with_registry(&project, &mock.url())
                .current_dir(project.path().join(dir))
                .arg("--json")
                .arg("install")
                .args(args)
                .args(INSTALL_FLAGS)
                .output()
                .expect("run install");
            assert_install_succeeded(&output, &format!("version {aged_version}, {dir}"));
            let report: serde_json::Value =
                serde_json::from_slice(&output.stdout).expect("one JSON report");
            let targets = report["targets"]
                .as_array()
                .cloned()
                .unwrap_or_else(|| vec![report.clone()]);
            for target in targets
                .iter()
                .filter(|target| target["no_dependencies"] != true)
            {
                assert_eq!(
                    target["up_to_date"], true,
                    "version {aged_version}, install in {dir}: nothing changed since the last install: {target}"
                );
            }
            assert_eq!(
                project.read_file(lpm_lockfile::LOCKFILE_NAME),
                settled,
                "version {aged_version}, install in {dir}"
            );
        }
    }
}

#[tokio::test]
async fn frozen_and_offline_installs_accept_an_older_union_after_the_root_resolves_again() {
    let mock = MockRegistry::start().await;
    mount_manifests(
        &mock,
        vec![
            serde_json::json!({ "name": "zz-host", "version": "1.0.0" }),
            serde_json::json!({
                "name": "zz-plugin",
                "version": "1.0.0",
                "peerDependencies": { "zz-host": "^1.0.0" }
            }),
            serde_json::json!({ "name": "zz-react", "version": "18.0.0" }),
            serde_json::json!({
                "name": "zz-react-consumer",
                "version": "1.0.0",
                "peerDependencies": { "zz-react": "^18.0.0" }
            }),
            serde_json::json!({
                "name": "zz-peer-consumer",
                "version": "1.0.0",
                "peerDependencies": { "zz-root-optional": "^1.0.0" },
                "peerDependenciesMeta": { "zz-root-optional": { "optional": true } }
            }),
            serde_json::json!({ "name": "zz-root-optional", "version": "1.0.0" }),
        ],
    )
    .await;
    let project = workspace_with_one_peer_edge();
    project.write_file(
        "package.json",
        r#"{
  "name": "older-workspace-lockfile",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "zz-react": "18.0.0" }
}"#,
    );
    project.write_file(
        "packages/two/package.json",
        r#"{
  "name": "@fixture/two",
  "version": "1.0.0",
  "dependencies": { "zz-host": "1.0.0", "zz-react-consumer": "1.0.0" },
  "lpm": { "autoInstallPeers": false }
}"#,
    );
    install_in(&project, &mock, ".", &["--recursive"]);
    age_workspace_lockfile(&project, 14);
    project.write_file(
        "package.json",
        r#"{
  "name": "older-workspace-lockfile",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "zz-react": "18.0.0", "zz-peer-consumer": "1.0.0" },
  "optionalDependencies": { "zz-root-optional": "1.0.0" }
}"#,
    );
    install_in(&project, &mock, ".", &["--recursive"]);
    let lockfile =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();
    assert_eq!(
        lockfile.metadata.lockfile_version,
        lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
        "packages/one's peer edges hold the union at 14"
    );
    assert!(
        lockfile.importers["packages/two"]
            .workspace_root_peer_providers_fingerprint
            .is_some(),
        "packages/two borrows the root's provider"
    );

    for args in [&["--frozen-lockfile"][..], &["--offline"][..]] {
        let output = install_output(&project, &mock, ".", &[&["--recursive"][..], args].concat());
        assert_install_succeeded(
            &output,
            &format!(
                "{args:?}: the members' root-provider fingerprints match the written lockfile"
            ),
        );
    }
}

#[tokio::test]
async fn a_workspace_lockfile_held_at_13_moves_on_once_its_unverified_native_row_is_gone() {
    use support::libc_native::{
        LIBC_NATIVE, LIBC_PARENT, LIBC_VERSION, age_lockfile_to_version_13_without_libc,
        mount_parent_with_native_build_for_another_libc,
    };

    let consumer_manifests = vec![
        serde_json::json!({ "name": "zz-host", "version": "1.0.0" }),
        serde_json::json!({
            "name": "zz-peer-consumer",
            "version": "1.0.0",
            "peerDependencies": { "zz-root-optional": "^1.0.0" },
            "peerDependenciesMeta": { "zz-root-optional": { "optional": true } }
        }),
        serde_json::json!({ "name": "zz-root-optional", "version": "1.0.0" }),
    ];
    let mock = MockRegistry::start().await;
    mount_parent_with_native_build_for_another_libc(&mock, 200).await;
    mount_manifests(&mock, consumer_manifests.clone()).await;
    let project = TempProject::empty(
        r#"{
  "name": "unverified-native-member",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "native",
                &format!(
                    r#"{{ "name": "@fixture/native", "version": "1.0.0", "dependencies": {{ "{LIBC_PARENT}": "{LIBC_VERSION}" }} }}"#
                ),
                "",
            ),
            (
                "two",
                r#"{ "name": "@fixture/two", "version": "1.0.0", "dependencies": { "zz-host": "1.0.0" } }"#,
                "",
            ),
        ],
    );
    install_in(&project, &mock, ".", &["--recursive", "--policy", "deny"]);
    age_lockfile_to_version_13_without_libc(&project);
    std::fs::remove_dir_all(project.cache_dir()).expect("drop cached registry metadata");
    mock.server().reset().await;
    mount_parent_with_native_build_for_another_libc(&mock, 500).await;
    // No document answers for the native build, so its row stays unverified.
    Mock::given(matchers::method("GET"))
        .and(matchers::path(format!("/{LIBC_NATIVE}")))
        .respond_with(ResponseTemplate::new(500))
        .with_priority(1)
        .mount(mock.server())
        .await;
    mount_manifests(&mock, consumer_manifests).await;

    project.write_file(
        "packages/native/package.json",
        r#"{ "name": "@fixture/native", "version": "1.0.0" }"#,
    );
    project.write_file(
        "packages/two/package.json",
        r#"{
  "name": "@fixture/two",
  "version": "1.0.0",
  "dependencies": { "zz-host": "1.0.0", "zz-peer-consumer": "1.0.0" },
  "optionalDependencies": { "zz-root-optional": "1.0.0" }
}"#,
    );
    install_in(
        &project,
        &mock,
        ".",
        &["--recursive", "--force", "--policy", "deny"],
    );

    assert_eq!(
        workspace_peer_consumer_edge(&project),
        (lpm_lockfile::LOCKFILE_VERSION, true),
        "no unverified row is left and every importer was resolved again:\n{}",
        project.read_file(lpm_lockfile::LOCKFILE_NAME)
    );
}

#[tokio::test]
async fn a_members_older_lockfile_without_peer_edges_keeps_the_unions_optional_peer_edges() {
    let mock = MockRegistry::start().await;
    mount_manifests(
        &mock,
        vec![
            serde_json::json!({ "name": "zz-host", "version": "1.0.0" }),
            serde_json::json!({
                "name": "zz-peer-consumer",
                "version": "1.0.0",
                "peerDependencies": { "zz-root-optional": "^1.0.0" },
                "peerDependenciesMeta": { "zz-root-optional": { "optional": true } }
            }),
            serde_json::json!({ "name": "zz-root-optional", "version": "1.0.0" }),
        ],
    )
    .await;
    let legacy_manifest = r#"{ "name": "@fixture/legacy", "version": "1.0.0", "dependencies": { "zz-host": "1.0.0" } }"#;
    let legacy = TempProject::empty(legacy_manifest);
    install_in(&legacy, &mock, ".", &[]);
    let mut legacy_lockfile =
        lpm_lockfile::Lockfile::read_from_file(&legacy.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();
    as_written_at(
        &mut legacy_lockfile,
        lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
    );

    let project = TempProject::empty(
        r#"{
  "name": "workspace-gains-a-legacy-member",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "zz-peer-consumer": "1.0.0" },
  "optionalDependencies": { "zz-root-optional": "1.0.0" }
}"#,
    );
    write_members(
        &project,
        &[(
            "app",
            r#"{ "name": "@fixture/app", "version": "1.0.0" }"#,
            "",
        )],
    );
    install_in(&project, &mock, ".", &["--recursive"]);
    assert_eq!(
        workspace_peer_consumer_edge(&project),
        (lpm_lockfile::LOCKFILE_VERSION, true)
    );

    project.write_file("packages/legacy/package.json", legacy_manifest);
    project.write_file(
        &format!("packages/legacy/{}", lpm_lockfile::LOCKFILE_NAME),
        &legacy_lockfile.to_toml().unwrap(),
    );
    install_in(&project, &mock, ".", &["--recursive"]);

    assert_eq!(
        workspace_peer_consumer_edge(&project),
        (lpm_lockfile::LOCKFILE_VERSION, true),
        "the member's own lockfile has no peer edge, so it doesn't hold the union back"
    );
}

#[tokio::test]
async fn a_workspace_without_dependencies_keeps_its_lockfile_and_installs_frozen() {
    let mock = MockRegistry::start().await;
    for (member, args) in [(false, &[][..]), (true, &["--no-recursive"][..])] {
        let context = format!("member: {member}, {args:?}");
        let project = TempProject::empty(
            r#"{
  "name": "workspace-without-dependencies",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
        );
        if member {
            write_members(
                &project,
                &[(
                    "one",
                    r#"{ "name": "@fixture/one", "version": "1.0.0" }"#,
                    "",
                )],
            );
        }
        install_in(&project, &mock, ".", args);
        let path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
        let written = std::fs::metadata(&path)
            .unwrap_or_else(|error| panic!("{context}: the install writes lpm.lock: {error}"));

        install_in(&project, &mock, ".", args);
        install_in(
            &project,
            &mock,
            ".",
            &[args, &["--frozen-lockfile"][..]].concat(),
        );

        let after = std::fs::metadata(&path).expect("lpm.lock stays");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(
                after.ino(),
                written.ino(),
                "{context}: nothing rewrote lpm.lock"
            );
        }
        assert_eq!(after.modified().ok(), written.modified().ok(), "{context}");
    }
}

#[tokio::test]
async fn strict_peers_report_an_optional_peers_mismatch_with_a_workspace_member_provider() {
    let mock = MockRegistry::start().await;
    mount_manifests(
        &mock,
        vec![
            serde_json::json!({
                "name": "zz-pulls-member",
                "version": "1.0.0",
                "dependencies": { "@fixture/prov": "^1.0.0" }
            }),
            serde_json::json!({
                "name": "zz-member-peer-consumer",
                "version": "1.0.0",
                "peerDependencies": { "@fixture/prov": "^2.0.0" },
                "peerDependenciesMeta": { "@fixture/prov": { "optional": true } }
            }),
        ],
    )
    .await;
    let project = TempProject::empty(
        r#"{
  "name": "member-provider-mismatch",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "prov",
                r#"{ "name": "@fixture/prov", "version": "1.0.0" }"#,
                "module.exports = 'prov';\n",
            ),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "zz-pulls-member": "1.0.0", "zz-member-peer-consumer": "1.0.0" }
}"#,
                "",
            ),
        ],
    );

    let output = install_output(
        &project,
        &mock,
        "packages/app",
        &["--strict-peer-dependencies"],
    );

    assert!(
        !output.status.success(),
        "the member provides @fixture/prov 1.0.0, outside the optional peer's range\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("@fixture/prov"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn a_members_older_lockfile_with_peer_edges_leaves_the_roots_flags_once_the_member_resolves_again()
 {
    let mock = MockRegistry::start().await;
    mount_manifests(
        &mock,
        vec![
            serde_json::json!({ "name": "zz-host", "version": "1.0.0" }),
            serde_json::json!({
                "name": "zz-plugin",
                "version": "1.0.0",
                "peerDependencies": { "zz-host": "^1.0.0" }
            }),
            serde_json::json!({ "name": "zz-extra", "version": "1.0.0" }),
            serde_json::json!({
                "name": "zz-peer-consumer",
                "version": "1.0.0",
                "peerDependencies": { "zz-root-optional": "^1.0.0" },
                "peerDependenciesMeta": { "zz-root-optional": { "optional": true } }
            }),
            serde_json::json!({ "name": "zz-root-optional", "version": "1.0.0" }),
        ],
    )
    .await;
    let legacy = TempProject::empty(
        r#"{ "name": "@fixture/legacy", "version": "1.0.0", "dependencies": { "zz-plugin": "1.0.0", "zz-host": "1.0.0" } }"#,
    );
    install_in(&legacy, &mock, ".", &[]);
    let mut legacy_lockfile =
        lpm_lockfile::Lockfile::read_from_file(&legacy.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();
    as_written_at(
        &mut legacy_lockfile,
        lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
    );

    let project = TempProject::empty(
        r#"{
  "name": "workspace-gains-a-legacy-member-with-peers",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "zz-peer-consumer": "1.0.0" },
  "optionalDependencies": { "zz-root-optional": "1.0.0" }
}"#,
    );
    write_members(
        &project,
        &[(
            "app",
            r#"{ "name": "@fixture/app", "version": "1.0.0" }"#,
            "",
        )],
    );
    install_in(&project, &mock, ".", &["--recursive"]);
    assert_eq!(
        workspace_peer_consumer_edge(&project),
        (lpm_lockfile::LOCKFILE_VERSION, true)
    );

    project.write_file(
        "packages/legacy/package.json",
        r#"{ "name": "@fixture/legacy", "version": "1.0.0", "dependencies": { "zz-plugin": "1.0.0", "zz-host": "1.0.0", "zz-extra": "1.0.0" } }"#,
    );
    project.write_file(
        &format!("packages/legacy/{}", lpm_lockfile::LOCKFILE_NAME),
        &legacy_lockfile.to_toml().unwrap(),
    );
    install_in(&project, &mock, ".", &["--recursive"]);

    assert_eq!(
        workspace_peer_consumer_edge(&project),
        (lpm_lockfile::LOCKFILE_VERSION, true),
        "the member's older lockfile gave way to a fresh resolution, so no row needs schema 14"
    );
}

#[tokio::test]
async fn a_skipped_package_leaves_the_dependency_it_shares_with_a_kept_optional_peer() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "zz-shared", "version": "1.0.0" }),
        &[("index.js", b"module.exports = 'shared';\n")],
    )
    .await;
    mount_manifests(
        &mock,
        vec![
            serde_json::json!({
                "name": "zz-other-os-shared",
                "version": "1.0.0",
                "os": ["__lpm_no_such_os__"],
                "dependencies": { "zz-shared": "1.0.0" }
            }),
            serde_json::json!({
                "name": "zz-newer-node-shared",
                "version": "1.0.0",
                "engines": { "node": ">=99.0.0" },
                "dependencies": { "zz-shared": "1.0.0" }
            }),
        ],
    )
    .await;
    for store_version in ["v2", "v3"] {
        for skipped in ["zz-other-os-shared", "zz-newer-node-shared"] {
            let project = optional_peer_workspace(false, false);
            project.write_file(
                "packages/theme/package.json",
                r#"{ "name": "@fixture/theme", "version": "1.0.0", "dependencies": { "zz-shared": "1.0.0" } }"#,
            );
            project.write_file(
                "packages/theme/index.js",
                "module.exports = 'theme+' + require('zz-shared');\n",
            );
            let path = project.path().join("packages/app/package.json");
            let mut app: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            app["optionalDependencies"] = serde_json::json!({ skipped: "1.0.0" });
            project.write_file("packages/app/package.json", &app.to_string());
            for (step, args) in [
                ("cold", &[][..]),
                ("warm", &[][..]),
                ("frozen", &["--frozen-lockfile"][..]),
                ("offline", &["--offline"][..]),
            ] {
                let context = format!("{store_version}, skipping {skipped}, {step}");
                clear_install_state(&project, &[".", "packages/app"]);
                let mut command = lpm_with_registry(&project, &mock.url());
                support::configure_fake_node(&mut command, &project, "20.0.0");
                let output = command
                    .current_dir(project.path().join("packages/app"))
                    .env("LPM_STORE_VERSION", store_version)
                    .arg("install")
                    .args(args)
                    .args(INSTALL_FLAGS)
                    .output()
                    .expect("run install");
                assert_install_succeeded(&output, &context);
                assert_eq!(
                    node_require(&project, "packages/app", "@fixture/lib"),
                    "lib+theme+shared",
                    "{context}: the kept optional peer keeps what it requires"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_union_held_at_14_installs_a_resolved_members_optional_peers_the_same_cold_and_frozen() {
    let mock = MockRegistry::start().await;
    mount_manifests(
        &mock,
        vec![
            serde_json::json!({ "name": "zz-host", "version": "1.0.0" }),
            serde_json::json!({
                "name": "zz-plugin",
                "version": "1.0.0",
                "peerDependencies": { "zz-host": "^1.0.0" }
            }),
            serde_json::json!({ "name": "zz-opt-host", "version": "1.0.0" }),
            serde_json::json!({
                "name": "zz-opt-consumer",
                "version": "1.0.0",
                "peerDependencies": { "zz-opt-host": "^1.0.0" },
                "peerDependenciesMeta": { "zz-opt-host": { "optional": true } }
            }),
        ],
    )
    .await;
    let project = workspace_with_one_peer_edge();
    install_in(&project, &mock, ".", &["--recursive"]);
    age_workspace_lockfile(&project, 14);
    project.write_file(
        "packages/two/package.json",
        r#"{
  "name": "@fixture/two",
  "version": "1.0.0",
  "dependencies": { "zz-host": "1.0.0", "zz-opt-consumer": "1.0.0" },
  "optionalDependencies": { "zz-opt-host": "1.0.0" }
}"#,
    );

    install_in(&project, &mock, ".", &["--recursive", "--omit", "optional"]);
    let written = project.read_file(lpm_lockfile::LOCKFILE_NAME);
    let union = lpm_lockfile::Lockfile::from_toml(&written).unwrap();
    assert_eq!(
        union.metadata.lockfile_version,
        lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
        "packages/one's unflagged peer edges hold the union at 14"
    );
    assert!(
        union
            .project_importer("packages/two")
            .unwrap()
            .packages
            .iter()
            .filter(|package| package.name == "zz-opt-consumer")
            .all(|package| package.peer_edges.iter().all(|edge| edge.optional)),
        "the member resolved again keeps its optional peer edge"
    );
    assert!(
        !project.file_exists("packages/two/node_modules/zz-opt-host"),
        "cold: only an optional peer and an optional dependency reach it"
    );

    clear_install_state(&project, &["packages/two"]);
    install_in(
        &project,
        &mock,
        ".",
        &["--recursive", "--frozen-lockfile", "--omit", "optional"],
    );
    assert!(
        !project.file_exists("packages/two/node_modules/zz-opt-host"),
        "frozen installs what the cold install did"
    );
    assert_eq!(project.read_file(lpm_lockfile::LOCKFILE_NAME), written);
}

/// `@fixture/provider` depends on the registry package `zz-leaf`; `lib` and
/// `app` peer on the provider, and `app` depends on `lib`.
async fn own_peer_with_registry_dependencies(mock: &MockRegistry) -> TempProject {
    mock.with_manifest_package(
        serde_json::json!({ "name": "zz-leaf", "version": "1.0.0" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    let project = TempProject::empty(
        r#"{
  "name": "own-peer-registry-dependencies",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "provider",
                r#"{
  "name": "@fixture/provider",
  "version": "1.0.0",
  "dependencies": { "zz-leaf": "1.0.0" }
}"#,
                "module.exports = 'provider+' + require('zz-leaf');\n",
            ),
            (
                "lib",
                r#"{
  "name": "@fixture/lib",
  "version": "1.0.0",
  "peerDependencies": { "@fixture/provider": "workspace:*" }
}"#,
                "module.exports = require.resolve('@fixture/provider');\n",
            ),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/lib": "workspace:*" },
  "peerDependencies": { "@fixture/provider": "workspace:*" }
}"#,
                "",
            ),
        ],
    );
    project
}

fn install_with(
    project: &TempProject,
    mock: &MockRegistry,
    dir: &str,
    store_version: &str,
    args: &[&str],
) -> std::process::Output {
    lpm_with_registry(project, &mock.url())
        .env("LPM_STORE_VERSION", store_version)
        .current_dir(project.path().join(dir))
        .arg("install")
        .args(args)
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install")
}

#[tokio::test]
async fn an_own_workspace_peer_finds_its_own_registry_dependencies() {
    let mock = MockRegistry::start().await;
    for store_version in ["v1", "v2", "v3"] {
        for linker in ["hoisted", "isolated"] {
            for (dir, recursive) in [("packages/app", false), ("", true)] {
                let project = own_peer_with_registry_dependencies(&mock).await;
                let mut args = vec!["--linker", linker];
                if recursive {
                    args.push("--recursive");
                }
                let output = install_with(&project, &mock, dir, store_version, &args);
                let context = format!("{store_version}, {linker}, recursive: {recursive}");
                assert_install_succeeded(&output, &context);
                assert_eq!(
                    node_require(&project, "packages/app", "@fixture/provider"),
                    "provider+leaf",
                    "{context}: the peer member's registry dependency resolves"
                );
            }
        }
    }
}

#[tokio::test]
async fn an_own_workspace_peer_and_a_dependencys_workspace_peer_are_one_instance() {
    let mock = MockRegistry::start().await;
    for (dir, recursive) in [("packages/app", false), ("", true)] {
        let project = own_peer_with_registry_dependencies(&mock).await;
        let args: &[&str] = if recursive { &["--recursive"] } else { &[] };
        let output = install_with(&project, &mock, dir, "v2", args);
        assert_install_succeeded(&output, &format!("recursive: {recursive}"));
        let same = std::process::Command::new("node")
            .current_dir(project.path().join("packages/app"))
            .arg("-e")
            .arg(
                "const fs = require('fs');\
                 const own = fs.realpathSync(require.resolve('@fixture/provider'));\
                 const libs = fs.realpathSync(require('@fixture/lib'));\
                 process.stdout.write(String(own === libs))",
            )
            .output()
            .expect("run node");
        assert_eq!(
            String::from_utf8_lossy(&same.stdout),
            "true",
            "recursive: {recursive}: app and lib load one provider\n{}",
            String::from_utf8_lossy(&same.stderr)
        );
    }
}

#[tokio::test]
async fn an_own_workspace_peer_follows_the_omit_policy() {
    let mock = MockRegistry::start().await;
    let project = own_peer_with_registry_dependencies(&mock).await;
    let output = install_with(&project, &mock, "packages/app", "v2", &["--omit", "dev"]);
    assert_install_succeeded(&output, "--omit dev");
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/provider"),
        "provider+leaf",
        "a peer isn't a dev dependency"
    );

    let project = own_peer_with_registry_dependencies(&mock).await;
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "peerDependencies": { "@fixture/provider": "workspace:*" },
  "peerDependenciesMeta": { "@fixture/provider": { "optional": true } }
}"#,
    );
    let output = install_with(
        &project,
        &mock,
        "packages/app",
        "v2",
        &["--omit", "optional"],
    );
    assert_install_succeeded(&output, "--omit optional");
    assert!(
        !project.file_exists("packages/app/node_modules/@fixture/provider"),
        "an optional peer is left out with optional dependencies"
    );
}

#[tokio::test]
async fn an_own_workspace_peers_new_registry_dependency_reaches_the_next_install() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "zz-leaf-two", "version": "1.0.0" }),
        &[("index.js", b"module.exports = 'two';\n")],
    )
    .await;
    let project = own_peer_with_registry_dependencies(&mock).await;
    let output = install_with(&project, &mock, "packages/app", "v2", &[]);
    assert_install_succeeded(&output, "first install");

    project.write_file(
        "packages/provider/package.json",
        r#"{
  "name": "@fixture/provider",
  "version": "1.0.0",
  "dependencies": { "zz-leaf": "1.0.0", "zz-leaf-two": "1.0.0" }
}"#,
    );
    project.write_file(
        "packages/provider/index.js",
        "module.exports = 'provider+' + require('zz-leaf') + '+' + require('zz-leaf-two');\n",
    );
    let output = install_with(&project, &mock, "packages/app", "v2", &[]);
    assert_install_succeeded(&output, "after the peer member changed");
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/provider"),
        "provider+leaf+two"
    );
}

/// `app` declares `@fixture/tokens` as a vendored copy and depends on `lib`,
/// which reaches the workspace's own `@fixture/tokens` directly or, with
/// `through_mid`, through `mid`.
fn declared_and_reached_tokens(through_mid: bool) -> TempProject {
    let project = TempProject::empty(
        r#"{
  "name": "dependency-and-declared",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "vendor/tokens/package.json",
        r#"{ "name": "@fixture/tokens", "version": "2.0.0" }"#,
    );
    project.write_file("vendor/tokens/index.js", "module.exports = 'vendor';\n");
    let lib = if through_mid {
        r#"{
  "name": "@fixture/lib",
  "version": "1.0.0",
  "dependencies": { "@fixture/mid": "workspace:*" }
}"#
    } else {
        r#"{
  "name": "@fixture/lib",
  "version": "1.0.0",
  "dependencies": { "@fixture/tokens": "workspace:*" }
}"#
    };
    let lib_index = if through_mid {
        "module.exports = 'lib+' + require('@fixture/mid');\n"
    } else {
        "module.exports = 'lib+' + require('@fixture/tokens');\n"
    };
    write_members(
        &project,
        &[
            (
                "tokens",
                r#"{ "name": "@fixture/tokens", "version": "1.0.0" }"#,
                "module.exports = 'tokens';\n",
            ),
            (
                "mid",
                r#"{
  "name": "@fixture/mid",
  "version": "1.0.0",
  "dependencies": { "@fixture/tokens": "workspace:*" }
}"#,
                "module.exports = require('@fixture/tokens');\n",
            ),
            ("lib", lib, lib_index),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": {
    "@fixture/lib": "workspace:*",
    "@fixture/tokens": "file:../../vendor/tokens"
  }
}"#,
                "",
            ),
        ],
    );
    project
}

#[tokio::test]
async fn a_workspace_dependencys_own_member_never_replaces_a_dependency_the_project_declares() {
    let mock = MockRegistry::start().await;
    for store_version in store_versions(&["v1", "v2", "v3"]) {
        for through_mid in [false, true] {
            for (dir, recursive) in [("packages/app", false), ("", true)] {
                let context =
                    format!("{store_version}, through mid: {through_mid}, recursive: {recursive}");
                let project = declared_and_reached_tokens(through_mid);
                let args: &[&str] = if recursive { &["--recursive"] } else { &[] };
                let output = install_with(&project, &mock, dir, store_version, args);
                assert_install_succeeded(&output, &context);
                assert_eq!(
                    node_require(&project, "packages/app", "@fixture/tokens"),
                    "vendor",
                    "{context}: the app's declared tokens stays the vendored package",
                );
                assert_eq!(
                    node_require(&project, "packages/app", "@fixture/lib"),
                    "lib+tokens",
                    "{context}"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_dependencys_alias_never_replaces_the_member_the_project_declares_under_that_name() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
  "name": "alias-and-declared",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "target",
                r#"{ "name": "@fixture/target", "version": "1.0.0" }"#,
                "module.exports = 'target';\n",
            ),
            (
                "member-a",
                r#"{ "name": "@fixture/member-a", "version": "1.0.0" }"#,
                "module.exports = 'member-a';\n",
            ),
            (
                "lib",
                r#"{
  "name": "@fixture/lib",
  "version": "1.0.0",
  "dependencies": { "@fixture/target": "file:../member-a" }
}"#,
                "module.exports = 'lib+' + require('@fixture/target');\n",
            ),
            (
                "app",
                r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": {
    "@fixture/lib": "workspace:*",
    "@fixture/target": "workspace:*"
  }
}"#,
                "",
            ),
        ],
    );
    for store_version in ["v1", "v2"] {
        for (dir, recursive) in [("packages/app", false), ("", true)] {
            let context = format!("{store_version}, recursive: {recursive}");
            let args: &[&str] = if recursive { &["--recursive"] } else { &[] };
            let output = install_with(&project, &mock, dir, store_version, args);
            assert_install_succeeded(&output, &context);
            assert_eq!(
                node_require(&project, "packages/app", "@fixture/target"),
                "target",
                "{context}: the app keeps the member it declares",
            );
            // A member-only install leaves `lib` to the workspace root's
            // links, where the app's own member holds the name.
            if recursive {
                assert_eq!(
                    node_require(&project, "packages/app", "@fixture/lib"),
                    "lib+member-a",
                    "{context}: the dependency keeps its alias",
                );
            }
        }
    }
}

/// Leave `lib` without its peer on the provider, so only `app` reaches it.
fn lib_without_the_peer(project: &TempProject) {
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0" }"#,
    );
    project.write_file("packages/lib/index.js", "module.exports = 'lib';\n");
}

fn app_root_resolution(
    project: &TempProject,
    name: &str,
) -> Option<lpm_lockfile::LockedRootResolution> {
    lpm_lockfile::Lockfile::read_from_file(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
        .expect("lockfile parses")
        .project_importer("packages/app")
        .expect("the app's projection")
        .root_resolutions
        .get(name)
        .cloned()
}

fn remove_install_state(project: &TempProject, member: &str) {
    for dir in ["node_modules", ".lpm"] {
        let _ = std::fs::remove_dir_all(project.path().join(member).join(dir));
    }
}

/// Whether `app`'s link to the provider resolves to the provider's member
/// directory.
fn provider_is_linked_to_its_member(project: &TempProject) -> bool {
    let linked = std::fs::canonicalize(
        project
            .path()
            .join("packages/app/node_modules/@fixture/provider"),
    );
    let member = std::fs::canonicalize(project.path().join("packages/provider"));
    matches!((linked, member), (Ok(linked), Ok(member)) if linked == member)
}

/// Install the app frozen from a clean checkout of its tree and check that it
/// links the provider to its member without reporting a member copy.
fn assert_frozen_install_links_the_peer(project: &TempProject, mock: &MockRegistry, context: &str) {
    remove_install_state(project, "packages/app");
    let output = install_with(project, mock, "packages/app", "v2", &["--frozen-lockfile"]);
    assert_install_succeeded(&output, &format!("{context}: frozen"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("records workspace member"),
        "{context}: frozen: the lockfile holds no member copies\n{stderr}"
    );
    assert!(
        provider_is_linked_to_its_member(project),
        "{context}: frozen: the provider is linked to its member"
    );
    assert_eq!(
        node_require(project, "packages/app", "@fixture/provider"),
        "provider+leaf",
        "{context}: frozen"
    );
}

#[tokio::test]
async fn omitting_an_optional_own_workspace_peer_leaves_the_lockfile_as_it_is() {
    let mock = MockRegistry::start().await;
    for with_dependency in [false, true] {
        let context = format!("with a dependency: {with_dependency}");
        let project = own_peer_with_registry_dependencies(&mock).await;
        lib_without_the_peer(&project);
        let dependencies = if with_dependency {
            r#""dependencies": { "@fixture/lib": "workspace:*" },"#
        } else {
            ""
        };
        project.write_file(
            "packages/app/package.json",
            &format!(
                r#"{{
  "name": "@fixture/app",
  "version": "1.0.0",
  {dependencies}
  "peerDependencies": {{ "@fixture/provider": "workspace:*" }},
  "peerDependenciesMeta": {{ "@fixture/provider": {{ "optional": true }} }}
}}"#
            ),
        );
        let output = install_with(&project, &mock, "packages/app", "v2", &[]);
        assert_install_succeeded(&output, &context);
        let recorded = project.read_file(lpm_lockfile::LOCKFILE_NAME);
        assert!(
            provider_is_linked_to_its_member(&project)
                && app_root_resolution(&project, "@fixture/provider").is_none(),
            "{context}: the optional peer is linked to its member, not recorded as a package"
        );

        for args in [
            &["--frozen-lockfile", "--omit", "optional"][..],
            &["--omit", "optional"][..],
        ] {
            let output = install_with(&project, &mock, "packages/app", "v2", args);
            assert_install_succeeded(&output, &format!("{context}: {args:?}"));
            assert!(
                !project.file_exists("packages/app/node_modules/@fixture/provider"),
                "{context}: {args:?}: the optional peer is left out"
            );
            assert_eq!(
                project.read_file(lpm_lockfile::LOCKFILE_NAME),
                recorded,
                "{context}: {args:?}: the lockfile doesn't depend on the omit policy"
            );
        }

        let output = install_with(&project, &mock, "packages/app", "v2", &[]);
        assert_install_succeeded(&output, &format!("{context}: without omitting"));
        assert_eq!(
            node_require(&project, "packages/app", "@fixture/provider"),
            "provider+leaf",
            "{context}: the next install links the peer again"
        );
    }
}

#[tokio::test]
async fn an_own_workspace_peer_keeps_the_member_an_omitted_declaration_of_it_leaves_out() {
    let mock = MockRegistry::start().await;
    for (section, omitted) in [
        ("devDependencies", "dev"),
        ("optionalDependencies", "optional"),
    ] {
        for lib_peers in [true, false] {
            for first_install_keeps_it in [true, false] {
                let context = format!(
                    "{section}, lib peers: {lib_peers}, first install keeps it: {first_install_keeps_it}"
                );
                let project = own_peer_with_registry_dependencies(&mock).await;
                if !lib_peers {
                    lib_without_the_peer(&project);
                }
                project.write_file(
                    "packages/app/package.json",
                    &format!(
                        r#"{{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": {{ "@fixture/lib": "workspace:*" }},
  "{section}": {{ "@fixture/provider": "workspace:*" }},
  "peerDependencies": {{ "@fixture/provider": "workspace:*" }}
}}"#
                    ),
                );
                if first_install_keeps_it {
                    let output = install_with(&project, &mock, "packages/app", "v2", &[]);
                    assert_install_succeeded(&output, &context);
                }
                let output =
                    install_with(&project, &mock, "packages/app", "v2", &["--omit", omitted]);
                assert_install_succeeded(&output, &format!("{context}: --omit {omitted}"));
                assert!(
                    provider_is_linked_to_its_member(&project),
                    "{context}: the peer is linked to its member"
                );
                assert_eq!(
                    node_require(&project, "packages/app", "@fixture/provider"),
                    "provider+leaf",
                    "{context}"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_frozen_install_that_fails_keeps_the_projects_install_record() {
    let mock = MockRegistry::start().await;
    let project = own_peer_with_registry_dependencies(&mock).await;
    lib_without_the_peer(&project);
    let output = install_with(&project, &mock, "packages/app", "v2", &[]);
    assert_install_succeeded(&output, "first install");
    let record = project.path().join("packages/app/.lpm/install-hash");
    assert!(record.exists(), "the install is recorded");

    std::fs::remove_file(project.path().join(lpm_lockfile::LOCKFILE_NAME))
        .expect("remove lockfile");
    let output = install_with(
        &project,
        &mock,
        "packages/app",
        "v2",
        &["--frozen-lockfile"],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "a frozen install needs a lockfile\n{stderr}"
    );
    assert!(record.exists(), "a failed install leaves the record alone");
}

#[tokio::test]
async fn an_own_workspace_peer_holds_its_name_beside_a_registry_dependencys_peer_on_it() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "@fixture/provider", "version": "1.0.0" }),
        &[("index.js", b"module.exports = 'registry provider';\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "zz-plugin",
            "version": "1.0.0",
            "peerDependencies": { "@fixture/provider": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = require.resolve('@fixture/provider');\n",
        )],
    )
    .await;
    for (dir, recursive) in [("packages/app", false), ("", true)] {
        let context = format!("recursive: {recursive}");
        let project = own_peer_with_registry_dependencies(&mock).await;
        lib_without_the_peer(&project);
        project.write_file(
            "packages/app/package.json",
            r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "zz-plugin": "1.0.0" },
  "peerDependencies": { "@fixture/provider": "workspace:*" }
}"#,
        );
        let args: &[&str] = if recursive { &["--recursive"] } else { &[] };
        let output = install_with(&project, &mock, dir, "v2", args);
        assert_install_succeeded(&output, &context);
        assert_eq!(
            node_require(&project, "packages/app", "@fixture/provider"),
            "provider+leaf",
            "{context}: the app's own peer is the workspace member"
        );
        assert!(
            node_require(&project, "packages/app", "zz-plugin").ends_with("index.js"),
            "{context}: the plugin finds a provider"
        );
        assert_frozen_install_links_the_peer(&project, &mock, &context);
    }
}

#[tokio::test]
async fn a_peer_link_through_another_member_never_replaces_a_declared_workspace_dependency() {
    let mock = MockRegistry::start().await;
    for section in ["dependencies", "devDependencies"] {
        for (dir, recursive) in [("packages/app", false), ("", true)] {
            let context = format!("{section}, recursive: {recursive}");
            let project = own_peer_with_registry_dependencies(&mock).await;
            let declaration = if section == "dependencies" {
                r#""dependencies": { "@fixture/lib": "workspace:*", "@fixture/provider": "workspace:*" }"#
                    .to_string()
            } else {
                r#""dependencies": { "@fixture/lib": "workspace:*" },
  "devDependencies": { "@fixture/provider": "workspace:*" }"#
                    .to_string()
            };
            project.write_file(
                "packages/app/package.json",
                &format!(
                    r#"{{
  "name": "@fixture/app",
  "version": "1.0.0",
  {declaration}
}}"#
                ),
            );
            let args: &[&str] = if recursive { &["--recursive"] } else { &[] };
            let output = install_with(&project, &mock, dir, "v2", args);
            assert_install_succeeded(&output, &context);
            assert!(
                provider_is_linked_to_its_member(&project),
                "{context}: the declared provider is linked to its member"
            );
            let same = std::process::Command::new("node")
                .current_dir(project.path().join("packages/app"))
                .arg("-e")
                .arg(
                    "const fs = require('fs');\
                     const own = fs.realpathSync(require.resolve('@fixture/provider'));\
                     const libs = fs.realpathSync(require('@fixture/lib'));\
                     process.stdout.write(String(own === libs) + ' ' + require('@fixture/provider'))",
                )
                .output()
                .expect("run node");
            assert_eq!(
                String::from_utf8_lossy(&same.stdout),
                "true provider+leaf",
                "{context}: app and lib load one provider\n{}",
                String::from_utf8_lossy(&same.stderr)
            );
        }
    }
}

async fn tarball_requests(mock: &MockRegistry, name: &str) -> usize {
    let path = format!("/tarballs/{name}/");
    mock.server()
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|request| request.url.path().starts_with(&path))
        .count()
}

#[tokio::test]
async fn a_registry_copy_of_an_own_workspace_peer_gets_no_root_link() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "zz-reg-dep", "version": "1.0.0" }),
        &[("index.js", b"module.exports = 'reg-dep';\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "@fixture/provider",
            "version": "1.0.0",
            "bin": { "prov-reg-bin": "bin.js" },
            "dependencies": { "zz-reg-dep": "1.0.0" }
        }),
        &[
            ("index.js", b"module.exports = 'registry provider';\n"),
            ("bin.js", b"#!/usr/bin/env node\n"),
        ],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "zz-plugin",
            "version": "1.0.0",
            "peerDependencies": { "@fixture/provider": "^1.0.0" }
        }),
        &[("index.js", b"module.exports = 'plugin';\n")],
    )
    .await;
    for (section, args) in [
        ("dependencies", &[][..]),
        ("devDependencies", &["--omit", "dev"][..]),
    ] {
        let context = format!("{section} {args:?}");
        let project = own_peer_with_registry_dependencies(&mock).await;
        lib_without_the_peer(&project);
        project.write_file(
            "packages/app/package.json",
            &format!(
                r#"{{
  "name": "@fixture/app",
  "version": "1.0.0",
  "{section}": {{ "zz-plugin": "1.0.0" }},
  "peerDependencies": {{ "@fixture/provider": "workspace:*" }}
}}"#
            ),
        );
        let before = tarball_requests(&mock, "@fixture/provider").await;
        let output = install_with(&project, &mock, "packages/app", "v2", args);
        assert_install_succeeded(&output, &context);
        assert!(
            !project.file_exists("packages/app/node_modules/.bin/prov-reg-bin"),
            "{context}: the registry copy isn't a root of the app"
        );
        assert_eq!(
            node_require(&project, "packages/app", "@fixture/provider"),
            "provider+leaf",
            "{context}"
        );
        if section == "devDependencies" {
            assert_eq!(
                tarball_requests(&mock, "@fixture/provider").await,
                before,
                "{context}: nothing the install keeps needs the registry copy"
            );
        }
    }
}

#[tokio::test]
async fn a_declared_file_dependency_on_a_built_publish_directory_is_linked() {
    let mock = MockRegistry::start().await;
    for store_version in ["v1", "v2", "v3"] {
        let project = TempProject::empty(
            r#"{
  "name": "publish-directory-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "@fixture/provider": "file:packages/provider/dist" }
}"#,
        );
        write_members(
            &project,
            &[(
                "provider",
                r#"{ "name": "@fixture/provider", "version": "1.0.0", "publishConfig": { "directory": "dist" } }"#,
                "",
            )],
        );
        project.write_file(
            "packages/provider/dist/package.json",
            r#"{ "name": "@fixture/provider", "version": "1.0.0" }"#,
        );
        project.write_file(
            "packages/provider/dist/index.js",
            "module.exports = 'dist';\n",
        );

        let output = install_with(&project, &mock, "", store_version, &[]);
        assert_install_succeeded(&output, store_version);
        assert_eq!(
            node_require(&project, "", "@fixture/provider"),
            "dist",
            "{store_version}: the root's own declaration is linked"
        );
    }
}

#[tokio::test]
async fn an_optional_own_peer_kept_from_an_omitted_dev_declaration_stays_optional() {
    let mock = MockRegistry::start().await;
    let project = own_peer_with_registry_dependencies(&mock).await;
    lib_without_the_peer(&project);
    project.write_file(
        "packages/provider/package.json",
        r#"{
  "name": "@fixture/provider",
  "version": "1.0.0",
  "engines": { "node": ">=999" },
  "dependencies": { "zz-leaf": "1.0.0" }
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/lib": "workspace:*" },
  "devDependencies": { "@fixture/provider": "workspace:*" },
  "peerDependencies": { "@fixture/provider": "workspace:*" },
  "peerDependenciesMeta": { "@fixture/provider": { "optional": true } }
}"#,
    );
    let output = install_with(&project, &mock, "packages/app", "v2", &["--omit", "dev"]);
    assert_install_succeeded(&output, "--omit dev keeps an optional peer optional");
    assert!(!project.file_exists("packages/app/node_modules/@fixture/provider"));
}

#[tokio::test]
async fn an_own_workspace_peers_vendored_dependency_replays_frozen_and_offline() {
    let mock = MockRegistry::start().await;
    let project = own_peer_with_registry_dependencies(&mock).await;
    lib_without_the_peer(&project);
    project.write_file(
        "vendor/zz-vendor/package.json",
        r#"{ "name": "zz-vendor", "version": "1.0.0" }"#,
    );
    project.write_file("vendor/zz-vendor/index.js", "module.exports = 'vendor';\n");
    project.write_file(
        "packages/provider/package.json",
        r#"{
  "name": "@fixture/provider",
  "version": "1.0.0",
  "dependencies": { "zz-leaf": "1.0.0", "zz-vendor": "file:../../vendor/zz-vendor" }
}"#,
    );
    project.write_file(
        "packages/provider/index.js",
        "module.exports = 'provider+' + require('zz-leaf') + '+' + require('zz-vendor');\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "peerDependencies": { "@fixture/provider": "workspace:*" }
}"#,
    );
    let output = install_with(&project, &mock, "packages/app", "v2", &[]);
    assert_install_succeeded(&output, "cold");
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/provider"),
        "provider+leaf+vendor"
    );
    for mode in ["--frozen-lockfile", "--offline"] {
        remove_install_state(&project, "packages/app");
        let output = install_with(&project, &mock, "packages/app", "v2", &[mode]);
        assert_install_succeeded(&output, mode);
        assert_eq!(
            node_require(&project, "packages/app", "@fixture/provider"),
            "provider+leaf+vendor",
            "{mode}"
        );
    }
}

#[tokio::test]
async fn a_required_own_peer_declared_optional_keeps_its_members_optional_dependencies_optional() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "zz-native", "version": "1.0.0", "os": ["aix"] }),
        &[("index.js", b"module.exports = 'native';\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "zz-opt", "version": "1.0.0" }),
        &[("index.js", b"module.exports = 'opt';\n")],
    )
    .await;
    let project = own_peer_with_registry_dependencies(&mock).await;
    lib_without_the_peer(&project);
    project.write_file(
        "packages/provider/package.json",
        r#"{
  "name": "@fixture/provider",
  "version": "1.0.0",
  "dependencies": { "zz-leaf": "1.0.0" },
  "optionalDependencies": { "zz-native": "1.0.0", "zz-opt": "1.0.0" }
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "optionalDependencies": { "@fixture/provider": "workspace:*" },
  "peerDependencies": { "@fixture/provider": "workspace:*" }
}"#,
    );
    let opt_from_provider = |project: &TempProject| {
        std::process::Command::new("node")
            .current_dir(project.path().join("packages/app"))
            .arg("-e")
            .arg(
                "const fs = require('fs');\
                 const from = fs.realpathSync(require.resolve('@fixture/provider'));\
                 require.resolve('zz-opt', { paths: [from] })",
            )
            .output()
            .expect("run node")
            .status
            .success()
    };

    let output = install_with(&project, &mock, "packages/app", "v2", &[]);
    assert_install_succeeded(&output, "default");
    assert!(
        opt_from_provider(&project),
        "a default install keeps the member's optional dependency"
    );
    let lockfile = project.read_file(lpm_lockfile::LOCKFILE_NAME);

    for args in [
        &["--omit", "optional"][..],
        &["--omit", "optional", "--frozen-lockfile"][..],
    ] {
        remove_install_state(&project, "packages/app");
        let output = install_with(&project, &mock, "packages/app", "v2", args);
        assert_install_succeeded(&output, &format!("{args:?}"));
        assert_eq!(
            project.read_file(lpm_lockfile::LOCKFILE_NAME),
            lockfile,
            "{args:?}: the omit policy leaves lpm.lock as it is"
        );
        assert_eq!(
            node_require(&project, "packages/app", "@fixture/provider"),
            "provider+leaf",
            "{args:?}: the required peer keeps the member and what it requires"
        );
        assert!(
            !opt_from_provider(&project),
            "{args:?}: the member's own optional dependency is left out"
        );
    }
}

#[tokio::test]
async fn the_json_report_lists_only_the_workspace_members_the_install_linked() {
    if !symlinks_available() {
        return;
    }
    let mock = MockRegistry::start().await;
    let project = declared_and_reached_tokens(false);
    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v1")
        .current_dir(project.path().join("packages/app"))
        .arg("--json")
        .arg("install")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install");
    assert_install_succeeded(&output, "v1 --json");
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("one JSON report");
    let members: Vec<&str> = report["workspace_members"]
        .as_array()
        .map(|members| {
            members
                .iter()
                .filter_map(|member| member["name"].as_str())
                .collect()
        })
        .unwrap_or_default();
    assert!(members.contains(&"@fixture/lib"), "{report:#}");
    assert!(
        !members.contains(&"@fixture/tokens"),
        "the app's declared tokens holds the name: {report:#}"
    );
}

#[tokio::test]
async fn a_required_peer_makes_a_member_required_only_when_its_range_selects_the_member() {
    let mock = MockRegistry::start().await;
    let project = own_peer_with_registry_dependencies(&mock).await;
    lib_without_the_peer(&project);
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "optionalDependencies": { "@fixture/provider": "workspace:*" },
  "peerDependencies": { "@fixture/provider": "^9.0.0" }
}"#,
    );
    for store_version in ["v1", "v2"] {
        remove_install_state(&project, "packages/app");
        let output = install_with(
            &project,
            &mock,
            "packages/app",
            store_version,
            &["--omit", "optional"],
        );
        assert_install_succeeded(&output, store_version);
        assert!(
            !project.file_exists("packages/app/node_modules/@fixture/provider"),
            "{store_version}: the peer's range doesn't select the member, so it stays optional"
        );
    }
}

#[tokio::test]
async fn the_dependency_the_install_uses_holds_a_name_declared_twice() {
    let mock = MockRegistry::start().await;
    for store_version in store_versions(&["v1", "v2", "v3"]) {
        let project = declared_and_reached_tokens(false);
        project.write_file(
            "packages/app/package.json",
            r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": {
    "@fixture/lib": "workspace:*",
    "@fixture/tokens": "file:../../vendor/tokens"
  },
  "devDependencies": { "@fixture/tokens": "file:../tokens" }
}"#,
        );
        let output = install_with(&project, &mock, "packages/app", store_version, &[]);
        assert_install_succeeded(&output, store_version);
        assert_eq!(
            node_require(&project, "packages/app", "@fixture/tokens"),
            "vendor",
            "{store_version}: `dependencies` wins over `devDependencies`, as for the install"
        );
    }
}

#[tokio::test]
async fn a_required_peer_declared_optional_through_its_publish_directory_survives_omit_optional() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        let project = own_peer_with_registry_dependencies(&mock).await;
        lib_without_the_peer(&project);
        project.write_file(
            "packages/provider/package.json",
            r#"{
  "name": "@fixture/provider",
  "version": "1.0.0",
  "publishConfig": { "directory": "dist" }
}"#,
        );
        project.write_file(
            "packages/provider/dist/package.json",
            r#"{ "name": "@fixture/provider", "version": "1.0.0" }"#,
        );
        project.write_file(
            "packages/provider/dist/index.js",
            "module.exports = 'dist';\n",
        );
        project.write_file(
            "packages/app/package.json",
            r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "optionalDependencies": { "@fixture/provider": "file:../provider/dist" },
  "peerDependencies": { "@fixture/provider": "workspace:*" }
}"#,
        );
        let output = install_with(
            &project,
            &mock,
            "packages/app",
            store_version,
            &["--omit", "optional"],
        );
        assert_install_succeeded(&output, store_version);
        assert_eq!(
            node_require(&project, "packages/app", "@fixture/provider"),
            "dist",
            "{store_version}: the required peer keeps the member"
        );
    }
}

#[tokio::test]
async fn a_registry_copy_gets_no_root_under_an_own_peer_linked_to_its_member() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "@fixture/provider",
            "version": "1.0.0",
            "bin": { "prov-reg-bin": "bin.js" }
        }),
        &[
            ("index.js", b"module.exports = 'registry provider';\n"),
            ("bin.js", b"#!/usr/bin/env node\n"),
        ],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "zz-plugin",
            "version": "1.0.0",
            "peerDependencies": { "@fixture/provider": "^1.0.0" }
        }),
        &[("index.js", b"module.exports = 'plugin';\n")],
    )
    .await;
    let project = own_peer_with_registry_dependencies(&mock).await;
    lib_without_the_peer(&project);
    project.write_file(
        "packages/provider/package.json",
        r#"{
  "name": "@fixture/provider",
  "version": "1.0.0",
  "publishConfig": { "directory": "dist" }
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "zz-plugin": "1.0.0" },
  "peerDependencies": { "@fixture/provider": "workspace:*" }
}"#,
    );
    let output = install_with(&project, &mock, "packages/app", "v2", &[]);
    assert_install_succeeded(&output, "unbuilt publish directory");
    assert!(
        !project.file_exists("packages/app/node_modules/.bin/prov-reg-bin"),
        "the registry copy isn't a root of the app"
    );
    let lockfile =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap()
            .project_importer("packages/app")
            .unwrap();
    assert!(
        !lockfile
            .ambient_peer_installs
            .iter()
            .any(|name| name == "@fixture/provider"),
        "{:?}",
        lockfile.ambient_peer_installs
    );
}

#[tokio::test]
async fn a_v1_install_without_dependencies_that_omits_an_optional_peer_isnt_up_to_date() {
    let mock = MockRegistry::start().await;
    let project = own_peer_with_registry_dependencies(&mock).await;
    lib_without_the_peer(&project);
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "peerDependencies": { "@fixture/provider": "workspace:*" },
  "peerDependenciesMeta": { "@fixture/provider": { "optional": true } }
}"#,
    );
    let output = install_with(
        &project,
        &mock,
        "packages/app",
        "v1",
        &["--omit", "optional"],
    );
    assert_install_succeeded(&output, "--omit optional");
    assert!(!project.file_exists("packages/app/.lpm/install-hash"));
    let output = install_with(&project, &mock, "packages/app", "v1", &[]);
    assert_install_succeeded(&output, "default");
    assert!(project.file_exists("packages/app/node_modules/@fixture/provider"));
}

#[tokio::test]
async fn a_union_held_at_14_installs_a_resolved_members_optional_dependencies_the_same_cold_and_frozen()
 {
    let mock = MockRegistry::start().await;
    mount_manifests(
        &mock,
        vec![
            serde_json::json!({ "name": "zz-host", "version": "1.0.0" }),
            serde_json::json!({
                "name": "zz-plugin",
                "version": "1.0.0",
                "peerDependencies": { "zz-host": "^1.0.0" }
            }),
            serde_json::json!({ "name": "zz-host-child", "version": "1.0.0" }),
            serde_json::json!({ "name": "zz-host-optional-child", "version": "1.0.0" }),
            serde_json::json!({
                "name": "zz-optional-host",
                "version": "1.0.0",
                "dependencies": { "zz-host-child": "1.0.0" },
                "optionalDependencies": { "zz-host-optional-child": "1.0.0" }
            }),
            serde_json::json!({
                "name": "zz-required-peer-consumer",
                "version": "1.0.0",
                "peerDependencies": { "zz-optional-host": "^1.0.0" }
            }),
        ],
    )
    .await;
    let project = workspace_with_one_peer_edge();
    install_in(&project, &mock, ".", &["--recursive"]);
    age_workspace_lockfile(&project, 14);
    project.write_file(
        "packages/two/package.json",
        r#"{
  "name": "@fixture/two",
  "version": "1.0.0",
  "dependencies": { "zz-host": "1.0.0", "zz-required-peer-consumer": "1.0.0" },
  "optionalDependencies": { "zz-optional-host": "1.0.0" }
}"#,
    );
    let optional_child_installed = |project: &TempProject| {
        let output = std::process::Command::new("node")
            .current_dir(project.path().join("packages/two"))
            .arg("-e")
            .arg(
                "const fs = require('fs');\
                 const consumer = fs.realpathSync(require.resolve('zz-required-peer-consumer/package.json'));\
                 const host = fs.realpathSync(require.resolve('zz-optional-host/package.json', { paths: [consumer] }));\
                 require.resolve('zz-host-child/package.json', { paths: [host] });\
                 let optional = true;\
                 try { require.resolve('zz-host-optional-child/package.json', { paths: [host] }); }\
                 catch { optional = false; }\
                 process.stdout.write(String(optional));",
            )
            .output()
            .expect("run node");
        assert!(
            output.status.success(),
            "the required peer's host and its required child resolve: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout == b"true"
    };

    install_in(&project, &mock, ".", &["--recursive", "--omit", "optional"]);
    let written = project.read_file(lpm_lockfile::LOCKFILE_NAME);
    assert_eq!(
        lpm_lockfile::Lockfile::from_toml(&written)
            .unwrap()
            .metadata
            .lockfile_version,
        lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
        "packages/one's unrecorded edges hold the union at 14"
    );
    assert!(!optional_child_installed(&project), "cold");

    clear_install_state(&project, &["packages/two"]);
    install_in(
        &project,
        &mock,
        ".",
        &["--recursive", "--frozen-lockfile", "--omit", "optional"],
    );
    assert!(
        !optional_child_installed(&project),
        "frozen installs what the cold install did"
    );
    assert_eq!(project.read_file(lpm_lockfile::LOCKFILE_NAME), written);
}

/// Whether `plugin`, installed from the registry into `packages/app`, sees the
/// same `@fixture/core` instance app links, and what that instance exports.
#[tokio::test]
async fn a_registry_package_reaching_a_member_leaves_the_members_own_dependencies_to_its_install() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "plugin",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "@fixture/core": "^1.0.0" }
        }),
        &[("index.js", b"exports.core = require('@fixture/core');\n")],
    )
    .await;
    for store_version in store_versions(&["v1", "v2", "v3"]) {
        let project = TempProject::empty(
            r#"{ "name": "plugin-peer", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        // A local folder dependency is no registry range: a resolver that
        // walked into the member would reject it.
        project.write_file(
            "packages/core/package.json",
            r#"{ "name": "@fixture/core", "version": "1.0.0", "dependencies": { "leaf": "file:./vendor/leaf" } }"#,
        );
        project.write_file(
            "packages/core/vendor/leaf/package.json",
            r#"{ "name": "leaf", "version": "1.0.0", "main": "index.js" }"#,
        );
        project.write_file(
            "packages/core/vendor/leaf/index.js",
            "module.exports = 'leaf';\n",
        );
        project.write_file(
            "packages/core/index.js",
            "exports.value = 'first+' + require('leaf');\n",
        );
        project.write_file(
            "packages/app/package.json",
            r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/core": "workspace:*", "plugin": "1.0.0" }
}"#,
        );

        let output = install_with(&project, &mock, "packages/app", store_version, &[]);

        assert_install_succeeded(&output, store_version);
        assert_eq!(
            plugin_sees_apps_core(&project),
            "same:first+leaf",
            "{store_version}: the plugin loads the member, which resolves its own dependency"
        );
    }
}

#[tokio::test]
async fn a_member_gaining_a_dependency_leaves_a_lockfile_that_links_it_current() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "plugin",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "@fixture/core": "^1.0.0" }
        }),
        &[("index.js", b"exports.core = require('@fixture/core');\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    for store_version in store_versions(&["v1", "v2", "v3"]) {
        let project = TempProject::empty(
            r#"{ "name": "plugin-peer", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        project.write_file(
            "packages/core/package.json",
            r#"{ "name": "@fixture/core", "version": "1.0.0" }"#,
        );
        project.write_file("packages/core/index.js", "exports.value = 'first';\n");
        project.write_file(
            "packages/app/package.json",
            r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/core": "workspace:*", "plugin": "1.0.0" }
}"#,
        );
        let output = install_with(&project, &mock, "packages/app", store_version, &[]);
        assert_install_succeeded(&output, &format!("{store_version}: cold"));

        project.write_file(
            "packages/core/package.json",
            r#"{ "name": "@fixture/core", "version": "1.0.0", "dependencies": { "leaf": "1.0.0" } }"#,
        );
        project.write_file(
            "packages/core/index.js",
            "exports.value = 'first+' + require('leaf');\n",
        );
        let output = install_with(&project, &mock, "packages/core", store_version, &[]);
        assert_install_succeeded(
            &output,
            &format!("{store_version}: the member's own install"),
        );

        let output = install_with(
            &project,
            &mock,
            "packages/app",
            store_version,
            &["--frozen-lockfile"],
        );
        assert_install_succeeded(
            &output,
            &format!("{store_version}: the app's lockfile still describes how it links the member"),
        );
        assert_eq!(
            plugin_sees_apps_core(&project),
            "same:first+leaf",
            "{store_version}"
        );
    }
}

#[test]
fn a_project_links_only_the_members_it_declares() {
    for store_version in ["v1", "v2", "v3"] {
        let project = TempProject::empty(
            r#"{ "name": "declared-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        project.write_file(
            "packages/m3/package.json",
            r#"{ "name": "m3", "version": "1.0.0" }"#,
        );
        project.write_file("packages/m3/index.js", "module.exports = 'm3';\n");
        project.write_file(
            "packages/m2/package.json",
            r#"{ "name": "m2", "version": "1.0.0", "dependencies": { "m3": "workspace:*" } }"#,
        );
        project.write_file(
            "packages/m2/index.js",
            "module.exports = 'm2+' + require('m3');\n",
        );
        project.write_file(
            "packages/app/package.json",
            r#"{ "name": "app", "version": "1.0.0", "dependencies": { "m2": "workspace:*" } }"#,
        );

        let output = lpm(&project)
            .env("LPM_STORE_VERSION", store_version)
            .current_dir(project.path().join("packages/app"))
            .arg("install")
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install in app");

        assert_install_succeeded(&output, store_version);
        assert_eq!(
            node_require(&project, "packages/app", "m2"),
            "m2+m3",
            "{store_version}"
        );
        assert!(
            project
                .path()
                .join("packages/app/node_modules/m3")
                .symlink_metadata()
                .is_err(),
            "{store_version}: m3 is m2's dependency, linked in m2's own install"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_linked_members_bins_run_from_the_projects_bin_directory_and_follow_its_edits() {
    for store_version in ["v1", "v2", "v3"] {
        let project = TempProject::empty(
            r#"{ "name": "bin-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        project.write_file(
            "packages/local-tool/package.json",
            r#"{ "name": "local-tool", "version": "1.0.0", "bin": { "local-tool": "bin/tool.js" } }"#,
        );
        project.write_file(
            "packages/local-tool/bin/tool.js",
            "#!/usr/bin/env node\nprocess.stdout.write('first');\n",
        );
        project.write_file(
            "packages/app/package.json",
            r#"{ "name": "app", "version": "1.0.0", "dependencies": { "local-tool": "workspace:*" } }"#,
        );
        let install = || {
            let output = lpm(&project)
                .env("LPM_STORE_VERSION", store_version)
                .current_dir(project.path().join("packages/app"))
                .arg("install")
                .args(INSTALL_FLAGS)
                .output()
                .expect("run install in app");
            assert_install_succeeded(&output, store_version);
        };
        let shim = project
            .path()
            .join("packages/app/node_modules/.bin/local-tool");
        let run_tool = || {
            let output = std::process::Command::new(&shim)
                .current_dir(project.path().join("packages/app"))
                .output()
                .expect("run the member's bin");
            assert!(
                output.status.success(),
                "{store_version}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).into_owned()
        };

        install();
        assert_eq!(run_tool(), "first", "{store_version}");

        project.write_file(
            "packages/local-tool/bin/tool.js",
            "#!/usr/bin/env node\nprocess.stdout.write('edited');\n",
        );
        assert_eq!(
            run_tool(),
            "edited",
            "{store_version}: the shim runs the member's script"
        );

        project.write_file(
            "packages/local-tool/package.json",
            r#"{ "name": "local-tool", "version": "1.0.0" }"#,
        );
        install();
        assert!(
            shim.symlink_metadata().is_err(),
            "{store_version}: a bin the member no longer declares leaves the project"
        );
    }
}

fn plugin_sees_apps_core(project: &TempProject) -> String {
    let output = std::process::Command::new("node")
        .current_dir(project.path().join("packages/app"))
        .arg("-e")
        .arg(
            "const core = require('@fixture/core'); \
             const plugin = require('plugin'); \
             process.stdout.write((plugin.core === core ? 'same:' : 'different:') + core.value)",
        )
        .output()
        .expect("run node");
    assert!(
        output.status.success(),
        "require from app failed\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[tokio::test]
async fn a_registry_package_peering_on_a_linked_member_shares_apps_live_instance() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "plugin",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "@fixture/core": "^1.0.0" }
        }),
        &[("index.js", b"exports.core = require('@fixture/core');\n")],
    )
    .await;
    for store_version in store_versions(&["v1", "v2", "v3"]) {
        let project = TempProject::empty(
            r#"{ "name": "plugin-peer", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        project.write_file(
            "packages/core/package.json",
            r#"{ "name": "@fixture/core", "version": "1.0.0" }"#,
        );
        project.write_file("packages/core/index.js", "exports.value = 'first';\n");
        project.write_file(
            "packages/app/package.json",
            r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/core": "workspace:*", "plugin": "1.0.0" }
}"#,
        );
        let install = |args: &[&str], step: &str| {
            let output = install_with(&project, &mock, "packages/app", store_version, args);
            assert_install_succeeded(&output, &format!("{store_version}: {step}"));
        };

        install(&[], "cold");
        assert_eq!(
            plugin_sees_apps_core(&project),
            "same:first",
            "{store_version}: cold"
        );

        if store_version != "v1" {
            let app_dir = project.path().join("packages/app");
            let prune = lpm_with_registry(&project, &mock.url())
                .env("LPM_STORE_VERSION", store_version)
                .args(["cache", "prune", "--apply", "--json", "--project"])
                .arg(&app_dir)
                .output()
                .expect("run cache prune");
            assert!(
                prune.status.success(),
                "{store_version}: prune accepts the member's linked entry\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&prune.stdout),
                String::from_utf8_lossy(&prune.stderr)
            );
            assert_eq!(
                plugin_sees_apps_core(&project),
                "same:first",
                "{store_version}: prune keeps the entries the app reaches"
            );
            let verify = lpm(&project)
                .env("LPM_STORE_VERSION", store_version)
                .args(["--json", "store", "verify", "--deep"])
                .output()
                .expect("run store verify");
            assert!(
                verify.status.success(),
                "{store_version}: store verify accepts the member's linked entry\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&verify.stdout),
                String::from_utf8_lossy(&verify.stderr)
            );
        }

        project.write_file("packages/core/index.js", "exports.value = 'edited';\n");
        assert_eq!(
            plugin_sees_apps_core(&project),
            "same:edited",
            "{store_version}: an edit reaches the plugin without an install"
        );

        for (args, step) in [
            (&["--frozen-lockfile"][..], "frozen"),
            (&["--offline"][..], "offline"),
        ] {
            remove_install_state(&project, "packages/app");
            install(args, step);
            assert_eq!(
                plugin_sees_apps_core(&project),
                "same:edited",
                "{store_version}: {step}"
            );
        }
    }
}

#[tokio::test]
async fn a_member_a_registry_package_depends_on_gets_its_own_install() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "connector",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "@fixture/helper": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = 'connector+' + require('@fixture/helper');\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    for (store_version, dir, args) in [
        ("v2", "packages/app", &[][..]),
        ("v3", "packages/app", &[][..]),
        ("v2", "", &["--recursive", "--filter", "@fixture/app"][..]),
    ] {
        let context = format!("{store_version} in {dir:?} with {args:?}");
        let project = TempProject::empty(
            r#"{ "name": "connector-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        project.write_file(
            "packages/helper/package.json",
            r#"{ "name": "@fixture/helper", "version": "1.0.0", "dependencies": { "leaf": "1.0.0" } }"#,
        );
        project.write_file(
            "packages/helper/index.js",
            "module.exports = 'helper+' + require('leaf');\n",
        );
        project.write_file(
            "packages/app/package.json",
            r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "connector": "1.0.0" } }"#,
        );
        let output = install_with(&project, &mock, dir, store_version, args);
        assert_install_succeeded(&output, &context);
        assert_eq!(
            node_require(&project, "packages/app", "connector"),
            "connector+helper+leaf",
            "{context}: the connector reaches the helper's directory, whose own install provides leaf"
        );
        let helper = std::fs::canonicalize(project.path().join("packages/helper")).unwrap();
        let resolved = std::process::Command::new("node")
            .current_dir(project.path().join("packages/app"))
            .arg("-e")
            .arg(
                "const path = require('path'); \
                 process.stdout.write(path.dirname(require.resolve('@fixture/helper/package.json', \
                 { paths: [path.dirname(require.resolve('connector'))] })))",
            )
            .output()
            .expect("run node");
        assert_eq!(
            String::from_utf8_lossy(&resolved.stdout),
            plain_path(&helper),
            "{context}: the connector links the helper's directory\nstderr: {}",
            String::from_utf8_lossy(&resolved.stderr)
        );
    }
}

#[tokio::test]
async fn a_first_ci_install_that_reaches_a_member_through_a_registry_package_writes_both_importers()
{
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "connector",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "@fixture/helper": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = 'connector+' + require('@fixture/helper');\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    for (dir, args) in [
        ("packages/app", &[][..]),
        ("", &["--recursive", "--filter", "@fixture/app"][..]),
    ] {
        let context = format!("CI install in {dir:?} with {args:?}");
        let project = TempProject::empty(
            r#"{ "name": "connector-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        project.write_file(
            "packages/helper/package.json",
            r#"{ "name": "@fixture/helper", "version": "1.0.0", "dependencies": { "leaf": "1.0.0" } }"#,
        );
        project.write_file(
            "packages/helper/index.js",
            "module.exports = 'helper+' + require('leaf');\n",
        );
        project.write_file(
            "packages/app/package.json",
            r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "connector": "1.0.0" } }"#,
        );

        // No lockfile at the start: the helper, reached only through the
        // connector, installs after app wrote the first lpm.lock, and the
        // command must not freeze itself against that lockfile.
        let output = lpm_with_registry(&project, &mock.url())
            .env("CI", "true")
            .env("LPM_STORE_VERSION", "v2")
            .current_dir(project.path().join(dir))
            .arg("install")
            .args(args)
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install");

        assert_install_succeeded(&output, &context);
        let lockfile = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
        for importer in ["packages/app", "packages/helper"] {
            assert!(
                lockfile.contains(importer),
                "{context}: {importer} missing:\n{lockfile}"
            );
        }
        assert_eq!(
            node_require(&project, "packages/app", "connector"),
            "connector+helper+leaf",
            "{context}: the helper got its own install"
        );
    }
}

#[tokio::test]
async fn a_filtered_install_installs_a_member_the_project_links_by_path_under_an_alias() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    for (store_version, dir, args) in [
        ("v2", "", &["--recursive", "--filter", "@fixture/app"][..]),
        ("v2", "packages/app", &[][..]),
        ("v1", "", &["--recursive", "--filter", "@fixture/app"][..]),
    ] {
        let context = format!("{store_version} in {dir:?} with {args:?}");
        let project = TempProject::empty(
            r#"{ "name": "alias-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        project.write_file(
            "packages/helper/package.json",
            r#"{ "name": "@fixture/helper", "version": "1.0.0", "dependencies": { "leaf": "1.0.0" } }"#,
        );
        project.write_file(
            "packages/helper/index.js",
            "module.exports = 'helper+' + require('leaf');\n",
        );
        project.write_file(
            "packages/app/package.json",
            r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "assist": "file:../helper" } }"#,
        );
        let output = install_with(&project, &mock, dir, store_version, args);
        assert_install_succeeded(&output, &context);
        assert_eq!(
            node_require(&project, "packages/app", "assist"),
            "helper+leaf",
            "{context}: the helper's own install provides leaf"
        );
    }
}

/// A workspace whose `lpm.lock` records `@fixture/lib`, a member app links by
/// path, as a copy with its own dependency, as a release that installed
/// members from the store wrote it; lib's own install is in place.
/// The shapes of `lib` an older lockfile records as a copy: with a
/// dependency, its row has an edge; without one, a bare row.
const RECORDED_LIB_SHAPES: [LibShape; 2] = [LibShape::WithDependency, LibShape::Bare];

#[derive(Clone, Copy, Debug)]
enum LibShape {
    WithDependency,
    Bare,
}

impl LibShape {
    /// What `require('@fixture/lib')` returns.
    fn exports(self) -> &'static str {
        match self {
            Self::WithDependency => "lib+leaf",
            Self::Bare => "lib",
        }
    }
}

async fn workspace_with_a_lockfile_recording_a_member_copy(
    mock: &MockRegistry,
    store_version: &str,
    shape: LibShape,
) -> TempProject {
    let project = TempProject::empty(
        r#"{ "name": "copy-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/app"] }"#,
    );
    match shape {
        LibShape::WithDependency => {
            project.write_file(
                "packages/lib/package.json",
                r#"{ "name": "@fixture/lib", "version": "1.0.0", "dependencies": { "leaf": "1.0.0" } }"#,
            );
            project.write_file(
                "packages/lib/index.js",
                "module.exports = 'lib+' + require('leaf');\n",
            );
        }
        LibShape::Bare => {
            project.write_file(
                "packages/lib/package.json",
                r#"{ "name": "@fixture/lib", "version": "1.0.0" }"#,
            );
            project.write_file("packages/lib/index.js", "module.exports = 'lib';\n");
        }
    }
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "file:../lib" } }"#,
    );
    let output = install_with(&project, mock, "packages/app", store_version, &[]);
    assert_install_succeeded(&output, "install with lib as a plain folder");
    let recorded = app_lockfile_package(&project, "@fixture/lib");
    let expected: Vec<String> = match shape {
        LibShape::WithDependency => vec!["leaf@1.0.0".to_string()],
        LibShape::Bare => Vec::new(),
    };
    assert_eq!(
        recorded.map(|package| package.dependencies),
        Some(expected),
        "the copy is recorded"
    );

    project.write_file(
        "package.json",
        r#"{ "name": "copy-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    let output = install_with(&project, mock, "packages/lib", store_version, &[]);
    assert_install_succeeded(&output, "lib's own install");
    project
}

fn app_lockfile_package(project: &TempProject, name: &str) -> Option<lpm_lockfile::LockedPackage> {
    let union =
        lpm_lockfile::Lockfile::read_fast(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
            .expect("lockfile parses");
    union
        .project_importer("packages/app")
        .expect("the app's projection")
        .packages
        .into_iter()
        .find(|package| package.name == name)
}

fn lib_is_linked_to_its_directory(project: &TempProject) -> bool {
    matches!(
        (
            std::fs::canonicalize(project.path().join("packages/app/node_modules/@fixture/lib")),
            std::fs::canonicalize(project.path().join("packages/lib")),
        ),
        (Ok(linked), Ok(member)) if linked == member
    )
}

#[tokio::test]
async fn a_frozen_or_offline_install_links_a_member_an_older_lockfile_records_as_a_copy() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    for (store_version, shape) in ["v2", "v3"]
        .into_iter()
        .flat_map(|store_version| RECORDED_LIB_SHAPES.map(|shape| (store_version, shape)))
    {
        for args in [&["--frozen-lockfile"][..], &["--offline"][..]] {
            let context = format!("{store_version} {shape:?} {args:?}");
            let project =
                workspace_with_a_lockfile_recording_a_member_copy(&mock, store_version, shape)
                    .await;
            let written = project.read_file(lpm_lockfile::LOCKFILE_NAME);
            remove_install_state(&project, "packages/app");

            let output = install_with(&project, &mock, "packages/app", store_version, args);
            assert_install_succeeded(&output, &context);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains(
                    "lpm.lock records workspace member @fixture/lib as a copy, which this install links to its directory instead; run `lpm install` and commit lpm.lock"
                ),
                "{context}: the install says the lockfile is out of date\n{stderr}"
            );
            assert!(lib_is_linked_to_its_directory(&project), "{context}");
            assert_eq!(
                node_require(&project, "packages/app", "@fixture/lib"),
                shape.exports()
            );
            assert_eq!(
                project.read_file(lpm_lockfile::LOCKFILE_NAME),
                written,
                "{context}: the replay leaves lpm.lock as it is"
            );
            assert!(
                !project
                    .path()
                    .join("packages/app/.lpm/install-hash")
                    .exists(),
                "{context}: the install isn't recorded as up to date"
            );

            let output = install_with(&project, &mock, "packages/app", store_version, &[]);
            assert_install_succeeded(&output, &format!("{context}: then online"));
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains("resolving again to link them to their directories"),
                "{context}: online resolves again\n{stderr}"
            );
            assert!(
                app_lockfile_package(&project, "@fixture/lib").is_none(),
                "{context}: the rewritten lockfile records lib as a link, with no row"
            );
            assert!(
                app_lockfile_package(&project, "leaf").is_none(),
                "{context}: the copy's dependency leaves the app's graph"
            );

            remove_install_state(&project, "packages/app");
            let output = install_with(&project, &mock, "packages/app", store_version, args);
            assert_install_succeeded(&output, &format!("{context}: after the rewrite"));
            assert!(
                !String::from_utf8_lossy(&output.stderr).contains("as a copy"),
                "{context}: the rewritten lockfile replays without the warning"
            );
            // An offline install records no install state of its own.
            if args == ["--frozen-lockfile"] {
                assert!(
                    project
                        .path()
                        .join("packages/app/.lpm/install-hash")
                        .exists(),
                    "{context}: the replay is recorded"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_recursive_frozen_install_withholds_the_record_of_a_member_an_older_lockfile_copies() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    let project =
        workspace_with_a_lockfile_recording_a_member_copy(&mock, "v2", LibShape::WithDependency)
            .await;
    remove_install_state(&project, "packages/app");
    let output = install_with(
        &project,
        &mock,
        "",
        "v2",
        &[
            "--recursive",
            "--filter",
            "@fixture/app",
            "--frozen-lockfile",
        ],
    );
    assert_install_succeeded(&output, "recursive frozen");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("lpm.lock records workspace member @fixture/lib as a copy"),
        "{stderr}"
    );
    assert!(lib_is_linked_to_its_directory(&project));
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/lib"),
        "lib+leaf"
    );
    assert!(
        !project
            .path()
            .join("packages/app/.lpm/install-hash")
            .exists(),
        "the app's install isn't recorded as up to date"
    );
}

#[tokio::test]
async fn edits_to_a_linked_member_reach_its_consumers_without_an_install() {
    let mock = MockRegistry::start().await;
    for store_version in ["v1", "v2", "v3"] {
        for (dir, args) in [("packages/app", &[][..]), ("", &["--recursive"][..])] {
            let context = format!("{store_version} in {dir:?} with {args:?}");
            let project = TempProject::empty(
                r#"{ "name": "live-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
            );
            project.write_file(
                "packages/lib/package.json",
                r#"{ "name": "@fixture/lib", "version": "1.0.0" }"#,
            );
            project.write_file("packages/lib/index.js", "module.exports = 'first';\n");
            project.write_file(
                "packages/app/package.json",
                r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*" } }"#,
            );
            let output = install_with(&project, &mock, dir, store_version, args);
            assert_install_succeeded(&output, &context);
            assert_eq!(
                node_require(&project, "packages/app", "@fixture/lib"),
                "first"
            );

            project.write_file("packages/lib/index.js", "module.exports = 'edited';\n");
            assert_eq!(
                node_require(&project, "packages/app", "@fixture/lib"),
                "edited",
                "{context}: the edit reaches app at once"
            );
            project.write_file("packages/lib/extra.js", "module.exports = 'added';\n");
            assert_eq!(
                node_require(&project, "packages/app", "@fixture/lib/extra.js"),
                "added",
                "{context}: a new file reaches app at once"
            );

            let output = install_with(&project, &mock, dir, store_version, args);
            assert_install_succeeded(&output, &format!("{context}: again"));
            assert_eq!(
                node_require(&project, "packages/app", "@fixture/lib"),
                "edited",
                "{context}: another install keeps the link"
            );
            assert!(
                lib_is_linked_to_its_directory(&project),
                "{context}: app links lib's directory"
            );
        }
    }
}

#[tokio::test]
async fn a_member_two_projects_reach_is_one_instance() {
    let mock = MockRegistry::start().await;
    for store_version in ["v1", "v2", "v3"] {
        let project = TempProject::empty(
            r#"{ "name": "one-instance", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        project.write_file(
            "packages/bar/package.json",
            r#"{ "name": "@fixture/bar", "version": "1.0.0" }"#,
        );
        project.write_file("packages/bar/index.js", "module.exports = {};\n");
        project.write_file(
            "packages/foo/package.json",
            r#"{ "name": "@fixture/foo", "version": "1.0.0", "dependencies": { "@fixture/bar": "workspace:*" } }"#,
        );
        project.write_file(
            "packages/foo/index.js",
            "exports.bar = require('@fixture/bar');\n",
        );
        project.write_file(
            "packages/app/package.json",
            r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/foo": "workspace:*", "@fixture/bar": "workspace:*" }
}"#,
        );
        let output = install_with(&project, &mock, "packages/app", store_version, &[]);
        assert_install_succeeded(&output, store_version);
        let output = std::process::Command::new("node")
            .current_dir(project.path().join("packages/app"))
            .arg("-e")
            .arg(
                "process.stdout.write(String(require('@fixture/foo').bar === require('@fixture/bar')))",
            )
            .output()
            .expect("run node");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "true",
            "{store_version}: foo's bar is app's bar\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn an_up_to_date_install_that_copied_a_member_is_linked_again_once() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{ "name": "relink-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0" }"#,
    );
    project.write_file("packages/lib/index.js", "module.exports = 'source';\n");
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*" } }"#,
    );
    let output = install_with(&project, &mock, "packages/app", "v2", &[]);
    assert_install_succeeded(&output, "first install");

    // What an earlier layout left behind: a copy of lib where the link is,
    // under an install record of that layout.
    let link = project
        .path()
        .join("packages/app/node_modules/@fixture/lib");
    std::fs::remove_file(&link).unwrap();
    std::fs::create_dir_all(&link).unwrap();
    std::fs::write(
        link.join("package.json"),
        project.read_file("packages/lib/package.json"),
    )
    .unwrap();
    std::fs::write(link.join("index.js"), "module.exports = 'copy';\n").unwrap();
    let hash_file = project.path().join("packages/app/.lpm/install-hash");
    let recorded = std::fs::read_to_string(&hash_file).unwrap();
    let earlier: String = recorded
        .lines()
        .map(|line| {
            if line.starts_with("w:") {
                "w:3\n".to_string()
            } else {
                format!("{line}\n")
            }
        })
        .collect();
    std::fs::write(&hash_file, earlier).unwrap();

    let output = install_with(&project, &mock, "packages/app", "v2", &[]);
    assert_install_succeeded(&output, "install over the earlier layout");
    assert!(lib_is_linked_to_its_directory(&project));
    assert_eq!(
        node_require(&project, "packages/app", "@fixture/lib"),
        "source"
    );

    let again = install_with(&project, &mock, "packages/app", "v2", &["--json"]);
    assert_install_succeeded(&again, "install after the relink");
    let report: serde_json::Value = serde_json::from_slice(&again.stdout).unwrap();
    assert_eq!(
        report["up_to_date"], true,
        "the relink happens once: {report}"
    );
}

/// A registry `connector` depending on member `@fixture/helper`, which
/// depends on registry `leaf`.
async fn mount_connector(mock: &MockRegistry) {
    mock.with_manifest_package(
        serde_json::json!({
            "name": "connector",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "@fixture/helper": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = 'connector+' + require('@fixture/helper');\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
}

/// A workspace whose `app` depends on the registry `connector`, which
/// reaches member `helper`; `helper` also declares `helper_extra` (JSON
/// object members, or empty).
fn connector_workspace(helper_extra: &str) -> TempProject {
    let project = TempProject::empty(
        r#"{ "name": "connector-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/helper/package.json",
        &format!(
            r#"{{ "name": "@fixture/helper", "version": "1.0.0", "dependencies": {{ "leaf": "1.0.0" }}{helper_extra} }}"#
        ),
    );
    project.write_file(
        "packages/helper/index.js",
        "module.exports = 'helper+' + require('leaf');\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "connector": "1.0.0" } }"#,
    );
    project
}

#[tokio::test]
async fn a_member_a_projects_graph_reaches_is_repaired_by_the_projects_next_install() {
    let mock = MockRegistry::start().await;
    mount_connector(&mock).await;
    for (store_version, dir, args) in [
        ("v2", "packages/app", &[][..]),
        ("v3", "packages/app", &[][..]),
        ("v2", "", &["--recursive", "--filter", "@fixture/app"][..]),
    ] {
        let context = format!("{store_version} in {dir:?} with {args:?}");
        let project = connector_workspace("");
        assert_install_succeeded(
            &install_with(&project, &mock, dir, store_version, args),
            &context,
        );
        std::fs::remove_dir_all(project.path().join("packages/helper/node_modules")).unwrap();

        assert_install_succeeded(
            &install_with(&project, &mock, dir, store_version, args),
            &format!("{context}: again"),
        );
        assert_eq!(
            node_require(&project, "packages/app", "connector"),
            "connector+helper+leaf",
            "{context}: the app's lockfile names the helper, whose own install is put back"
        );
    }
}

#[tokio::test]
async fn a_failed_install_of_a_reached_member_is_retried_by_the_next_install() {
    let mock = MockRegistry::start().await;
    mount_connector(&mock).await;
    let project = connector_workspace(r#", "devDependencies": { "late": "1.0.0" }"#);

    let first = install_with(&project, &mock, "packages/app", "v2", &[]);
    assert!(
        !first.status.success(),
        "the helper's own install needs `late`, which the registry lacks yet"
    );
    mock.with_manifest_package(
        serde_json::json!({ "name": "late", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'late';\n")],
    )
    .await;

    let retry = install_with(&project, &mock, "packages/app", "v2", &[]);
    assert_install_succeeded(&retry, "the retry installs the helper");
    assert_eq!(
        node_require(&project, "packages/app", "connector"),
        "connector+helper+leaf"
    );
}

#[tokio::test]
async fn installing_a_workspace_dependency_records_every_member_the_install_reaches() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    for (dir, args) in [
        ("packages/app", &["@fixture/lib@workspace:*"][..]),
        (
            "",
            &["--filter", "@fixture/app", "@fixture/lib@workspace:*"][..],
        ),
    ] {
        let context = format!("in {dir:?} with {args:?}");
        let project = TempProject::empty(
            r#"{ "name": "install-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        project.write_file(
            "packages/lib/package.json",
            r#"{ "name": "@fixture/lib", "version": "1.0.0", "dependencies": { "leaf": "1.0.0" } }"#,
        );
        project.write_file(
            "packages/lib/index.js",
            "module.exports = 'lib+' + require('leaf');\n",
        );
        project.write_file(
            "packages/app/package.json",
            r#"{ "name": "@fixture/app", "version": "1.0.0" }"#,
        );

        assert_install_succeeded(&install_with(&project, &mock, dir, "v2", args), &context);
        assert!(
            target_has_lockfile_projection(&project, "packages/lib"),
            "{context}: the member the install reached keeps its importer"
        );
        assert_install_succeeded(
            &install_with(
                &project,
                &mock,
                "packages/app",
                "v2",
                &["--frozen-lockfile"],
            ),
            &format!("{context}: the lockfile the install wrote replays"),
        );
        assert_eq!(
            node_require(&project, "packages/app", "@fixture/lib"),
            "lib+leaf"
        );
    }
}

#[tokio::test]
async fn installing_a_workspace_dependency_in_several_members_records_every_member_the_install_reaches()
 {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    for store_version in ["v2", "v3"] {
        let project = TempProject::empty(
            r#"{ "name": "install-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        project.write_file(
            "packages/lib/package.json",
            r#"{ "name": "@fixture/lib", "version": "1.0.0", "dependencies": { "@fixture/lib2": "workspace:*", "leaf": "1.0.0" } }"#,
        );
        project.write_file(
            "packages/lib/index.js",
            "module.exports = 'lib+' + require('@fixture/lib2');\n",
        );
        project.write_file(
            "packages/lib2/package.json",
            r#"{ "name": "@fixture/lib2", "version": "1.0.0", "dependencies": { "leaf": "1.0.0" } }"#,
        );
        project.write_file(
            "packages/lib2/index.js",
            "module.exports = 'lib2+' + require('leaf');\n",
        );
        for app in ["app1", "app2"] {
            project.write_file(
                &format!("packages/{app}/package.json"),
                &format!(r#"{{ "name": "@fixture/{app}", "version": "1.0.0" }}"#),
            );
        }

        // Two targets, so the install runs them side by side on their own tasks.
        assert_install_succeeded(
            &install_with(
                &project,
                &mock,
                "",
                store_version,
                &[
                    "--filter",
                    "@fixture/app1",
                    "--filter",
                    "@fixture/app2",
                    "@fixture/lib@workspace:*",
                ],
            ),
            &format!("{store_version}: install in two members"),
        );
        for member in ["packages/lib", "packages/lib2"] {
            assert!(
                target_has_lockfile_projection(&project, member),
                "{store_version}: {member} keeps its importer"
            );
        }
        assert_install_succeeded(
            &install_with(
                &project,
                &mock,
                "",
                store_version,
                &[
                    "--recursive",
                    "--filter",
                    "@fixture/app1",
                    "--filter",
                    "@fixture/app2",
                    "--frozen-lockfile",
                ],
            ),
            &format!("{store_version}: the lockfile the add wrote replays"),
        );
        for app in ["app1", "app2"] {
            assert_eq!(
                node_require(&project, &format!("packages/{app}"), "@fixture/lib"),
                "lib+lib2+leaf",
                "{store_version}: {app}"
            );
        }
    }
}

#[tokio::test]
async fn a_filtered_install_installs_a_path_linked_member_before_the_consumers_hooks() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    let project = TempProject::empty(
        r#"{ "name": "hooks-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0", "dependencies": { "leaf": "1.0.0" } }"#,
    );
    project.write_file(
        "packages/lib/index.js",
        "module.exports = 'lib+' + require('leaf');\n",
    );
    project.write_file(
        "packages/a-app/package.json",
        r#"{
  "name": "@fixture/a-app",
  "version": "1.0.0",
  "dependencies": { "assist": "file:../lib" },
  "scripts": { "postinstall": "node -e \"require('assist')\"" }
}"#,
    );

    let output = install_with(
        &project,
        &mock,
        "",
        "v2",
        &[
            "--recursive",
            "--filter",
            "@fixture/a-app",
            "--workspace-concurrency",
            "1",
        ],
    );

    assert_install_succeeded(&output, "the app's hook loads its linked member");
}

#[tokio::test]
async fn a_failed_install_of_a_reached_member_is_the_recursive_runs_one_json_outcome() {
    let mock = MockRegistry::start().await;
    mount_connector(&mock).await;
    let project =
        connector_workspace(r#", "scripts": { "postinstall": "node -e \"process.exit(42)\"" }"#);

    let output = install_with(
        &project,
        &mock,
        "",
        "v2",
        &["--recursive", "--filter", "@fixture/app", "--json"],
    );

    assert!(!output.status.success());
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "stdout is one JSON document: {error}\n{}",
                String::from_utf8_lossy(&output.stdout)
            )
        });
    assert_eq!(
        envelope["success"],
        serde_json::json!(false),
        "{envelope:#}"
    );
}

#[tokio::test]
async fn a_member_only_install_installs_the_workspace_root_it_links() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    for (store_version, dir, args) in [
        ("v2", "examples/basic", &[][..]),
        ("v3", "examples/basic", &[][..]),
        ("v2", "", &["--recursive", "--filter", "basic"][..]),
    ] {
        let context = format!("{store_version} in {dir:?} with {args:?}");
        let project = TempProject::empty(
            r#"{ "name": "mylib", "version": "1.0.0", "workspaces": ["examples/*"], "dependencies": { "leaf": "1.0.0" } }"#,
        );
        project.write_file("index.js", "module.exports = 'mylib+' + require('leaf');\n");
        project.write_file(
            "examples/basic/package.json",
            r#"{ "name": "basic", "version": "1.0.0", "dependencies": { "mylib": "workspace:*" } }"#,
        );

        assert_install_succeeded(
            &install_with(&project, &mock, dir, store_version, args),
            &context,
        );
        assert_eq!(
            node_require(&project, "examples/basic", "mylib"),
            "mylib+leaf",
            "{context}"
        );
    }
}

#[test]
fn installing_a_member_in_a_cycle_runs_each_projects_hooks_once() {
    let project = TempProject::empty(
        r#"{ "name": "cycle-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    for (name, other) in [("app", "lib"), ("lib", "app")] {
        project.write_file(
            &format!("packages/{name}/package.json"),
            &format!(
                r#"{{
  "name": "@fixture/{name}",
  "version": "1.0.0",
  "dependencies": {{ "@fixture/{other}": "workspace:*" }},
  "scripts": {{ "postinstall": "node -e \"require('fs').appendFileSync('../../order.txt', '{name}\\n')\"" }}
}}"#
            ),
        );
    }

    let output = lpm(&project)
        .env("LPM_STORE_VERSION", "v2")
        .current_dir(project.path().join("packages/app"))
        .arg("install")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install in app");

    assert_install_succeeded(&output, "install a member in a cycle");
    let order = project.read_file("order.txt");
    assert_eq!(
        order.lines().filter(|line| *line == "app").count(),
        1,
        "{order}"
    );
    assert_eq!(
        order.lines().filter(|line| *line == "lib").count(),
        1,
        "{order}"
    );
}

#[tokio::test]
async fn omitting_optional_dependencies_leaves_an_optional_member_uninstalled() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    for (dir, args) in [
        ("packages/app", &["--omit", "optional"][..]),
        (
            "",
            &[
                "--recursive",
                "--filter",
                "@fixture/app",
                "--omit",
                "optional",
            ][..],
        ),
    ] {
        let context = format!("in {dir:?} with {args:?}");
        let project = TempProject::empty(
            r#"{ "name": "optional-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        project.write_file(
            "packages/optlib/package.json",
            r#"{
  "name": "@fixture/optlib",
  "version": "1.0.0",
  "dependencies": { "leaf": "1.0.0" },
  "scripts": { "postinstall": "node -e \"require('fs').writeFileSync('hook-ran', '')\"" }
}"#,
        );
        project.write_file(
            "packages/app/package.json",
            r#"{ "name": "@fixture/app", "version": "1.0.0", "optionalDependencies": { "@fixture/optlib": "workspace:*" } }"#,
        );

        let output = install_with(&project, &mock, dir, "v2", args);

        assert_install_succeeded(&output, &context);
        assert!(
            project
                .path()
                .join("packages/app/node_modules/@fixture/optlib")
                .symlink_metadata()
                .is_err(),
            "{context}"
        );
        assert!(
            !project.path().join("packages/optlib/node_modules").exists(),
            "{context}: the omitted member gets no install of its own"
        );
        assert!(
            !project.path().join("packages/optlib/hook-ran").exists(),
            "{context}: the omitted member's hooks don't run"
        );
    }
}

#[tokio::test]
async fn a_forced_install_of_a_member_its_graph_reaches_through_its_publish_directory_terminates() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "plugin",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "@fixture/core": "^1.0.0" }
        }),
        &[("index.js", b"module.exports = 'plugin';\n")],
    )
    .await;
    let project = TempProject::empty(
        r#"{ "name": "publish-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{
  "name": "@fixture/core",
  "version": "1.0.0",
  "publishConfig": { "directory": "dist" },
  "devDependencies": { "plugin": "1.0.0" },
  "scripts": { "postinstall": "node -e \"require('fs').appendFileSync('installs.log', 'x')\"" }
}"#,
    );
    project.write_file(
        "packages/core/dist/package.json",
        r#"{ "name": "@fixture/core", "version": "1.0.0" }"#,
    );
    assert_install_succeeded(
        &install_with(&project, &mock, "packages/core", "v2", &[]),
        "plain",
    );

    let installs_log = project.path().join("packages/core/installs.log");
    for args in [&["--force"][..], &["--offline", "--force"][..]] {
        std::fs::remove_file(&installs_log).unwrap();
        let output = install_with(&project, &mock, "packages/core", "v2", args);
        assert_install_succeeded(&output, &format!("{args:?}"));
        assert_eq!(
            std::fs::read_to_string(&installs_log).unwrap(),
            "x",
            "{args:?}: core installs once"
        );
    }
}

#[test]
fn an_up_to_date_member_install_keeps_the_workspace_record() {
    let project = TempProject::empty(
        r#"{ "name": "record-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0" }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*" } }"#,
    );
    let install = |dir: &str, args: &[&str]| {
        let output = lpm(&project)
            .env("LPM_STORE_VERSION", "v2")
            .current_dir(project.path().join(dir))
            .arg("install")
            .args(args)
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install");
        assert_install_succeeded(&output, &format!("{dir:?} {args:?}"));
    };
    install("", &["--recursive"]);
    install("", &["--recursive"]);
    let record = project.path().join(".lpm/workspace-sync-noop.json");
    assert!(
        record.exists(),
        "the recursive install records the workspace"
    );

    install("packages/app", &[]);

    assert!(
        record.exists(),
        "a member install that changes nothing leaves the record"
    );
}

#[tokio::test]
async fn a_member_a_dropped_dependency_reached_is_no_longer_installed_first() {
    let mock = MockRegistry::start().await;
    mount_connector(&mock).await;
    let project = connector_workspace("");
    assert_install_succeeded(
        &install_with(&project, &mock, "packages/app", "v2", &[]),
        "the app's lockfile names the helper",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "leaf": "1.0.0" } }"#,
    );
    project.write_file(
        "packages/helper/package.json",
        r#"{ "name": "@fixture/helper", "version": "1.0.0", "dependencies": { "absent-from-registry": "1.0.0" } }"#,
    );

    assert_install_succeeded(
        &install_with(&project, &mock, "packages/app", "v2", &[]),
        "the app no longer reaches the helper, whose own install can't succeed",
    );
}

#[tokio::test]
async fn omitting_a_dependency_leaves_a_member_only_it_reaches_uninstalled() {
    let mock = MockRegistry::start().await;
    mount_connector(&mock).await;
    for (section, dir, args) in [
        ("devDependencies", "packages/app", &["--omit", "dev"][..]),
        (
            "devDependencies",
            "",
            &[
                "--recursive",
                "--filter-prod",
                "@fixture/app",
                "--omit",
                "dev",
            ][..],
        ),
        (
            "optionalDependencies",
            "packages/app",
            &["--omit", "optional"][..],
        ),
        (
            "optionalDependencies",
            "",
            &[
                "--recursive",
                "--filter",
                "@fixture/app",
                "--omit",
                "optional",
            ][..],
        ),
    ] {
        let context = format!("{section} in {dir:?} with {args:?}");
        let project = connector_workspace(
            r#", "scripts": { "postinstall": "node -e \"require('fs').writeFileSync('hook-ran', '')\"" }"#,
        );
        project.write_file(
            "packages/app/package.json",
            &format!(
                r#"{{ "name": "@fixture/app", "version": "1.0.0", "{section}": {{ "connector": "1.0.0" }} }}"#
            ),
        );
        assert_install_succeeded(
            &install_with(&project, &mock, "packages/app", "v2", &[]),
            &format!("{context}: the app's lockfile names the helper"),
        );
        std::fs::remove_dir_all(project.path().join("packages/helper/node_modules")).unwrap();
        std::fs::remove_file(project.path().join("packages/helper/hook-ran")).unwrap();

        assert_install_succeeded(&install_with(&project, &mock, dir, "v2", args), &context);
        assert!(
            !project.path().join("packages/helper/node_modules").exists(),
            "{context}: only an omitted dependency reaches the helper"
        );
        assert!(
            !project.path().join("packages/helper/hook-ran").exists(),
            "{context}: the helper's hooks don't run"
        );
    }
}

#[tokio::test]
async fn an_unrelated_cycle_keeps_a_provider_installed_before_its_consumers_hooks() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        let project = TempProject::empty(
            r#"{ "name": "cycle-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        project.write_file(
            "packages/cycle-a/package.json",
            r#"{ "name": "cycle-a", "version": "1.0.0", "dependencies": { "b-alias": "link:../cycle-b" } }"#,
        );
        project.write_file(
            "packages/cycle-b/package.json",
            r#"{ "name": "cycle-b", "version": "1.0.0", "dependencies": { "a-alias": "link:../cycle-a" } }"#,
        );
        project.write_file(
            "packages/app/package.json",
            r#"{
  "name": "app",
  "version": "1.0.0",
  "dependencies": { "provider": "workspace:*" },
  "scripts": { "postinstall": "node -e \"require('fs').accessSync('../provider/hook-ran')\"" }
}"#,
        );
        project.write_file(
            "packages/provider/package.json",
            r#"{
  "name": "provider",
  "version": "1.0.0",
  "scripts": { "postinstall": "node -e \"require('fs').writeFileSync('hook-ran', '')\"" }
}"#,
        );

        assert_install_succeeded(
            &install_with(&project, &mock, "", store_version, &["--recursive"]),
            &format!("{store_version}: the provider's hook runs before the app's"),
        );
    }
}

#[tokio::test]
async fn installing_the_whole_workspace_installs_the_root_before_a_members_hook_that_loads_it() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    for (store_version, case) in [
        ("v2", "cold"),
        ("v3", "cold"),
        ("v2", "fresh clone"),
        ("v2", "root script"),
    ] {
        let context = format!("{store_version}, {case}");
        let root_scripts = if case == "root script" {
            r#", "scripts": { "prepare": "node -e \"\"" }"#
        } else {
            ""
        };
        let project = TempProject::empty(&format!(
            r#"{{ "name": "mylib", "version": "1.0.0", "workspaces": ["examples/*"], "dependencies": {{ "leaf": "1.0.0" }}{root_scripts} }}"#
        ));
        project.write_file("index.js", "module.exports = 'mylib+' + require('leaf');\n");
        project.write_file(
            "examples/basic/package.json",
            r#"{
  "name": "basic",
  "version": "1.0.0",
  "dependencies": { "mylib": "workspace:*" },
  "scripts": { "postinstall": "node -e \"require('mylib')\"" }
}"#,
        );
        if case == "fresh clone" {
            assert_install_succeeded(
                &install_with(
                    &project,
                    &mock,
                    "",
                    store_version,
                    &["--recursive", "--filter", "basic"],
                ),
                &format!("{context}: seeding the lockfile"),
            );
            for dir in [
                "node_modules",
                ".lpm",
                "examples/basic/node_modules",
                "examples/basic/.lpm",
            ] {
                let _ = std::fs::remove_dir_all(project.path().join(dir));
            }
        }

        assert_install_succeeded(
            &install_with(&project, &mock, "", store_version, &[]),
            &context,
        );
    }
}

#[tokio::test]
async fn a_members_hook_runs_after_the_postinstall_of_the_root_it_links() {
    let mock = MockRegistry::start().await;
    for (case, args) in [
        ("filtered", &["--recursive", "--filter", "@fixture/app"][..]),
        ("everything", &["--recursive"][..]),
    ] {
        let project = TempProject::empty(
            r#"{
  "name": "@fixture/root-pkg",
  "version": "1.0.0",
  "workspaces": ["packages/*"],
  "dependencies": { "@fixture/core": "workspace:*" },
  "scripts": { "postinstall": "node -e \"require('fs').writeFileSync('built.txt', 'ok')\"" }
}"#,
        );
        project.write_file(
            "packages/core/package.json",
            r#"{ "name": "@fixture/core", "version": "1.0.0" }"#,
        );
        project.write_file(
            "packages/app/package.json",
            r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "@fixture/root-pkg": "workspace:*" },
  "scripts": { "postinstall": "node -e \"require('fs').readFileSync('../../built.txt')\"" }
}"#,
        );

        assert_install_succeeded(
            &install_with(&project, &mock, "", "v2", args),
            &format!("{case}: the root's postinstall runs before the app's"),
        );
    }
}

/// A registry `connector` whose 1.0.0 depends on member `@fixture/helper`
/// and whose 2.0.0 depends on nothing, and the registry `leaf`.
async fn mount_two_connectors(mock: &MockRegistry) {
    let connector = |version: &str, dependencies: serde_json::Value, body: &[u8]| {
        let tarball = make_tarball_from_pkg_json(
            serde_json::json!({
                "name": "connector",
                "version": version,
                "main": "index.js",
                "dependencies": dependencies
            }),
            &[("index.js", body)],
        );
        let entry = serde_json::json!({
            "name": "connector",
            "version": version,
            "dependencies": dependencies,
            "dist": {
                "tarball": mock.tarball_url("connector", version),
                "integrity": compute_integrity(&tarball),
            }
        });
        (entry, tarball)
    };
    let (one, one_tarball) = connector(
        "1.0.0",
        serde_json::json!({ "@fixture/helper": "^1.0.0" }),
        b"module.exports = 'connector+' + require('@fixture/helper');\n",
    );
    let (two, two_tarball) = connector(
        "2.0.0",
        serde_json::json!({}),
        b"module.exports = 'connector2';\n",
    );
    let metadata = serde_json::json!({
        "name": "connector",
        "dist-tags": { "latest": "2.0.0" },
        "versions": { "1.0.0": one, "2.0.0": two },
        "time": {
            "1.0.0": "2025-01-01T00:00:00.000Z",
            "2.0.0": "2025-01-02T00:00:00.000Z"
        }
    });
    mock.with_package_metadata_and_tarballs(
        "connector",
        metadata,
        &[("1.0.0", one_tarball), ("2.0.0", two_tarball)],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
}

#[tokio::test]
async fn a_member_a_catalog_or_override_change_no_longer_reaches_is_not_installed_first() {
    let mock = MockRegistry::start().await;
    mount_two_connectors(&mock).await;
    let root_manifest = |setting: &str| {
        format!(
            r#"{{ "name": "connector-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"], {setting} }}"#
        )
    };
    for (case, app_spec, before, after) in [
        (
            "catalog",
            "catalog:",
            r#""catalogs": { "default": { "connector": "1.0.0" } }"#,
            r#""catalogs": { "default": { "connector": "2.0.0" } }"#,
        ),
        (
            "override",
            ">=1.0.0",
            r#""overrides": { "connector": "1.0.0" }"#,
            r#""overrides": { "connector": "2.0.0" }"#,
        ),
    ] {
        let project = connector_workspace("");
        project.write_file("package.json", &root_manifest(before));
        project.write_file(
            "packages/app/package.json",
            &format!(
                r#"{{ "name": "@fixture/app", "version": "1.0.0", "dependencies": {{ "connector": "{app_spec}" }} }}"#
            ),
        );
        assert_install_succeeded(
            &install_with(&project, &mock, "packages/app", "v2", &[]),
            &format!("{case}: the app's lockfile names the helper"),
        );
        project.write_file("package.json", &root_manifest(after));
        project.write_file(
            "packages/helper/package.json",
            r#"{ "name": "@fixture/helper", "version": "1.0.0", "dependencies": { "absent-from-registry": "1.0.0" } }"#,
        );

        assert_install_succeeded(
            &install_with(&project, &mock, "packages/app", "v2", &[]),
            &format!("{case}: the app moved off the connector that reached the helper"),
        );
    }
}

#[tokio::test]
async fn a_member_only_an_optional_peer_reaches_is_left_out_with_optional_and_dev_dependencies() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "opt-connector",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "opt-peer": "1.0.0" },
            "peerDependenciesMeta": { "opt-peer": { "optional": true } }
        }),
        &[("index.js", b"module.exports = 1;\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "opt-peer",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "@fixture/helper": "^1.0.0" }
        }),
        &[("index.js", b"module.exports = 1;\n")],
    )
    .await;
    let project = TempProject::empty(
        r#"{ "name": "optpeer-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/helper/package.json",
        r#"{
  "name": "@fixture/helper",
  "version": "1.0.0",
  "scripts": { "postinstall": "node -e \"require('fs').appendFileSync('installs.log', 'x')\"" }
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "opt-connector": "1.0.0" },
  "devDependencies": { "opt-peer": "1.0.0" }
}"#,
    );
    assert_install_succeeded(
        &install_with(&project, &mock, "packages/app", "v2", &[]),
        "the app's lockfile names the helper",
    );
    let installs_log = project.path().join("packages/helper/installs.log");
    std::fs::remove_file(&installs_log).unwrap();
    std::fs::remove_dir_all(project.path().join("packages/helper/node_modules")).ok();

    assert_install_succeeded(
        &install_with(
            &project,
            &mock,
            "packages/app",
            "v2",
            &["--omit", "dev", "--omit", "optional"],
        ),
        "omit dev and optional",
    );
    assert!(
        !installs_log.exists(),
        "an optional peer of a kept package doesn't keep the member it reaches"
    );
}

#[tokio::test]
async fn a_member_an_optional_peer_reaches_is_installed_first_when_only_dev_dependencies_are_left_out()
 {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "opt-connector",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "opt-peer": "1.0.0" },
            "peerDependenciesMeta": { "opt-peer": { "optional": true } }
        }),
        &[("index.js", b"module.exports = require('opt-peer');\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "opt-peer",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "@fixture/helper": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = require('@fixture/helper');\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    let app_manifest = |scripts: &str| {
        format!(
            r#"{{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": {{ "opt-connector": "1.0.0" }},
  "devDependencies": {{ "opt-peer": "1.0.0" }}{scripts}
}}"#
        )
    };
    for (dir, args) in [
        ("packages/app", &[][..]),
        ("", &["--recursive", "--filter", "@fixture/app"][..]),
    ] {
        let context = format!("in {dir:?} with {args:?}");
        let project = TempProject::empty(
            r#"{ "name": "optpeer-dev-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        project.write_file(
            "packages/helper/package.json",
            r#"{ "name": "@fixture/helper", "version": "1.0.0", "main": "index.js", "dependencies": { "leaf": "1.0.0" } }"#,
        );
        project.write_file(
            "packages/helper/index.js",
            "module.exports = 'helper+' + require('leaf');\n",
        );
        project.write_file("packages/app/package.json", &app_manifest(""));
        assert_install_succeeded(
            &install_with(&project, &mock, dir, "v2", args),
            &format!("{context}: the app's lockfile names the helper"),
        );
        std::fs::remove_dir_all(project.path().join("packages/helper/node_modules")).unwrap();
        project.write_file(
            "packages/app/package.json",
            &app_manifest(
                r#",
  "scripts": { "postinstall": "node -e \"require('opt-connector')\"" }"#,
            ),
        );

        let mut omitting_dev = args.to_vec();
        omitting_dev.extend(["--omit", "dev"]);
        assert_install_succeeded(
            &install_with(&project, &mock, dir, "v2", &omitting_dev),
            &format!(
                "{context}: the app's hook loads the helper through the optional peer the install keeps"
            ),
        );
    }
}

async fn mount_peer_connector(mock: &MockRegistry) {
    mock.with_manifest_package(
        serde_json::json!({
            "name": "req-connector",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "req-peer": "1.0.0" }
        }),
        &[("index.js", b"module.exports = require('req-peer');\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "req-peer",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "@fixture/helper": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = require('@fixture/helper');\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
}

/// A workspace whose `app` (manifest `app_manifest`) can reach member
/// `helper` through the registry `req-connector`'s peer `req-peer`.
fn peer_connector_workspace(app_manifest: &str) -> TempProject {
    let project = TempProject::empty(
        r#"{ "name": "peer-connector-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/helper/package.json",
        r#"{ "name": "@fixture/helper", "version": "1.0.0", "main": "index.js", "dependencies": { "leaf": "1.0.0" } }"#,
    );
    project.write_file(
        "packages/helper/index.js",
        "module.exports = 'helper+' + require('leaf');\n",
    );
    project.write_file("packages/app/package.json", app_manifest);
    project
}

/// Makes the helper's own install fail, so an install that still installs
/// it first fails.
fn break_the_helper(project: &TempProject, name: &str) {
    project.write_file(
        "packages/helper/package.json",
        &format!(
            r#"{{ "name": "{name}", "version": "1.0.0", "dependencies": {{ "absent-from-registry": "1.0.0" }} }}"#
        ),
    );
}

#[tokio::test]
async fn a_registry_peer_the_project_declares_reaches_no_member_once_nothing_installs_it() {
    let mock = MockRegistry::start().await;
    mount_peer_connector(&mock).await;
    let project = peer_connector_workspace(
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "req-connector": "1.0.0" },
  "peerDependencies": { "req-peer": "1.0.0" }
}"#,
    );
    assert_install_succeeded(
        &install_with(&project, &mock, "packages/app", "v2", &[]),
        "the app's lockfile names the helper through the peer it installs",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "peerDependencies": { "req-peer": "1.0.0" },
  "peerDependenciesMeta": { "req-peer": { "optional": true } }
}"#,
    );
    break_the_helper(&project, "@fixture/helper");

    assert_install_succeeded(
        &install_with(&project, &mock, "packages/app", "v2", &[]),
        "the app's optional peer is not installed on its own",
    );
}

#[tokio::test]
async fn a_member_reached_through_an_automatic_peer_is_not_installed_first_once_peers_are_not_installed()
 {
    let mock = MockRegistry::start().await;
    mount_peer_connector(&mock).await;
    let project = peer_connector_workspace(
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "req-connector": "1.0.0" } }"#,
    );
    assert_install_succeeded(
        &install_with(&project, &mock, "packages/app", "v2", &[]),
        "the app's lockfile names the helper through the peer it installs",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "req-connector": "1.0.0" },
  "lpm": { "autoInstallPeers": false }
}"#,
    );
    break_the_helper(&project, "@fixture/helper");

    assert_install_succeeded(
        &install_with(&project, &mock, "packages/app", "v2", &[]),
        "the app no longer installs the peer that reached the helper",
    );
}

#[tokio::test]
async fn a_renamed_member_is_not_installed_first_for_the_name_it_had() {
    let mock = MockRegistry::start().await;
    mount_connector(&mock).await;
    let project = connector_workspace("");
    assert_install_succeeded(
        &install_with(&project, &mock, "packages/app", "v2", &[]),
        "the app's lockfile names the helper",
    );
    assert_eq!(
        node_require(&project, "packages/app", "connector"),
        "connector+helper+leaf"
    );
    mock.with_manifest_package(
        serde_json::json!({ "name": "@fixture/helper", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'registry-helper';\n")],
    )
    .await;
    break_the_helper(&project, "@fixture/renamed");

    assert_install_succeeded(
        &install_with(&project, &mock, "packages/app", "v2", &[]),
        "the member that held the name is renamed",
    );
    assert_eq!(
        node_require(&project, "packages/app", "connector"),
        "connector+registry-helper",
        "the connector takes the registry package the member no longer is"
    );
}

#[tokio::test]
async fn a_root_that_links_a_scripted_member_keeps_the_members_in_one_resolution() {
    let mock = MockRegistry::start().await;
    let provider = |version: &str| {
        let tarball = make_tarball_from_pkg_json(
            serde_json::json!({ "name": "peer-provider", "version": version }),
            &[],
        );
        let entry = serde_json::json!({
            "name": "peer-provider",
            "version": version,
            "dist": {
                "tarball": mock.tarball_url("peer-provider", version),
                "integrity": compute_integrity(&tarball),
            }
        });
        (entry, tarball)
    };
    let (one, one_tarball) = provider("1.0.0");
    let (two, two_tarball) = provider("2.0.0");
    mock.with_package_metadata_and_tarballs(
        "peer-provider",
        serde_json::json!({
            "name": "peer-provider",
            "dist-tags": { "latest": "2.0.0" },
            "versions": { "1.0.0": one, "2.0.0": two },
            "time": {
                "1.0.0": "2025-01-01T00:00:00.000Z",
                "2.0.0": "2025-01-02T00:00:00.000Z"
            }
        }),
        &[("1.0.0", one_tarball), ("2.0.0", two_tarball)],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-consumer",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "peer-provider": ">=1.0.0 <3.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = require('peer-provider/package.json').version;\n",
        )],
    )
    .await;
    // The root's hook, when it has one, runs the bin the tool builds.
    const RUN_TOOL_CLI: &str = r#", "scripts": { "postinstall": "tool-cli" }"#;
    for root_scripts in ["", RUN_TOOL_CLI] {
        let context = if root_scripts.is_empty() {
            "a root without hooks"
        } else {
            "a root with hooks"
        };
        let project = TempProject::empty(&format!(
            r#"{{
  "name": "waiting-root",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": {{ "peer-provider": "1.0.0" }},
  "devDependencies": {{ "tool": "workspace:*" }},
  "lpm": {{ "autoInstallPeers": false }}{root_scripts}
}}"#
        ));
        project.write_file(
            "packages/tool/package.json",
            &format!(
                r#"{{ "name": "tool", "version": "1.0.0", "bin": {{ "tool-cli": "bin/cli.js" }}, "scripts": {{ "postinstall": "{GENERATE_BIN}" }} }}"#
            ),
        );
        for member in ["m1", "m2"] {
            project.write_file(
                &format!("packages/{member}/package.json"),
                &format!(
                    r#"{{ "name": "{member}", "version": "1.0.0", "dependencies": {{ "peer-consumer": "1.0.0" }}, "lpm": {{ "autoInstallPeers": false }} }}"#
                ),
            );
        }

        let output = lpm_with_registry(&project, &mock.url())
            .env("RUST_LOG", "lpm=debug")
            .arg("install")
            .arg("--recursive")
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install");

        assert_install_succeeded(&output, context);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("workspace_union_enabled=true")
                && !stderr.contains("root-provider-not-union-eligible"),
            "{context}: the members resolve together with the root: {stderr}"
        );
        for member in ["m1", "m2"] {
            assert_eq!(
                node_require(&project, &format!("packages/{member}"), "peer-consumer"),
                "1.0.0",
                "{context}: {member}'s peer is the root's provider"
            );
        }
        assert!(
            member_bin_shim(&project, "", "tool-cli")
                .symlink_metadata()
                .is_ok(),
            "{context}: the root shims the bin the tool built"
        );
    }
}

fn member_bin_shim(project: &TempProject, dir: &str, command: &str) -> std::path::PathBuf {
    let name = if cfg!(windows) {
        format!("{command}.cmd")
    } else {
        command.to_string()
    };
    project
        .path()
        .join(dir)
        .join("node_modules/.bin")
        .join(name)
}

#[tokio::test]
async fn a_member_bin_built_after_an_install_is_shimmed_by_the_next_install() {
    let mock = MockRegistry::start().await;
    for store_version in ["v1", "v2", "v3"] {
        for (dir, args) in [
            ("packages/app", &[][..]),
            ("", &["--recursive"][..]),
            ("", &[][..]),
        ] {
            let context = format!("{store_version}, {dir:?} {args:?}");
            let project = TempProject::empty(
                r#"{ "name": "late-bin", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
            );
            write_members(
                &project,
                &[
                    (
                        "tool",
                        r#"{ "name": "tool", "version": "1.0.0", "bin": { "tool-cli": "dist/cli.js" } }"#,
                        "",
                    ),
                    (
                        "app",
                        r#"{ "name": "app", "version": "1.0.0", "dependencies": { "tool": "workspace:*" } }"#,
                        "",
                    ),
                ],
            );
            // The build writes into a folder that exists already, so the
            // member's own folder doesn't change.
            project.write_file("packages/tool/dist/.gitkeep", "");
            let bare_install = || {
                lpm(&project)
                    .env("LPM_REGISTRY_URL", mock.url())
                    .env("LPM_STORE_VERSION", store_version)
                    .current_dir(project.path().join(dir))
                    .arg("install")
                    .args(args)
                    .output()
                    .expect("run install")
            };
            assert_install_succeeded(
                &install_with(&project, &mock, dir, store_version, args),
                &format!("{context}: before the tool is built"),
            );
            assert_install_succeeded(
                &bare_install(),
                &format!("{context}: again before the tool is built"),
            );
            let shim = member_bin_shim(&project, "packages/app", "tool-cli");
            assert!(
                shim.symlink_metadata().is_err(),
                "{context}: a bin whose script isn't built yet has no shim"
            );

            project.write_file(
                "packages/tool/dist/cli.js",
                "#!/usr/bin/env node\nprocess.stdout.write('built');\n",
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(
                    project.path().join("packages/tool/dist/cli.js"),
                    std::fs::Permissions::from_mode(0o755),
                )
                .unwrap();
            }
            // As a user runs it: a bare install takes the fast lane when the
            // project looks up to date.
            for step in ["after the tool is built", "once nothing changed"] {
                assert_install_succeeded(&bare_install(), &format!("{context}: {step}"));
                assert!(
                    shim.symlink_metadata().is_ok(),
                    "{context}: {step}, the bin built since the last install has its shim"
                );
                #[cfg(unix)]
                {
                    let ran = std::process::Command::new(&shim)
                        .output()
                        .expect("run the shim");
                    assert_eq!(
                        String::from_utf8_lossy(&ran.stdout),
                        "built",
                        "{context}: {step}, the shim runs the built script\nstderr: {}",
                        String::from_utf8_lossy(&ran.stderr)
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn a_bin_a_member_only_install_left_out_reaches_the_workspace_roots_fast_lane() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{ "name": "late-bin-member", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    write_members(
        &project,
        &[
            (
                "tool",
                r#"{ "name": "tool", "version": "1.0.0", "bin": { "tool-cli": "dist/cli.js" } }"#,
                "",
            ),
            (
                "app",
                r#"{ "name": "app", "version": "1.0.0", "dependencies": { "tool": "workspace:*" } }"#,
                "",
            ),
        ],
    );
    let script = project.path().join("packages/tool/dist/cli.js");
    let build = || {
        project.write_file("packages/tool/dist/cli.js", "#!/usr/bin/env node\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    };
    let bare_install = |dir: &str, args: &[&str]| {
        lpm(&project)
            .env("LPM_REGISTRY_URL", mock.url())
            .env("LPM_STORE_VERSION", "v2")
            .current_dir(project.path().join(dir))
            .arg("install")
            .args(args)
            .output()
            .expect("run install")
    };
    build();
    assert_install_succeeded(&install_with(&project, &mock, "", "v2", &[]), "first");
    assert_install_succeeded(&bare_install("", &[]), "the root's fast lane is recorded");
    let shim = member_bin_shim(&project, "packages/app", "tool-cli");
    assert!(shim.symlink_metadata().is_ok());

    // The member's own install links it again and leaves the bin out, then
    // the tool builds it.
    std::fs::remove_file(&script).unwrap();
    std::fs::remove_dir_all(project.path().join("packages/app/node_modules")).unwrap();
    assert_install_succeeded(
        &bare_install("packages/app", &[]),
        "the member, with the bin unbuilt",
    );
    assert!(shim.symlink_metadata().is_err());
    build();

    assert_install_succeeded(&bare_install("", &[]), "the root, after the build");
    assert!(
        shim.symlink_metadata().is_ok(),
        "the root's install shims the bin the member's install left out"
    );
}

#[tokio::test]
async fn a_member_linked_to_a_publish_directory_built_after_an_install_gets_its_bin_shim() {
    let mock = MockRegistry::start().await;
    for dir in ["packages/app", ""] {
        let project = TempProject::empty(
            r#"{ "name": "late-publish-dir", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        write_members(
            &project,
            &[
                (
                    "tool",
                    r#"{ "name": "tool", "version": "1.0.0", "publishConfig": { "directory": "dist" } }"#,
                    "",
                ),
                (
                    "app",
                    r#"{ "name": "app", "version": "1.0.0", "dependencies": { "tool": "workspace:*" } }"#,
                    "",
                ),
            ],
        );
        project.write_file("packages/tool/dist/.gitkeep", "");
        let bare_install = || {
            lpm(&project)
                .env("LPM_REGISTRY_URL", mock.url())
                .env("LPM_STORE_VERSION", "v2")
                .current_dir(project.path().join(dir))
                .arg("install")
                .output()
                .expect("run install")
        };
        assert_install_succeeded(
            &install_with(&project, &mock, dir, "v2", &[]),
            &format!("{dir:?}: before the tool is built"),
        );
        assert_install_succeeded(&bare_install(), &format!("{dir:?}: again"));

        project.write_file(
            "packages/tool/dist/package.json",
            r#"{ "name": "tool", "version": "1.0.0", "bin": { "tool-cli": "cli.js" } }"#,
        );
        project.write_file(
            "packages/tool/dist/cli.js",
            "#!/usr/bin/env node\nprocess.stdout.write('built');\n",
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(
                project.path().join("packages/tool/dist/cli.js"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        assert_install_succeeded(&bare_install(), &format!("{dir:?}: after the build"));
        assert!(
            member_bin_shim(&project, "packages/app", "tool-cli")
                .symlink_metadata()
                .is_ok(),
            "{dir:?}: the bin of the built publish directory has its shim"
        );
    }
}

#[tokio::test]
async fn a_root_shims_the_bin_a_member_builds_in_an_install_the_root_is_up_to_date_for() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{ "name": "late-root", "version": "1.0.0", "private": true, "workspaces": ["packages/*"], "dependencies": { "tool": "workspace:*" } }"#,
    );
    project.write_file(
        "packages/tool/package.json",
        &format!(
            r#"{{ "name": "tool", "version": "1.0.0", "bin": {{ "tool-cli": "bin/cli.js" }}, "scripts": {{ "postinstall": "{GENERATE_BIN_ONCE_ASKED}" }} }}"#
        ),
    );
    assert_install_succeeded(
        &install_with(&project, &mock, "", "v2", &["--recursive"]),
        "before the tool builds its bin",
    );
    let shim = member_bin_shim(&project, "", "tool-cli");
    assert!(shim.symlink_metadata().is_err());
    let warm = install_with(&project, &mock, "", "v2", &["--recursive"]);
    assert_install_succeeded(&warm, "again, with nothing built");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&warm.stdout),
        String::from_utf8_lossy(&warm.stderr)
    );
    assert!(
        !said.contains("workspace member bin tool-cli"),
        "an install that changes nothing links the root's members no more: {said}"
    );

    // The tool installs again and builds its bin; nothing the root records
    // changed.
    project.write_file("packages/tool/build-now", "");
    std::fs::remove_file(project.path().join("packages/tool/.lpm/install-hash")).unwrap();
    assert_install_succeeded(
        &install_with(&project, &mock, "", "v2", &["--recursive"]),
        "once the tool builds its bin",
    );
    assert!(
        project.path().join("packages/tool/bin/cli.js").exists(),
        "the tool built its bin"
    );
    assert!(
        shim.symlink_metadata().is_ok(),
        "the root shims the bin in the install that built it"
    );
}

/// A postinstall that builds `bin/cli.js` once `build-now` exists.
const GENERATE_BIN_ONCE_ASKED: &str = r#"node -e \"const fs=require('fs');if(fs.existsSync('build-now')){fs.mkdirSync('bin',{recursive:true});fs.writeFileSync('bin/cli.js','#!/usr/bin/env node\\n');fs.chmodSync('bin/cli.js',0o755)}\""#;

const GENERATE_BIN: &str = r#"node -e \"const fs=require('fs');fs.mkdirSync('bin',{recursive:true});fs.writeFileSync('bin/cli.js','#!/usr/bin/env node\\n');fs.chmodSync('bin/cli.js',0o755)\""#;

#[tokio::test]
async fn targets_wait_for_the_scripted_projects_they_link_before_shimming_their_bins() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;

    // Two consumers without scripts link a root whose postinstall builds its bin.
    let project = TempProject::empty(&format!(
        r#"{{ "name": "root-tool", "version": "1.0.0", "workspaces": ["packages/*"], "bin": {{ "root-cli": "bin/cli.js" }}, "scripts": {{ "postinstall": "{GENERATE_BIN}" }} }}"#
    ));
    for name in ["c1", "c2"] {
        project.write_file(
            &format!("packages/{name}/package.json"),
            &format!(
                r#"{{ "name": "{name}", "version": "1.0.0", "dependencies": {{ "root-tool": "workspace:*", "leaf": "1.0.0" }} }}"#
            ),
        );
    }
    assert_install_succeeded(
        &install_with(&project, &mock, "", "v2", &["--recursive"]),
        "consumers of a scripted root",
    );
    for name in ["c1", "c2"] {
        assert!(
            member_bin_shim(&project, &format!("packages/{name}"), "root-cli")
                .symlink_metadata()
                .is_ok(),
            "{name} shims the bin its linked root built"
        );
    }

    // A root without scripts links a member whose postinstall builds its bin,
    // and a scripted member links the root.
    let project = TempProject::empty(
        r#"{ "name": "mylib", "version": "1.0.0", "workspaces": ["packages/*"], "dependencies": { "core": "workspace:*", "leaf": "1.0.0" } }"#,
    );
    project.write_file(
        "packages/core/package.json",
        &format!(
            r#"{{ "name": "core", "version": "1.0.0", "bin": {{ "core-cli": "bin/cli.js" }}, "scripts": {{ "postinstall": "{GENERATE_BIN}" }} }}"#
        ),
    );
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "app", "version": "1.0.0", "dependencies": { "mylib": "workspace:*" }, "scripts": { "postinstall": "node -e \"\"" } }"#,
    );
    assert_install_succeeded(
        &install_with(&project, &mock, "", "v2", &["--recursive"]),
        "a root linking a scripted member",
    );
    assert!(
        member_bin_shim(&project, "", "core-cli")
            .symlink_metadata()
            .is_ok(),
        "the root shims the bin its linked member built"
    );
}

#[tokio::test]
async fn a_project_linking_a_cycle_waits_for_the_whole_cycle() {
    let mock = MockRegistry::start().await;
    let leaf = serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" });
    let leaf_files: &[(&str, &[u8])] = &[("index.js", b"module.exports = 'leaf';\n")];
    mock.with_manifest_package(leaf.clone(), leaf_files).await;
    // The cycle's second project takes a while to install, past the first.
    Mock::given(matchers::method("GET"))
        .and(matchers::path(MockRegistry::tarball_path("leaf", "1.0.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(support::mock_registry::make_tarball_from_pkg_json(
                    leaf, leaf_files,
                ))
                .insert_header("content-type", "application/octet-stream")
                .set_delay(std::time::Duration::from_millis(1500)),
        )
        .with_priority(1)
        .mount(mock.server())
        .await;
    let project = TempProject::empty(
        r#"{ "name": "cycle-wait-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "app",
  "version": "1.0.0",
  "dependencies": { "cycle-a": "workspace:*" },
  "scripts": { "postinstall": "node -e \"require('cycle-a')\"" }
}"#,
    );
    project.write_file(
        "packages/cycle-a/package.json",
        r#"{ "name": "cycle-a", "version": "1.0.0", "main": "index.js", "dependencies": { "cycle-b": "workspace:*" } }"#,
    );
    project.write_file(
        "packages/cycle-a/index.js",
        "module.exports = 'a+' + require('cycle-b');\n",
    );
    project.write_file(
        "packages/cycle-b/package.json",
        r#"{ "name": "cycle-b", "version": "1.0.0", "main": "index.js", "dependencies": { "cycle-a": "workspace:*", "leaf": "1.0.0" } }"#,
    );
    project.write_file(
        "packages/cycle-b/index.js",
        "module.exports = 'b+' + require('leaf');\n",
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_WORKSPACE_CONCURRENCY", "4")
        .arg("install")
        .arg("--recursive")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install");

    assert_install_succeeded(&output, "the app's hook loads the whole cycle");
}

#[tokio::test]
async fn a_warm_replay_of_a_cycle_waits_for_the_scripted_member_the_cycle_links() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    let project = TempProject::empty(
        r#"{ "name": "cycle-replay-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    // The postinstall builds the bin a while after it starts.
    project.write_file(
        "packages/s/package.json",
        r#"{
  "name": "s",
  "version": "1.0.0",
  "bin": { "s-cli": "bin/cli.js" },
  "scripts": { "postinstall": "node -e \"setTimeout(()=>{const fs=require('fs');fs.mkdirSync('bin',{recursive:true});fs.writeFileSync('bin/cli.js','#!/usr/bin/env node\\n');fs.chmodSync('bin/cli.js',0o755)},1500)\"" }
}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{ "name": "a", "version": "1.0.0", "dependencies": { "b": "workspace:*", "leaf": "1.0.0" } }"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{ "name": "b", "version": "1.0.0", "dependencies": { "a": "workspace:*", "s": "workspace:*", "leaf": "1.0.0" } }"#,
    );
    let install = || {
        lpm_with_registry(&project, &mock.url())
            .env("LPM_STORE_VERSION", "v2")
            .env("LPM_WORKSPACE_CONCURRENCY", "4")
            .arg("install")
            .arg("--recursive")
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install")
    };
    assert_install_succeeded(&install(), "cold");
    assert!(
        member_bin_shim(&project, "packages/b", "s-cli")
            .symlink_metadata()
            .is_ok(),
        "the cold install shims the bin s built"
    );
    std::fs::remove_dir_all(project.path().join("packages/b/node_modules")).unwrap();
    std::fs::remove_dir_all(project.path().join("packages/s/bin")).unwrap();

    assert_install_succeeded(&install(), "warm");
    assert!(
        member_bin_shim(&project, "packages/b", "s-cli")
            .symlink_metadata()
            .is_ok(),
        "b shims s's bin after s's postinstall builds it again"
    );
}

#[test]
fn a_member_hook_finds_the_bin_of_a_scripted_member_the_root_links() {
    const RUN_TOOL: &str = r#", "scripts": { "postinstall": "tool-cli" }"#;
    for member_links_root in [true, false] {
        let context = if member_links_root {
            "a member linking the root"
        } else {
            "a member beside the root"
        };
        let project = TempProject::empty(
            r#"{ "name": "root-pkg", "version": "1.0.0", "private": true, "workspaces": ["packages/*"], "devDependencies": { "tool": "workspace:*" } }"#,
        );
        project.write_file(
            "packages/tool/package.json",
            &format!(
                r#"{{ "name": "tool", "version": "1.0.0", "bin": {{ "tool-cli": "bin/cli.js" }}, "scripts": {{ "postinstall": "{GENERATE_BIN}" }} }}"#
            ),
        );
        project.write_file(
            "packages/lib/package.json",
            r#"{ "name": "lib", "version": "1.0.0" }"#,
        );
        let links = if member_links_root {
            r#", "dependencies": { "root-pkg": "workspace:*" }"#
        } else {
            r#", "dependencies": { "lib": "workspace:*" }"#
        };
        let app =
            |scripts: &str| format!(r#"{{ "name": "app", "version": "1.0.0"{links}{scripts} }}"#);
        let install = || {
            lpm(&project)
                .arg("install")
                .arg("--recursive")
                .args(INSTALL_FLAGS)
                .output()
                .expect("run install")
        };
        // A member that links the root waits for the root's shims from the
        // first install on; one beside it keeps the shim the last install
        // left while the root installs again.
        project.write_file(
            "packages/app/package.json",
            &app(if member_links_root { RUN_TOOL } else { "" }),
        );
        assert_install_succeeded(&install(), &format!("{context}: cold"));
        project.write_file("packages/app/package.json", &app(RUN_TOOL));
        assert_install_succeeded(&install(), &format!("{context}: warm"));
        if member_links_root {
            for dir in [
                "node_modules",
                "packages/app/node_modules",
                "packages/tool/bin",
            ] {
                std::fs::remove_dir_all(project.path().join(dir)).unwrap();
            }
            assert_install_succeeded(
                &install(),
                &format!("{context}: replayed after the bin and the installs are gone"),
            );
        }
    }
}

#[tokio::test]
async fn a_cycle_through_the_root_waits_for_a_scripted_member_one_of_its_projects_links() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    let project = TempProject::empty(
        r#"{ "name": "ws-root", "version": "1.0.0", "workspaces": ["packages/*"], "dependencies": { "m1": "workspace:*", "leaf": "1.0.0" } }"#,
    );
    project.write_file(
        "packages/m1/package.json",
        r#"{ "name": "m1", "version": "1.0.0", "dependencies": { "ws-root": "workspace:*", "tool": "workspace:*", "leaf": "1.0.0" } }"#,
    );
    project.write_file(
        "packages/tool/package.json",
        r#"{ "name": "tool", "version": "1.0.0", "bin": { "tool-cli": "bin/cli.js" }, "scripts": { "postinstall": "node -e \"setTimeout(()=>{const fs=require('fs');fs.mkdirSync('bin',{recursive:true});fs.writeFileSync('bin/cli.js','#!/usr/bin/env node\\n');fs.chmodSync('bin/cli.js',0o755)},1000)\"" } }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_WORKSPACE_CONCURRENCY", "4")
        .args(["install", "--recursive"])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install");

    assert_install_succeeded(&output, "a cycle through the root");
    assert!(
        member_bin_shim(&project, "packages/m1", "tool-cli")
            .symlink_metadata()
            .is_ok(),
        "m1 shims the bin tool builds"
    );
}

#[tokio::test]
async fn a_frozen_replay_runs_a_hook_after_every_project_its_project_links_at_any_depth() {
    let mock = MockRegistry::start().await;
    let leaf = serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" });
    let leaf_files: &[(&str, &[u8])] = &[("index.js", b"module.exports = 'leaf';\n")];
    mock.with_manifest_package(leaf.clone(), leaf_files).await;
    let project = TempProject::empty(
        r#"{ "name": "chain-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/consumer/package.json",
        r#"{ "name": "consumer", "version": "1.0.0", "dependencies": { "bridge": "workspace:*" }, "scripts": { "postinstall": "node -e \"require('bridge')\"" } }"#,
    );
    project.write_file(
        "packages/bridge/package.json",
        r#"{ "name": "bridge", "version": "1.0.0", "main": "index.js", "dependencies": { "mid": "workspace:*" } }"#,
    );
    project.write_file(
        "packages/bridge/index.js",
        "module.exports = require('mid');\n",
    );
    project.write_file(
        "packages/mid/package.json",
        r#"{ "name": "mid", "version": "1.0.0", "main": "index.js", "dependencies": { "tool": "workspace:*", "leaf": "1.0.0" } }"#,
    );
    project.write_file(
        "packages/mid/index.js",
        "module.exports = require('leaf');\n",
    );
    project.write_file(
        "packages/tool/package.json",
        r#"{ "name": "tool", "version": "1.0.0", "scripts": { "postinstall": "node -e 0" } }"#,
    );
    let install = |extra: &[&str]| {
        lpm_with_registry(&project, &mock.url())
            .env("LPM_STORE_VERSION", "v2")
            .env("LPM_WORKSPACE_CONCURRENCY", "4")
            .args(["install", "--recursive"])
            .args(extra)
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install")
    };
    assert_install_succeeded(&install(&[]), "cold");
    for dir in [
        "node_modules",
        "packages/consumer/node_modules",
        "packages/bridge/node_modules",
        "packages/mid/node_modules",
        "packages/tool/node_modules",
    ] {
        std::fs::remove_dir_all(project.path().join(dir)).ok();
    }
    std::fs::remove_dir_all(project.store_dir()).unwrap();
    // mid's own install takes a while, past tool's postinstall.
    Mock::given(matchers::method("GET"))
        .and(matchers::path(MockRegistry::tarball_path("leaf", "1.0.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(support::mock_registry::make_tarball_from_pkg_json(
                    leaf, leaf_files,
                ))
                .insert_header("content-type", "application/octet-stream")
                .set_delay(std::time::Duration::from_millis(1500)),
        )
        .with_priority(1)
        .mount(mock.server())
        .await;

    assert_install_succeeded(
        &install(&["--frozen-lockfile"]),
        "consumer's hook loads bridge, mid and leaf",
    );
}

#[tokio::test]
async fn a_member_an_ordinary_dependency_reaches_is_installed_first_after_the_peer_setting_changes()
{
    let mock = MockRegistry::start().await;
    mount_connector(&mock).await;
    let project = connector_workspace("");
    assert_install_succeeded(
        &install_with(
            &project,
            &mock,
            "",
            "v2",
            &["--recursive", "--filter", "@fixture/app"],
        ),
        "the app's lockfile names the helper",
    );
    std::fs::remove_dir_all(project.path().join("packages/helper/node_modules")).unwrap();
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": { "connector": "1.0.0" },
  "lpm": { "autoInstallPeers": false },
  "scripts": { "postinstall": "node -e \"require('connector')\"" }
}"#,
    );

    assert_install_succeeded(
        &install_with(
            &project,
            &mock,
            "",
            "v2",
            &["--recursive", "--filter", "@fixture/app"],
        ),
        "the connector's ordinary dependency still reaches the helper",
    );
}

#[tokio::test]
async fn a_member_a_required_peer_reaches_through_an_optional_root_is_installed_first_with_optional_dependencies_left_out()
 {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "req-connector",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "opt-root": "1.0.0" }
        }),
        &[("index.js", b"module.exports = require('opt-root');\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "opt-root",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "@fixture/helper": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = require('@fixture/helper');\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    let app = |scripts: &str| {
        format!(
            r#"{{
  "name": "@fixture/app",
  "version": "1.0.0",
  "dependencies": {{ "req-connector": "1.0.0" }},
  "optionalDependencies": {{ "opt-root": "1.0.0" }}{scripts}
}}"#
        )
    };
    let project = peer_connector_workspace(&app(""));
    let filtered = ["--recursive", "--filter", "@fixture/app"];
    assert_install_succeeded(
        &install_with(&project, &mock, "", "v2", &filtered),
        "the app's lockfile names the helper",
    );
    std::fs::remove_dir_all(project.path().join("packages/helper/node_modules")).unwrap();
    project.write_file(
        "packages/app/package.json",
        &app(r#",
  "scripts": { "postinstall": "node -e \"require('req-connector')\"" }"#),
    );

    assert_install_succeeded(
        &install_with(
            &project,
            &mock,
            "",
            "v2",
            &[filtered.as_slice(), &["--omit", "optional"]].concat(),
        ),
        "the required peer keeps the optional root and the helper it reaches",
    );
}

#[tokio::test]
async fn a_member_only_the_roots_former_peer_provider_reached_is_not_installed_first() {
    let mock = MockRegistry::start().await;
    let provider = |version: &str, dependencies: serde_json::Value| {
        let tarball = make_tarball_from_pkg_json(
            serde_json::json!({
                "name": "peer-provider",
                "version": version,
                "dependencies": dependencies
            }),
            &[],
        );
        let entry = serde_json::json!({
            "name": "peer-provider",
            "version": version,
            "dependencies": dependencies,
            "dist": {
                "tarball": mock.tarball_url("peer-provider", version),
                "integrity": compute_integrity(&tarball),
            }
        });
        (entry, tarball)
    };
    let (one, one_tarball) = provider("1.0.0", serde_json::json!({ "@fixture/helper": "^1.0.0" }));
    let (two, two_tarball) = provider("2.0.0", serde_json::json!({}));
    mock.with_package_metadata_and_tarballs(
        "peer-provider",
        serde_json::json!({
            "name": "peer-provider",
            "dist-tags": { "latest": "2.0.0" },
            "versions": { "1.0.0": one, "2.0.0": two },
            "time": {
                "1.0.0": "2025-01-01T00:00:00.000Z",
                "2.0.0": "2025-01-02T00:00:00.000Z"
            }
        }),
        &[("1.0.0", one_tarball), ("2.0.0", two_tarball)],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-consumer",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "peer-provider": ">=1.0.0 <3.0.0" }
        }),
        &[("index.js", b"module.exports = 1;\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    let root = |provider: &str| {
        format!(
            r#"{{ "name": "provider-root", "version": "1.0.0", "private": true, "workspaces": ["packages/*"], "dependencies": {{ "peer-provider": "{provider}" }}, "lpm": {{ "autoInstallPeers": false }} }}"#
        )
    };
    let project = TempProject::empty(&root("1.0.0"));
    project.write_file(
        "packages/helper/package.json",
        r#"{ "name": "@fixture/helper", "version": "1.0.0", "main": "index.js", "dependencies": { "leaf": "1.0.0" } }"#,
    );
    project.write_file(
        "packages/helper/index.js",
        "module.exports = 'helper+' + require('leaf');\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "peer-consumer": "1.0.0" }, "lpm": { "autoInstallPeers": false } }"#,
    );
    assert_install_succeeded(
        &install_with(&project, &mock, "", "v2", &["--recursive"]),
        "the app's peer is the root's provider, which reaches the helper",
    );
    let lockfile = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(
        lockfile.contains("workspace-root-peer-providers"),
        "the app records the root's providers it resolved against:\n{lockfile}"
    );
    project.write_file("package.json", &root("2.0.0"));
    assert_install_succeeded(
        &install_with(&project, &mock, "", "v2", &["--no-recursive"]),
        "the root moves to a provider that doesn't reach the helper",
    );
    break_the_helper(&project, "@fixture/helper");

    assert_install_succeeded(
        &install_with(&project, &mock, "packages/app", "v2", &[]),
        "the app's peer no longer reaches the helper",
    );
}

/// Moves every project's `node_modules` (and the given extra folders) out,
/// so the next install replays the lockfile from scratch.
fn clear_installs(project: &TempProject, entries: &[&str]) {
    for entry in entries {
        let path = project.path().join(entry);
        match path.symlink_metadata() {
            Ok(metadata) if metadata.is_dir() => std::fs::remove_dir_all(&path).unwrap(),
            Ok(_) => std::fs::remove_file(&path).unwrap(),
            Err(_) => {}
        }
    }
}

const DELAYED_BIN: &str = r#"node -e \"setTimeout(()=>{const fs=require('fs');fs.mkdirSync('bin',{recursive:true});fs.writeFileSync('bin/cli.js','#!/usr/bin/env node\\n');fs.chmodSync('bin/cli.js',0o755)},1500)\""#;

#[test]
fn a_replay_waits_for_the_scripted_member_of_a_cycle_a_project_links() {
    for (case, members) in [
        // consumer links the cycle; the cycle's last project links no
        // scripted project, so it finishes at once on a replay.
        (
            "a project outside the cycle",
            &[
                ("a-tool", "c"),
                ("b", "a-tool"),
                ("c", "b"),
                ("consumer", "a-tool"),
            ][..],
        ),
        // c links the scripted project before it in its own cycle.
        (
            "a project of the cycle",
            &[
                ("a-tool", "b"),
                ("b", "c"),
                ("c", "a-tool"),
                ("consumer", "a-tool"),
            ][..],
        ),
    ] {
        let project = TempProject::empty(
            r#"{ "name": "cycle-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        for (name, dependency) in members {
            let scripted = if *name == "a-tool" {
                format!(
                    r#", "bin": {{ "cycle-tool": "bin/cli.js" }}, "scripts": {{ "postinstall": "{DELAYED_BIN}" }}"#
                )
            } else {
                String::new()
            };
            project.write_file(
                &format!("packages/{name}/package.json"),
                &format!(
                    r#"{{ "name": "{name}", "version": "1.0.0", "dependencies": {{ "{dependency}": "workspace:*" }}{scripted} }}"#
                ),
            );
        }
        let install = |extra: &[&str]| {
            lpm(&project)
                .env("LPM_STORE_VERSION", "v2")
                .env("LPM_WORKSPACE_CONCURRENCY", "4")
                .args(["install", "--recursive"])
                .args(extra)
                .args(INSTALL_FLAGS)
                .output()
                .expect("run install")
        };
        assert_install_succeeded(&install(&[]), &format!("{case}: cold"));
        clear_installs(
            &project,
            &[
                "node_modules",
                "packages/a-tool/node_modules",
                "packages/b/node_modules",
                "packages/c/node_modules",
                "packages/consumer/node_modules",
                "packages/a-tool/bin",
            ],
        );

        assert_install_succeeded(
            &install(&["--frozen-lockfile"]),
            &format!("{case}: frozen replay"),
        );
        for linker in ["packages/consumer", "packages/c"] {
            if members.iter().any(|(name, dependency)| {
                format!("packages/{name}") == linker && *dependency == "a-tool"
            }) {
                assert!(
                    member_bin_shim(&project, linker, "cycle-tool")
                        .symlink_metadata()
                        .is_ok(),
                    "{case}: {linker} shims the bin a-tool builds"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_frozen_replay_runs_a_cycle_members_hook_after_the_earlier_projects_of_its_cycle() {
    let mock = MockRegistry::start().await;
    let leaf = serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" });
    let leaf_files: &[(&str, &[u8])] = &[("index.js", b"module.exports = 'leaf';\n")];
    mock.with_manifest_package(leaf.clone(), leaf_files).await;
    let project = TempProject::empty(
        r#"{ "name": "cycle-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    // c-hook (scripted) -> b-bridge -> a-mid -> c-hook, installed in path order.
    project.write_file(
        "packages/a-mid/package.json",
        r#"{ "name": "a-mid", "version": "1.0.0", "main": "index.js", "dependencies": { "c-hook": "workspace:*", "leaf": "1.0.0" } }"#,
    );
    project.write_file(
        "packages/a-mid/index.js",
        "module.exports = require('leaf');\n",
    );
    project.write_file(
        "packages/b-bridge/package.json",
        r#"{ "name": "b-bridge", "version": "1.0.0", "main": "index.js", "dependencies": { "a-mid": "workspace:*" } }"#,
    );
    project.write_file(
        "packages/b-bridge/index.js",
        "module.exports = require('a-mid');\n",
    );
    project.write_file(
        "packages/c-hook/package.json",
        r#"{ "name": "c-hook", "version": "1.0.0", "dependencies": { "b-bridge": "workspace:*" }, "scripts": { "postinstall": "node -e \"require('b-bridge')\"" } }"#,
    );
    let install = |extra: &[&str]| {
        lpm_with_registry(&project, &mock.url())
            .env("LPM_STORE_VERSION", "v2")
            .env("LPM_WORKSPACE_CONCURRENCY", "4")
            .args(["install", "--recursive"])
            .args(extra)
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install")
    };
    assert_install_succeeded(&install(&[]), "cold");
    clear_installs(
        &project,
        &[
            "node_modules",
            "packages/a-mid/node_modules",
            "packages/b-bridge/node_modules",
            "packages/c-hook/node_modules",
        ],
    );
    std::fs::remove_dir_all(project.store_dir()).unwrap();
    // a-mid's own install takes a while, past b-bridge's.
    Mock::given(matchers::method("GET"))
        .and(matchers::path(MockRegistry::tarball_path("leaf", "1.0.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(support::mock_registry::make_tarball_from_pkg_json(
                    leaf, leaf_files,
                ))
                .insert_header("content-type", "application/octet-stream")
                .set_delay(std::time::Duration::from_millis(1500)),
        )
        .with_priority(1)
        .mount(mock.server())
        .await;

    assert_install_succeeded(
        &install(&["--frozen-lockfile"]),
        "c-hook's hook loads b-bridge, a-mid and leaf",
    );
}

#[test]
fn a_root_in_a_cycle_shims_the_bins_its_cycle_builds_after_deferring_them() {
    let project = TempProject::empty(
        r#"{ "name": "ws-root", "version": "1.0.0", "workspaces": ["packages/*"], "dependencies": { "a": "workspace:*", "b": "workspace:*" } }"#,
    );
    for (name, extra) in [
        ("a", r#", "dependencies": { "ws-root": "workspace:*" }"#),
        ("b", ""),
    ] {
        project.write_file(
            &format!("packages/{name}/package.json"),
            &format!(
                r#"{{ "name": "{name}", "version": "1.0.0", "bin": {{ "{name}-cli": "bin/cli.js" }}, "scripts": {{ "postinstall": "{DELAYED_BIN}" }}{extra} }}"#
            ),
        );
    }
    let install = |concurrency: &str, extra: &[&str]| {
        lpm(&project)
            .env("LPM_STORE_VERSION", "v2")
            .env("LPM_WORKSPACE_CONCURRENCY", concurrency)
            .args(["install", "--recursive"])
            .args(extra)
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install")
    };
    // At one target at a time, `b` finishes before the root starts: the root
    // still defers, for `a` of its own cycle.
    for (context, concurrency, extra) in [
        ("cold", "4", &[][..]),
        ("frozen replay", "4", &["--frozen-lockfile"][..]),
        (
            "frozen replay one at a time",
            "1",
            &["--frozen-lockfile"][..],
        ),
    ] {
        clear_installs(
            &project,
            &[
                "node_modules",
                "packages/a/node_modules",
                "packages/b/node_modules",
                "packages/a/bin",
                "packages/b/bin",
            ],
        );
        let output = install(concurrency, extra);
        assert_install_succeeded(&output, context);
        for command in ["a-cli", "b-cli"] {
            assert!(
                member_bin_shim(&project, "", command)
                    .symlink_metadata()
                    .is_ok(),
                "{context}: the root shims {command}"
            );
        }
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("cannot resolve bin target"),
            "{context}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn a_project_shims_the_bin_a_scripted_project_later_in_its_cycle_builds() {
    // A scripted root that a member links, and a member linking a later
    // member of its cycle, each install before the bin exists.
    for (case, root_extra, members, shim_dir, command) in [
        (
            "a scripted root",
            r#", "dependencies": { "a": "workspace:*" }, "scripts": { "postinstall": "node -e 0" }"#,
            &[("a", "a-cli", "ws-root")][..],
            "",
            "a-cli",
        ),
        (
            "a member",
            "",
            &[("a-app", "", "z-tool"), ("z-tool", "z-tool-cli", "a-app")][..],
            "packages/a-app",
            "z-tool-cli",
        ),
    ] {
        let project = TempProject::empty(&format!(
            r#"{{ "name": "ws-root", "version": "1.0.0", "workspaces": ["packages/*"]{root_extra} }}"#
        ));
        for (name, bin, linked) in members {
            let built = if bin.is_empty() {
                String::new()
            } else {
                format!(
                    r#", "bin": {{ "{bin}": "bin/cli.js" }}, "scripts": {{ "postinstall": "{DELAYED_BIN}" }}"#
                )
            };
            project.write_file(
                &format!("packages/{name}/package.json"),
                &format!(
                    r#"{{ "name": "{name}", "version": "1.0.0", "dependencies": {{ "{linked}": "workspace:*" }}{built} }}"#
                ),
            );
        }
        for (step, concurrency, extra) in [
            ("cold", "4", &[][..]),
            (
                "frozen replay one at a time",
                "1",
                &["--frozen-lockfile"][..],
            ),
        ] {
            let mut cleared = vec!["node_modules".to_string()];
            for (name, _, _) in members {
                cleared.push(format!("packages/{name}/node_modules"));
                cleared.push(format!("packages/{name}/bin"));
            }
            clear_installs(
                &project,
                &cleared.iter().map(String::as_str).collect::<Vec<_>>(),
            );
            let context = format!("{case}, {step}");
            let output = lpm(&project)
                .env("LPM_STORE_VERSION", "v2")
                .env("LPM_WORKSPACE_CONCURRENCY", concurrency)
                .args(["install", "--recursive"])
                .args(extra)
                .args(INSTALL_FLAGS)
                .output()
                .expect("run install");
            assert_install_succeeded(&output, &context);
            assert!(
                member_bin_shim(&project, shim_dir, command)
                    .symlink_metadata()
                    .is_ok(),
                "{context}: {command} is shimmed in {shim_dir:?}"
            );
            assert!(
                !String::from_utf8_lossy(&output.stderr).contains("cannot resolve bin target"),
                "{context}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

#[test]
fn a_hook_of_a_project_linking_a_scripted_root_in_a_cycle_finds_the_bins_its_cycle_built() {
    // `a` builds its bin while `consumer`, which waits for the root's cycle,
    // runs it from the root's `.bin`.
    let project = TempProject::empty(
        r#"{ "name": "ws-root", "version": "1.0.0", "workspaces": ["packages/*"], "dependencies": { "a": "workspace:*" }, "scripts": { "postinstall": "node -e 0" } }"#,
    );
    project.write_file(
        "packages/a/package.json",
        &format!(
            r#"{{ "name": "a", "version": "1.0.0", "bin": {{ "a-cli": "bin/cli.js" }}, "scripts": {{ "postinstall": "{DELAYED_BIN}" }}, "dependencies": {{ "ws-root": "workspace:*" }} }}"#
        ),
    );
    project.write_file(
        "packages/consumer/package.json",
        r#"{ "name": "consumer", "version": "1.0.0", "dependencies": { "ws-root": "workspace:*" }, "scripts": { "postinstall": "a-cli" } }"#,
    );
    for (context, concurrency, extra) in [
        ("cold", "4", &[][..]),
        ("frozen replay", "4", &["--frozen-lockfile"][..]),
        (
            "frozen replay one at a time",
            "1",
            &["--frozen-lockfile"][..],
        ),
    ] {
        clear_installs(
            &project,
            &[
                "node_modules",
                "packages/a/node_modules",
                "packages/consumer/node_modules",
                "packages/a/bin",
            ],
        );
        let output = lpm(&project)
            .env("LPM_STORE_VERSION", "v2")
            .env("LPM_WORKSPACE_CONCURRENCY", concurrency)
            .args(["install", "--recursive"])
            .args(extra)
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install");
        assert_install_succeeded(&output, context);
        assert!(
            member_bin_shim(&project, "", "a-cli")
                .symlink_metadata()
                .is_ok(),
            "{context}: the root shims a-cli"
        );
    }
}

#[test]
fn a_root_in_a_long_cycle_reports_a_members_invalid_bin_once() {
    let names: Vec<String> = (0..16).map(|index| format!("m{index:02}")).collect();
    let dependencies: serde_json::Map<String, serde_json::Value> = names
        .iter()
        .map(|name| (name.clone(), serde_json::Value::from("workspace:*")))
        .collect();
    let project = TempProject::empty(
        &serde_json::json!({
            "name": "ws-root",
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": dependencies,
        })
        .to_string(),
    );
    for (index, name) in names.iter().enumerate() {
        let mut manifest = serde_json::json!({
            "name": name,
            "version": "1.0.0",
            "dependencies": { "ws-root": "workspace:*" },
            "scripts": { "postinstall": "node -e 0" },
        });
        if index == 0 {
            manifest["bin"] = serde_json::json!({ "bad/name": "cli.js" });
        }
        project.write_file(
            &format!("packages/{name}/package.json"),
            &manifest.to_string(),
        );
    }

    let output = lpm(&project)
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_WORKSPACE_CONCURRENCY", "4")
        .args(["install", "--recursive"])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install");
    assert_install_succeeded(&output, "install the cycle");

    // Passes before the cycle finishes leave it for the last one to report.
    let stderr = String::from_utf8_lossy(&output.stderr);
    let warnings = stderr.matches("workspace member bin \"bad/name\"").count();
    assert_eq!(warnings, 1, "{stderr}");
}

#[test]
fn a_root_shims_the_bin_a_scripted_project_later_in_its_own_cycle_builds() {
    let project = TempProject::empty(
        r#"{ "name": "ws-root", "version": "1.0.0", "workspaces": ["packages/*"], "dependencies": { "a": "workspace:*" } }"#,
    );
    project.write_file(
        "packages/a/package.json",
        &format!(
            r#"{{ "name": "a", "version": "1.0.0", "bin": {{ "a-cli": "bin/cli.js" }}, "scripts": {{ "postinstall": "{DELAYED_BIN}" }}, "dependencies": {{ "ws-root": "workspace:*" }} }}"#
        ),
    );
    for (context, concurrency, extra) in [
        ("cold", "4", &[][..]),
        ("frozen replay", "4", &["--frozen-lockfile"][..]),
        ("cold one at a time", "1", &[][..]),
        (
            "frozen replay one at a time",
            "1",
            &["--frozen-lockfile"][..],
        ),
    ] {
        let mut cleared = vec!["node_modules", "packages/a/node_modules", "packages/a/bin"];
        if extra.is_empty() {
            cleared.push("lpm.lock");
        }
        clear_installs(&project, &cleared);
        assert_eq!(
            project.path().join("lpm.lock").exists(),
            !extra.is_empty(),
            "{context}: a cold install starts without a lockfile"
        );
        let output = lpm(&project)
            .env("LPM_STORE_VERSION", "v2")
            .env("LPM_WORKSPACE_CONCURRENCY", concurrency)
            .args(["install", "--recursive"])
            .args(extra)
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install");
        assert_install_succeeded(&output, context);
        assert!(
            member_bin_shim(&project, "", "a-cli")
                .symlink_metadata()
                .is_ok(),
            "{context}: the root shims a-cli"
        );
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("cannot resolve bin target"),
            "{context}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn a_hook_of_a_project_linking_a_deferring_root_finds_the_bins_its_cycle_built() {
    let project = TempProject::empty(
        r#"{ "name": "ws-root", "version": "1.0.0", "workspaces": ["packages/*"], "dependencies": { "a": "workspace:*", "b": "workspace:*" } }"#,
    );
    for (name, extra) in [
        ("a", r#", "dependencies": { "ws-root": "workspace:*" }"#),
        ("b", ""),
    ] {
        project.write_file(
            &format!("packages/{name}/package.json"),
            &format!(
                r#"{{ "name": "{name}", "version": "1.0.0", "bin": {{ "{name}-cli": "bin/cli.js" }}, "scripts": {{ "postinstall": "{DELAYED_BIN}" }}{extra} }}"#
            ),
        );
    }
    project.write_file(
        "packages/consumer/package.json",
        r#"{ "name": "consumer", "version": "1.0.0", "dependencies": { "ws-root": "workspace:*" }, "scripts": { "postinstall": "a-cli && b-cli" } }"#,
    );
    let install = |extra: &[&str]| {
        lpm(&project)
            .env("LPM_STORE_VERSION", "v2")
            .env("LPM_WORKSPACE_CONCURRENCY", "4")
            .args(["install", "--recursive"])
            .args(extra)
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install")
    };
    for (context, extra) in [
        ("cold", &[][..]),
        ("frozen replay", &["--frozen-lockfile"][..]),
    ] {
        clear_installs(
            &project,
            &[
                "node_modules",
                "packages/a/node_modules",
                "packages/b/node_modules",
                "packages/consumer/node_modules",
                "packages/a/bin",
                "packages/b/bin",
            ],
        );
        assert_install_succeeded(&install(extra), context);
    }
}

#[tokio::test]
async fn installing_a_dependency_in_several_members_installs_a_target_another_target_links_once() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    let project = TempProject::empty(
        r#"{ "name": "install-twice-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{ "name": "@fixture/a", "version": "1.0.0", "dependencies": { "z-alias": "link:../z" } }"#,
    );
    project.write_file(
        "packages/z/package.json",
        r#"{ "name": "@fixture/z", "version": "1.0.0" }"#,
    );
    // More targets than the install runs at once, so z starts last.
    for name in ["c", "d", "e"] {
        project.write_file(
            &format!("packages/{name}/package.json"),
            &format!(r#"{{ "name": "@fixture/{name}", "version": "1.0.0" }}"#),
        );
    }

    let output = install_with(
        &project,
        &mock,
        "",
        "v2",
        &[
            "--verbose",
            "--filter",
            "@fixture/a",
            "--filter",
            "@fixture/c",
            "--filter",
            "@fixture/d",
            "--filter",
            "@fixture/e",
            "--filter",
            "@fixture/z",
            "leaf",
        ],
    );

    assert_install_succeeded(&output, "install in both");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("selected recursive workspace install"),
        "a's install leaves z, a target itself, to z's own install\n{stderr}"
    );
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("packages/z/package.json")).unwrap();
    assert!(manifest["dependencies"]["leaf"].is_string());
    assert_install_succeeded(
        &install_with(
            &project,
            &mock,
            "",
            "v2",
            &[
                "--recursive",
                "--filter",
                "@fixture/a",
                "--filter",
                "@fixture/z",
                "--frozen-lockfile",
            ],
        ),
        "the lockfile the add wrote replays",
    );
}

#[tokio::test]
async fn a_dependency_also_listed_as_a_dev_dependency_drops_its_edge_when_its_winning_spec_changes()
{
    let mock = MockRegistry::start().await;
    mount_connector(&mock).await;
    let project = connector_workspace("");
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "connector": "1.0.0" }, "devDependencies": { "connector": "1.0.0" } }"#,
    );
    assert_install_succeeded(
        &install_with(&project, &mock, "packages/app", "v2", &[]),
        "the app's lockfile names the helper",
    );
    project.write_file(
        "vendor/connector2/package.json",
        r#"{ "name": "connector", "version": "2.0.0", "main": "index.js" }"#,
    );
    project.write_file(
        "vendor/connector2/index.js",
        "module.exports = 'connector2';\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "connector": "file:../../vendor/connector2" }, "devDependencies": { "connector": "1.0.0" } }"#,
    );
    project.write_file(
        "packages/helper/package.json",
        r#"{ "name": "@fixture/helper", "version": "1.0.0", "dependencies": { "absent-from-registry": "1.0.0" } }"#,
    );

    assert_install_succeeded(
        &install_with(
            &project,
            &mock,
            "",
            "v2",
            &["--recursive", "--filter", "@fixture/app"],
        ),
        "the dependency's spec wins over the dev dependency's and no longer reaches the helper",
    );
}

#[tokio::test]
async fn install_automatically_repairs_conflicted_workspace_lockfile_preserving_both_sides_while_frozen_rejects_with_agent_remediation()
 {
    let mock = MockRegistry::start().await;
    mount_registry_packages(
        &mock,
        &[
            ("pkg-a", "1.0.0"),
            ("pkg-b", "1.0.0"),
            ("pkg-shared", "1.0.0"),
        ],
    )
    .await;

    let make_ws = |a_deps: &str, b_deps: &str| {
        let project = TempProject::empty(
            r#"{
  "name": "conflict-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
        );
        write_members(
            &project,
            &[
                (
                    "a",
                    &format!(
                        r#"{{ "name": "@ws/a", "version": "1.0.0", "dependencies": {a_deps} }}"#
                    ),
                    "module.exports = 'a';\n",
                ),
                (
                    "b",
                    &format!(
                        r#"{{ "name": "@ws/b", "version": "1.0.0", "dependencies": {b_deps} }}"#
                    ),
                    "module.exports = 'b';\n",
                ),
            ],
        );
        project
    };

    // Base has pkg-shared@1.0.0 in both members.
    let base_ws = make_ws(r#"{"pkg-shared":"^1.0.0"}"#, r#"{"pkg-shared":"^1.0.0"}"#);
    install_in(&base_ws, &mock, "", &["--recursive"]);
    let base_lock = base_ws.read_file(lpm_lockfile::LOCKFILE_NAME);

    // Branch A adds pkg-a@^1.0.0 to packages/a.
    let branch_a = make_ws(r#"{"pkg-a":"^1.0.0"}"#, r#"{"pkg-shared":"^1.0.0"}"#);
    install_in(&branch_a, &mock, "", &["--recursive"]);
    let ours_lock = branch_a.read_file(lpm_lockfile::LOCKFILE_NAME);

    // Branch B adds pkg-b@^1.0.0 to packages/b.
    let branch_b = make_ws(r#"{"pkg-shared":"^1.0.0"}"#, r#"{"pkg-b":"^1.0.0"}"#);
    install_in(&branch_b, &mock, "", &["--recursive"]);
    let theirs_lock = branch_b.read_file(lpm_lockfile::LOCKFILE_NAME);

    // Reset the mock registry and publish 1.5.0 alongside 1.0.0 tarballs so a
    // fresh resolution picks 1.5.0 while locked 1.0.0 pins stay downloadable.
    mock.server().reset().await;
    let mut multi_batch = Vec::new();
    for name in ["pkg-a", "pkg-b", "pkg-shared"] {
        let tb1 = make_tarball(name, "1.0.0");
        let tb2 = make_tarball(name, "1.5.0");
        let i1 = compute_integrity(&tb1);
        let i2 = compute_integrity(&tb2);
        let url1 = mock.tarball_url(name, "1.0.0");
        let url2 = mock.tarball_url(name, "1.5.0");
        for (ver, tb) in [("1.0.0", tb1), ("1.5.0", tb2)] {
            Mock::given(matchers::method("GET"))
                .and(matchers::path(MockRegistry::tarball_path(name, ver)))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(tb))
                .mount(mock.server())
                .await;
        }
        let packument = serde_json::json!({
            "name": name,
            "dist-tags": { "latest": "1.5.0" },
            "versions": {
                "1.0.0": {
                    "name": name,
                    "version": "1.0.0",
                    "dist": {
                        "tarball": url1,
                        "integrity": i1,
                    },
                    "dependencies": {}
                },
                "1.5.0": {
                    "name": name,
                    "version": "1.5.0",
                    "dist": {
                        "tarball": url2,
                        "integrity": i2,
                    },
                    "dependencies": {}
                }
            },
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z", "1.5.0": "2025-02-01T00:00:00.000Z" }
        });
        for route in [format!("/{name}"), format!("/registry/{name}")] {
            Mock::given(matchers::method("GET"))
                .and(matchers::path(route))
                .respond_with(ResponseTemplate::new(200).set_body_json(&packument))
                .mount(mock.server())
                .await;
        }
        multi_batch.push(packument);
    }
    mock.with_batch_metadata(multi_batch).await;

    // Control check: an unlocked fresh install MUST resolve 1.5.0.
    let control = make_ws(r#"{"pkg-a":"^1.0.0"}"#, r#"{"pkg-b":"^1.0.0"}"#);
    install_in(&control, &mock, "", &["--recursive"]);
    let control_lock =
        lpm_lockfile::Lockfile::read_from_file(&control.path().join(lpm_lockfile::LOCKFILE_NAME))
            .expect("control lockfile");
    assert_eq!(
        control_lock.importers["packages/a"].root_resolutions["pkg-a"].version, "1.5.0",
        "control install must resolve newly published 1.5.0"
    );

    // Produce a real `git merge-file` conflict between ours, base, and theirs
    // (falling back to a synthetic conflict block only if git merged cleanly).
    let merge_tmp = tempfile::tempdir().unwrap();
    let base_p = merge_tmp.path().join("base.lock");
    let ours_p = merge_tmp.path().join("ours.lock");
    let theirs_p = merge_tmp.path().join("theirs.lock");
    std::fs::write(&base_p, &base_lock).unwrap();
    std::fs::write(&ours_p, &ours_lock).unwrap();
    std::fs::write(&theirs_p, &theirs_lock).unwrap();
    let git_merge = std::process::Command::new("git")
        .args(["merge-file", "-p"])
        .arg(&ours_p)
        .arg(&base_p)
        .arg(&theirs_p)
        .output()
        .expect("git merge-file");
    let git_merged = String::from_utf8(git_merge.stdout).unwrap();
    let conflicted = if lpm_lockfile::has_git_conflict_markers(&git_merged) {
        git_merged
    } else {
        format!("<<<<<<< HEAD\n{ours_lock}=======\n{theirs_lock}>>>>>>> feature-b\n")
    };

    // Merged working tree has BOTH branches' manifest changes and a git-conflicted lpm.lock.
    let merged = make_ws(r#"{"pkg-a":"^1.0.0"}"#, r#"{"pkg-b":"^1.0.0"}"#);
    merged.write_file(lpm_lockfile::LOCKFILE_NAME, &conflicted);

    // Frozen mode must reject conflict markers with agent-actionable remediation and leave lpm.lock untouched.
    let frozen = install_output(
        &merged,
        &mock,
        "",
        &["--recursive", "--frozen-lockfile", "--json"],
    );
    assert!(
        !frozen.status.success(),
        "frozen install must reject conflict markers"
    );
    let frozen_json: serde_json::Value = serde_json::from_slice(&frozen.stdout).unwrap();
    assert_eq!(frozen_json["error_code"], "lockfile", "{frozen_json}");
    assert_eq!(
        frozen_json["remediation"]["actor"], "agent",
        "{frozen_json}"
    );
    assert_eq!(
        frozen_json["remediation"]["command"], "lpm install",
        "{frozen_json}"
    );
    assert!(
        lpm_lockfile::has_git_conflict_markers(&merged.read_file(lpm_lockfile::LOCKFILE_NAME)),
        "frozen install must not mutate conflicted lpm.lock"
    );

    // Mutable install repairs lpm.lock automatically from both sides.
    let repaired = install_output(&merged, &mock, "", &["--recursive"]);
    assert_install_succeeded(
        &repaired,
        "mutable workspace install repairs conflicted lpm.lock",
    );
    let repaired_text = merged.read_file(lpm_lockfile::LOCKFILE_NAME);
    assert!(
        !lpm_lockfile::has_git_conflict_markers(&repaired_text),
        "repaired lpm.lock must have no conflict markers"
    );
    let repaired_lock =
        lpm_lockfile::Lockfile::read_from_file(&merged.path().join(lpm_lockfile::LOCKFILE_NAME))
            .expect("repaired lpm.lock must parse cleanly");
    assert_eq!(
        repaired_lock
            .importers
            .get("packages/a")
            .and_then(|imp| imp.root_resolutions.get("pkg-a"))
            .map(|r| r.version.as_str()),
        Some("1.0.0"),
        "packages/a must retain its locked 1.0.0 from ours"
    );
    assert_eq!(
        repaired_lock
            .importers
            .get("packages/b")
            .and_then(|imp| imp.root_resolutions.get("pkg-b"))
            .map(|r| r.version.as_str()),
        Some("1.0.0"),
        "packages/b must retain its locked 1.0.0 from theirs"
    );

    // Cold frozen checkout (no node_modules, no .lpm) must pass cleanly.
    for rel in [
        "node_modules",
        "packages/a/node_modules",
        "packages/b/node_modules",
        ".lpm",
        "packages/a/.lpm",
        "packages/b/.lpm",
    ] {
        let p = merged.path().join(rel);
        if p.exists() {
            std::fs::remove_dir_all(p).unwrap();
        }
    }
    let frozen_after = install_output(&merged, &mock, "", &["--recursive", "--frozen-lockfile"]);
    assert_install_succeeded(
        &frozen_after,
        "cold frozen workspace install succeeds after conflict repair",
    );
}

#[tokio::test]
async fn frozen_lockfile_rejects_silent_clean_git_merge_with_ghost_workspace_importer() {
    let mock = MockRegistry::start().await;
    mount_registry_packages(&mock, &[("pkg-a", "1.0.0"), ("pkg-ghost", "1.0.0")]).await;

    let project = TempProject::empty(
        r#"{
  "name": "ghost-importer-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "a",
                r#"{ "name": "@ws/a", "version": "1.0.0", "dependencies": { "pkg-a": "^1.0.0" } }"#,
                "module.exports = 'a';\n",
            ),
            (
                "ghost",
                r#"{ "name": "@ws/ghost", "version": "1.0.0", "dependencies": { "pkg-ghost": "^1.0.0" } }"#,
                "module.exports = 'ghost';\n",
            ),
        ],
    );
    install_in(&project, &mock, "", &["--recursive"]);

    // Simulate a clean git merge where packages/ghost was deleted from disk
    // while its importer survived in lpm.lock without conflict markers.
    std::fs::remove_dir_all(project.path().join("packages/ghost")).unwrap();

    let frozen = install_output(
        &project,
        &mock,
        "",
        &["--recursive", "--frozen-lockfile", "--json"],
    );
    assert!(
        !frozen.status.success(),
        "frozen install must reject ghost workspace importer"
    );
    let frozen_json: serde_json::Value = serde_json::from_slice(&frozen.stdout).unwrap();
    assert_eq!(frozen_json["error_code"], "lockfile", "{frozen_json}");
}

#[tokio::test]
async fn member_only_and_filtered_installs_borrow_locked_sibling_optional_peers_and_skip_member_overrides()
 {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "rx-core",
            "version": "19.1.0",
            "main": "index.js"
        }),
        &[("index.js", b"module.exports = 'rx@19.1.0';\n".as_slice())],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "rx-dom",
            "version": "19.1.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "19.1.0" }
        }),
        &[(
            "index.js",
            b"module.exports = 'dom+' + require('rx-core');\n".as_slice(),
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "rx-router",
            "version": "7.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "^19.0.0", "rx-dom": "^19.0.0" },
            "peerDependenciesMeta": { "rx-dom": { "optional": true } }
        }),
        &[(
            "index.js",
            b"module.exports = 'router+' + require('rx-core');\n".as_slice(),
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "locked-donor-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "m1",
                r#"{ "name": "@ws/m1", "version": "1.0.0", "dependencies": { "rx-core": "19.1.0", "rx-dom": "19.1.0", "rx-router": "7.0.0" } }"#,
                "module.exports = 'm1';\n",
            ),
            (
                "m2",
                r#"{ "name": "@ws/m2", "version": "1.0.0", "dependencies": { "rx-core": "19.1.0", "rx-router": "7.0.0" } }"#,
                "module.exports = 'm2';\n",
            ),
            (
                "m3",
                r#"{ "name": "@ws/m3", "version": "1.0.0", "dependencies": { "rx-core": "19.1.0", "rx-router": "7.0.0" } }"#,
                "module.exports = 'm3';\n",
            ),
        ],
    );

    // 1. Seed full recursive lockfile: all 3 members dedupe rx-router with rx-dom
    //    into a single virtual store entry.
    install_in(&project, &mock, "", &["--recursive"]);
    let full_lock =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    for member in ["packages/m1", "packages/m2", "packages/m3"] {
        let proj = full_lock.project_importer(member).unwrap();
        let router = proj
            .packages
            .iter()
            .find(|p| p.name == "rx-router")
            .unwrap();
        assert!(
            router.peer_targets.contains_key("rx-dom"),
            "full install must dedupe rx-router with optional peer rx-dom for {member}"
        );
    }
    let count_router_vstore_entries = || -> usize {
        std::fs::read_dir(project.path().join("node_modules/.lpm"))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("rx-router@7.0.0+"))
            .count()
    };
    assert_eq!(
        count_router_vstore_entries(),
        1,
        "full install must unify rx-router into 1 virtual store entry"
    );

    // Strip tarball URL on rx-dom in lpm.lock (re-absorbing importers so
    // content-addressed workspace package keys remain valid) to verify borrowed
    // rows with `tarball == None` still pass verification and resolve cleanly.
    let mut rebuilt = lpm_lockfile::Lockfile::new();
    for importer in full_lock.importers.keys() {
        let mut proj = full_lock.project_importer(importer).unwrap();
        for pkg in &mut proj.packages {
            if pkg.name == "rx-dom" {
                pkg.tarball = None;
                pkg.registry_published_at
                    .get_or_insert_with(|| "2020-01-01T00:00:00.000Z".to_string());
            }
        }
        rebuilt.absorb_importer(importer, proj).unwrap();
    }
    rebuilt.write_all(&project.path().join("lpm.lock")).unwrap();

    // 2. Member-only install inside `packages/m2` with `--force` must borrow rx-dom from locked m1.
    install_in(&project, &mock, "packages/m2", &["--force"]);
    let after_member =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    let m2_proj = after_member.project_importer("packages/m2").unwrap();
    let m2_router = m2_proj
        .packages
        .iter()
        .find(|p| p.name == "rx-router")
        .unwrap();
    assert!(
        m2_router.peer_targets.contains_key("rx-dom"),
        "member-only install inside packages/m2 must borrow optional peer rx-dom from locked m1"
    );
    let m2_dom = m2_proj
        .packages
        .iter()
        .find(|p| p.name == "rx-dom")
        .unwrap();
    assert!(
        m2_dom.registry_published_at.is_some(),
        "borrowed rx-dom must preserve registry-published-at"
    );

    // 3. Single `--filter @ws/m2 --force` AND multi-target `--filter @ws/m2 --filter @ws/m3 --force`
    //    must keep 1 shared rx-router instance across all 3 members.
    install_in(
        &project,
        &mock,
        "",
        &["--recursive", "--filter", "@ws/m2", "--force"],
    );
    install_in(
        &project,
        &mock,
        "",
        &[
            "--recursive",
            "--filter",
            "@ws/m2",
            "--filter",
            "@ws/m3",
            "--force",
        ],
    );
    let after_multi =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    for member in ["packages/m1", "packages/m2", "packages/m3"] {
        let proj = after_multi.project_importer(member).unwrap();
        let router = proj
            .packages
            .iter()
            .find(|p| p.name == "rx-router")
            .unwrap();
        assert!(
            router.peer_targets.contains_key("rx-dom"),
            "multi-target --filter must borrow locked sibling m1 so {member} keeps rx-router bound to rx-dom"
        );
    }
    assert_eq!(
        count_router_vstore_entries(),
        1,
        "multi-target --filter must keep rx-router unified into 1 virtual store entry"
    );

    // 4. Negative security check: a locked sibling with member-local overrides must NOT donate.
    let override_ws = TempProject::empty(
        r#"{
  "name": "override-donor-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &override_ws,
        &[
            (
                "m1",
                r#"{
  "name": "@ws/m1",
  "version": "1.0.0",
  "dependencies": { "rx-core": "19.1.0", "rx-dom": "19.1.0", "rx-router": "7.0.0" },
  "overrides": { "rx-core": "19.1.0" }
}"#,
                "module.exports = 'm1';\n",
            ),
            (
                "m2",
                r#"{ "name": "@ws/m2", "version": "1.0.0", "dependencies": { "rx-core": "19.1.0", "rx-router": "7.0.0" } }"#,
                "module.exports = 'm2';\n",
            ),
        ],
    );
    install_in(&override_ws, &mock, "packages/m1", &[]);
    install_in(&override_ws, &mock, "packages/m2", &[]);
    let ov_lock =
        lpm_lockfile::Lockfile::read_from_file(&override_ws.path().join("lpm.lock")).unwrap();
    let ov_m2 = ov_lock.project_importer("packages/m2").unwrap();
    let ov_m2_router = ov_m2
        .packages
        .iter()
        .find(|p| p.name == "rx-router")
        .unwrap();
    assert!(
        !ov_m2_router.peer_targets.contains_key("rx-dom"),
        "member-only install must not borrow from a locked sibling that has member-local overrides"
    );
}

#[tokio::test]
async fn legacy_workspace_lockfile_with_package_row_peers_refreshes_and_peerless_ci_catches_dedupe_drift()
 {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "rx-core",
            "version": "18.3.1",
            "main": "index.js"
        }),
        &[("index.js", b"module.exports = '18.3.1';\n".as_slice())],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "rx-hooks",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "^18.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = require('rx-core');\n".as_slice(),
        )],
    )
    .await;
    mount_registry_packages(&mock, &[("leaf-plain", "1.0.0")]).await;

    // Part A: Legacy workspace lockfile where peer state exists ONLY on package
    // rows (no importer peerDependencies) and all `scoped-peers = true` markers
    // are absent must refresh on `lpm install --recursive`, write `scoped-peers = true`,
    // and hit workspace-sync-noop (`up_to_date: true`) on repeat install.
    let ws = TempProject::empty(
        r#"{
  "name": "legacy-ws-rows",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &ws,
        &[
            (
                "app",
                r#"{ "name": "@ws/app", "version": "1.0.0", "dependencies": { "rx-core": "18.3.1", "rx-hooks": "1.0.0" } }"#,
                "module.exports = require('rx-hooks');\n",
            ),
            (
                "plain",
                r#"{ "name": "@ws/plain", "version": "1.0.0", "dependencies": { "leaf-plain": "1.0.0" } }"#,
                "module.exports = require('leaf-plain');\n",
            ),
        ],
    );
    install_in(&ws, &mock, "", &["--recursive"]);
    let orig_lock = ws.read_file("lpm.lock");
    assert!(
        orig_lock.contains("scoped-peers = true"),
        "fresh workspace lockfile must contain scoped-peers = true:\n{orig_lock}"
    );

    let legacy_lock = orig_lock.replace("scoped-peers = true\n", "");
    assert!(!legacy_lock.contains("scoped-peers"));
    ws.write_file("lpm.lock", &legacy_lock);
    let _ = std::fs::remove_file(ws.path().join(".lpm/workspace-sync-noop.json"));

    install_in(&ws, &mock, "", &["--recursive"]);
    let refreshed_lock = ws.read_file("lpm.lock");
    assert!(
        refreshed_lock.contains("scoped-peers = true"),
        "mutable recursive install must refresh legacy workspace lockfile with package-row peers:\n{refreshed_lock}"
    );
    assert!(
        ws.path().join(".lpm/workspace-sync-noop.json").is_file(),
        "workspace sync-noop state must be written once scoped-peers is refreshed"
    );
    let repeat = install_output(&ws, &mock, "", &["--recursive", "--json"]);
    assert_install_succeeded(&repeat, "repeat recursive install after refresh");
    let repeat_json: serde_json::Value = serde_json::from_slice(&repeat.stdout).unwrap();
    assert_eq!(
        repeat_json["up_to_date"], true,
        "repeat recursive install must hit workspace sync-noop: {repeat_json}"
    );

    // Part B: Modern peerless project adding explicit `lpm.dedupePeerDependents = false`
    // without refreshing `lpm.lock` must fail `lpm ci` until refreshed.
    let peerless = TempProject::empty(
        r#"{
  "name": "peerless-app",
  "version": "1.0.0",
  "dependencies": { "leaf-plain": "1.0.0" }
}"#,
    );
    install_in(&peerless, &mock, "", &[]);
    peerless.write_file(
        "package.json",
        r#"{
  "name": "peerless-app",
  "version": "1.0.0",
  "dependencies": { "leaf-plain": "1.0.0" },
  "lpm": { "dedupePeerDependents": false }
}"#,
    );
    let ci_drift = lpm_with_registry(&peerless, &mock.url())
        .args([
            "ci",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("run ci after adding dedupePeerDependents=false");
    assert!(
        !ci_drift.status.success(),
        "lpm ci must reject adding explicit dedupePeerDependents=false on a modern peerless project without lockfile refresh"
    );
    install_in(&peerless, &mock, "", &[]);
    let ci_after = lpm_with_registry(&peerless, &mock.url())
        .args([
            "ci",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("run ci after refreshing lockfile");
    assert_install_succeeded(&ci_after, "lpm ci must succeed after refreshing lockfile");
}

#[tokio::test]
async fn locked_sibling_donor_borrowing_respects_recipient_overrides_and_release_age_policies() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "rx-core", "version": "19.1.0", "main": "index.js" }),
        &[("index.js", b"module.exports = '19.1.0';\n".as_slice())],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "rx-dom",
            "version": "19.1.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "^19.0.0" }
        }),
        &[("index.js", b"module.exports = 'dom-19';\n".as_slice())],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "rx-router",
            "version": "7.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "^19.0.0", "rx-dom": ">=18" },
            "peerDependenciesMeta": { "rx-dom": { "optional": true } }
        }),
        &[("index.js", b"module.exports = 'router-7';\n".as_slice())],
    )
    .await;

    // Part A: Recipient member with overrides (`rx-dom: 18.0.0`) must NOT borrow
    // `rx-dom@19.1.0` from locked sibling `m1` on `--filter` or direct member install.
    let ws_ov = TempProject::empty(
        r#"{
  "name": "recipient-override-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &ws_ov,
        &[
            (
                "m1",
                r#"{
  "name": "@ws/m1",
  "version": "1.0.0",
  "dependencies": { "rx-core": "19.1.0", "rx-dom": "19.1.0", "rx-router": "7.0.0" }
}"#,
                "module.exports = 'm1';\n",
            ),
            (
                "m2",
                r#"{
  "name": "@ws/m2",
  "version": "1.0.0",
  "dependencies": { "rx-core": "19.1.0", "rx-router": "7.0.0" },
  "overrides": { "rx-dom": "18.0.0" }
}"#,
                "module.exports = 'm2';\n",
            ),
            (
                "m3",
                r#"{
  "name": "@ws/m3",
  "version": "1.0.0",
  "dependencies": { "rx-core": "19.1.0", "rx-router": "7.0.0" }
}"#,
                "module.exports = 'm3';\n",
            ),
        ],
    );
    install_in(&ws_ov, &mock, "packages/m1", &[]);
    // Positive control: plain m3 borrows rx-dom@19.1.0 from locked sibling m1.
    install_in(&ws_ov, &mock, "packages/m3", &[]);
    install_in(
        &ws_ov,
        &mock,
        "",
        &["--recursive", "--filter", "@ws/m2", "--force"],
    );
    let ov_lock = lpm_lockfile::Lockfile::read_from_file(&ws_ov.path().join("lpm.lock")).unwrap();
    let ov_m3 = ov_lock.project_importer("packages/m3").unwrap();
    let ov_m3_router = ov_m3
        .packages
        .iter()
        .find(|p| p.name == "rx-router")
        .unwrap();
    assert!(
        ov_m3_router.peer_targets.contains_key("rx-dom"),
        "positive control: plain member m3 must borrow rx-dom from locked sibling m1"
    );
    let ov_m2 = ov_lock.project_importer("packages/m2").unwrap();
    let ov_m2_router = ov_m2
        .packages
        .iter()
        .find(|p| p.name == "rx-router")
        .unwrap();
    assert!(
        !ov_m2_router.peer_targets.contains_key("rx-dom"),
        "recipient with overrides must not borrow rx-dom@19.1.0 from locked sibling m1"
    );

    // Part B: Recipient member installed with `--before` (active time cutoff)
    // must skip locked-sibling donor borrowing instead of pulling rx-dom from m1.
    let ws_before = TempProject::empty(
        r#"{
  "name": "recipient-before-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &ws_before,
        &[
            (
                "m1",
                r#"{
  "name": "@ws/m1",
  "version": "1.0.0",
  "dependencies": { "rx-core": "19.1.0", "rx-dom": "19.1.0", "rx-router": "7.0.0" }
}"#,
                "module.exports = 'm1';\n",
            ),
            (
                "m2",
                r#"{
  "name": "@ws/m2",
  "version": "1.0.0",
  "dependencies": { "rx-core": "19.1.0", "rx-router": "7.0.0" }
}"#,
                "module.exports = 'm2';\n",
            ),
        ],
    );
    install_in(&ws_before, &mock, "packages/m1", &[]);
    install_in(
        &ws_before,
        &mock,
        "packages/m2",
        &["--before", "2026-01-01T00:00:00Z", "--force"],
    );
    let before_lock =
        lpm_lockfile::Lockfile::read_from_file(&ws_before.path().join("lpm.lock")).unwrap();
    let before_m2 = before_lock.project_importer("packages/m2").unwrap();
    let before_m2_router = before_m2
        .packages
        .iter()
        .find(|p| p.name == "rx-router")
        .unwrap();
    assert!(
        !before_m2_router.peer_targets.contains_key("rx-dom"),
        "recipient with --before time cutoff must not borrow post-cutoff rx-dom@19.1.0 from locked sibling m1"
    );
}

#[tokio::test]
async fn consolidated_workspace_replay_json_matches_per_target_security_and_deduplicated_linked_count()
 {
    let mock = MockRegistry::start().await;
    let shared_tgz = make_tarball("shared-replay-lib", "1.0.0");
    let extra_tgz = make_tarball("extra-replay-lib", "1.0.0");
    mock.with_package("shared-replay-lib", "1.0.0", &shared_tgz)
        .await;
    mock.with_package("extra-replay-lib", "1.0.0", &extra_tgz)
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "replay-json-parity-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "a",
                r#"{
  "name": "@ws/a",
  "version": "1.0.0",
  "dependencies": { "shared-replay-lib": "1.0.0" }
}"#,
                "module.exports = 'a';\n",
            ),
            (
                "b",
                r#"{
  "name": "@ws/b",
  "version": "1.0.0",
  "dependencies": { "shared-replay-lib": "1.0.0", "extra-replay-lib": "1.0.0" }
}"#,
                "module.exports = 'b';\n",
            ),
        ],
    );

    // Prime lockfile and global CAS store.
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    let clear_workspace_node_modules = |root: &std::path::Path| {
        for rel in [
            "node_modules",
            "packages/a/node_modules",
            "packages/b/node_modules",
            ".lpm/install-hash",
            "packages/a/.lpm/install-hash",
            "packages/b/.lpm/install-hash",
            "packages/a/.lpm/build-state.json",
            "packages/b/.lpm/build-state.json",
            ".lpm/workspace-sync-noop.json",
        ] {
            let p = root.join(rel);
            if p.is_dir() {
                std::fs::remove_dir_all(&p).unwrap();
            } else if p.exists() {
                std::fs::remove_file(&p).unwrap();
            }
        }
    };

    // Run 1: consolidated warm replay (under default config, proving the
    // consolidated path actually ran via tracing target `lpm_workspace_replay`).
    clear_workspace_node_modules(project.path());
    let consolidated_out = lpm_with_registry(&project, &mock.url())
        .env("RUST_LOG", "lpm_workspace_replay=debug")
        .args(["install", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        consolidated_out.status.success(),
        "consolidated warm replay failed:\n{}",
        String::from_utf8_lossy(&consolidated_out.stderr)
    );
    let consolidated_stderr = String::from_utf8_lossy(&consolidated_out.stderr);
    assert!(
        consolidated_stderr.contains("consolidated_workspace_warm_replay_used"),
        "default-config workspace warm replay must actually execute the consolidated replay path; stderr:\n{consolidated_stderr}"
    );
    let consolidated_json: serde_json::Value =
        serde_json::from_slice(&consolidated_out.stdout).unwrap();

    // Run 2: standard per-target warm replay (LPM_SERIAL_LINK=1 bypasses consolidated path).
    clear_workspace_node_modules(project.path());
    let per_target_out = lpm_with_registry(&project, &mock.url())
        .env("LPM_SERIAL_LINK", "1")
        .env("RUST_LOG", "lpm_workspace_replay=debug")
        .args(["install", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        per_target_out.status.success(),
        "per-target warm replay failed:\n{}",
        String::from_utf8_lossy(&per_target_out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&per_target_out.stderr)
            .contains("consolidated_workspace_warm_replay_used"),
        "LPM_SERIAL_LINK=1 run must take the per-target path"
    );
    let per_target_json: serde_json::Value =
        serde_json::from_slice(&per_target_out.stdout).unwrap();

    assert_eq!(
        consolidated_json["linked"].as_u64(),
        per_target_json["linked"].as_u64(),
        "top-level linked count must be deduplicated identically to per-target replay:\nconsolidated={consolidated_json}\nper_target={per_target_json}"
    );
    assert_eq!(
        consolidated_json["linked"].as_u64(),
        Some(2),
        "2 unique packages (shared-replay-lib + extra-replay-lib) must report linked=2, not 3"
    );

    let c_targets = consolidated_json["targets"].as_array().unwrap();
    let p_targets = per_target_json["targets"].as_array().unwrap();
    assert_eq!(c_targets.len(), p_targets.len());
    for (ct, pt) in c_targets.iter().zip(p_targets.iter()) {
        assert_eq!(ct["name"], pt["name"]);
        assert_eq!(
            ct["used_lockfile"], pt["used_lockfile"],
            "targets[].used_lockfile must match per-target output for {} (omitted on zero-dep targets)",
            ct["name"]
        );
        assert_eq!(
            ct["security"], pt["security"],
            "targets[].security must match per-target output for {}",
            ct["name"]
        );
    }

    // Empty member build-state.json must still be written so `lpm approve-scripts --list` exits 0.
    for dir in [
        project.path().to_path_buf(),
        project.path().join("packages/a"),
        project.path().join("packages/b"),
    ] {
        let list = lpm(&project)
            .current_dir(&dir)
            .args(["approve-scripts", "--list"])
            .output()
            .unwrap();
        assert!(
            list.status.success(),
            "approve-scripts --list must exit 0 in {}: {}",
            dir.display(),
            String::from_utf8_lossy(&list.stderr)
        );
    }
}

#[tokio::test]
async fn consolidated_workspace_replay_bails_for_scripted_deps_and_global_script_policy() {
    let mock = MockRegistry::start().await;
    let marker_file = "postinstall-ran.txt";
    let scripted_pkg_json = serde_json::json!({
        "name": "scripted-ws-dep",
        "version": "1.0.0",
        "scripts": {
            "postinstall": format!("node -e \"require('fs').writeFileSync('{marker_file}','ok')\"")
        }
    });
    let scripted_tgz = make_tarball_from_pkg_json(scripted_pkg_json, &[]);
    let plain_tgz = make_tarball("plain-ws-dep", "1.0.0");
    mock.with_package("scripted-ws-dep", "1.0.0", &scripted_tgz)
        .await;
    mock.with_package("plain-ws-dep", "1.0.0", &plain_tgz).await;

    let project = TempProject::empty(
        r#"{
  "name": "replay-scripts-parity-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "a",
                r#"{
  "name": "@ws/a",
  "version": "1.0.0",
  "dependencies": { "scripted-ws-dep": "1.0.0" }
}"#,
                "module.exports = 'a';\n",
            ),
            (
                "b",
                r#"{
  "name": "@ws/b",
  "version": "1.0.0",
  "dependencies": { "plain-ws-dep": "1.0.0" }
}"#,
                "module.exports = 'b';\n",
            ),
        ],
    );

    // Prime lockfile & store.
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    let clear_workspace_node_modules = |root: &std::path::Path| {
        for rel in [
            "node_modules",
            "packages/a/node_modules",
            "packages/b/node_modules",
            ".lpm/install-hash",
            "packages/a/.lpm/install-hash",
            "packages/b/.lpm/install-hash",
            "packages/a/.lpm/build-state.json",
            "packages/b/.lpm/build-state.json",
            ".lpm/workspace-sync-noop.json",
        ] {
            let p = root.join(rel);
            if p.is_dir() {
                std::fs::remove_dir_all(&p).unwrap();
            } else if p.exists() {
                std::fs::remove_file(&p).unwrap();
            }
        }
    };

    // 1. Warm replay under default deny must bail to full path, print blocked-script
    //    notice, and allow `lpm approve-scripts --list` to exit 0 in packages/a.
    clear_workspace_node_modules(project.path());
    let deny_out = lpm_with_registry(&project, &mock.url())
        .env("RUST_LOG", "lpm_workspace_replay=debug")
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        deny_out.status.success(),
        "warm replay under deny failed:\n{}",
        String::from_utf8_lossy(&deny_out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&deny_out.stderr)
            .contains("consolidated_workspace_warm_replay_used"),
        "workspace with scripted dependency must bail out of consolidated replay"
    );
    let deny_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&deny_out.stdout),
        String::from_utf8_lossy(&deny_out.stderr)
    );
    assert!(
        deny_combined.contains("blocked") || deny_combined.contains("approve-scripts"),
        "scripted dep under deny must emit blocked-script notice; got:\n{deny_combined}"
    );
    let list_out = lpm(&project)
        .current_dir(project.path().join("packages/a"))
        .args(["approve-scripts", "--list"])
        .output()
        .unwrap();
    assert!(
        list_out.status.success(),
        "approve-scripts --list must exit 0:\n{}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&list_out.stdout).contains("scripted-ws-dep"),
        "approve-scripts --list must list blocked scripted-ws-dep"
    );

    // 2. Warm replay with authorized global `script-policy = "allow"` must bail
    //    out of consolidated replay and execute the package postinstall script.
    let lpm_dir = project.home().join(".lpm");
    let security_dir = lpm_dir.join("security");
    std::fs::create_dir_all(&security_dir).unwrap();
    let secret = [42u8; 32];
    std::fs::write(security_dir.join("signing-secret.hex"), hex::encode(secret)).unwrap();
    let posture_payload = serde_json::json!({
        "schema_version": 1,
        "updated_at": lpm_common::Timestamp::now().to_rfc3339(),
        "script_policy": "allow",
        "minimum_release_age_secs": 86400,
        "minimum_release_age_exclude": [],
        "release_age_policy": "direct",
        "sandbox_mode": "none",
        "sandbox_allow_degraded": false,
        "sigstore_verify": "deny",
        "typosquat_guard": "default",
    });
    use hmac::{Hmac, KeyInit as _, Mac as _};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&secret).unwrap();
    mac.update(&serde_json::to_vec(&posture_payload).unwrap());
    let envelope = serde_json::json!({
        "payload": posture_payload,
        "signature": hex::encode(mac.finalize().into_bytes()),
    });
    std::fs::write(
        security_dir.join("approved-posture.json"),
        serde_json::to_string_pretty(&envelope).unwrap(),
    )
    .unwrap();
    std::fs::write(lpm_dir.join("config.toml"), "script-policy = \"allow\"\n").unwrap();
    clear_workspace_node_modules(project.path());
    let allow_out = lpm_with_registry(&project, &mock.url())
        .env("RUST_LOG", "lpm_workspace_replay=debug")
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--no-sandbox",
        ])
        .output()
        .unwrap();
    assert!(
        allow_out.status.success(),
        "warm replay under global script-policy=allow failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&allow_out.stdout),
        String::from_utf8_lossy(&allow_out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&allow_out.stderr)
            .contains("consolidated_workspace_warm_replay_used"),
        "global script-policy=allow must bail out of consolidated replay"
    );
    let ran_marker = project
        .path()
        .join("packages/a/node_modules/scripted-ws-dep")
        .join(marker_file);
    assert!(
        ran_marker.is_file(),
        "global script-policy = \"allow\" must execute scripted-ws-dep postinstall on warm replay"
    );
}

#[tokio::test]
async fn consolidated_workspace_replay_bails_and_enforces_no_downgrade_trust_policy() {
    let mock = MockRegistry::start().await;
    let dep_tgz = make_tarball("trust-checked-pkg", "1.0.0");
    let plain_tgz = make_tarball("plain-sibling-pkg", "1.0.0");

    // Publish 1.0.0 WITHOUT attestations while 0.9.0 had trusted publisher
    // (provenance/attestations) so `trust-policy = "no-downgrade"` refuses 1.0.0.
    let old_tgz = make_tarball("trust-checked-pkg", "0.9.0");
    let dep_integrity = compute_integrity(&dep_tgz);
    let old_integrity = compute_integrity(&old_tgz);
    let uri = mock.url();
    let full_packument = serde_json::json!({
        "name": "trust-checked-pkg",
        "dist-tags": { "latest": "1.0.0" },
        "time": {
            "0.9.0": "2024-01-01T00:00:00.000Z",
            "1.0.0": "2025-01-01T00:00:00.000Z"
        },
        "versions": {
            "0.9.0": {
                "name": "trust-checked-pkg",
                "version": "0.9.0",
                "_npmUser": { "name": "GitHub Actions", "trustedPublisher": { "id": "github", "oidcConfigId": "oidc:1" } },
                "dist": {
                    "tarball": format!("{uri}/trust-checked-pkg/-/trust-checked-pkg-0.9.0.tgz"),
                    "integrity": old_integrity,
                    "attestations": {
                        "url": format!("{uri}/-/npm/v1/attestations/trust-checked-pkg@0.9.0"),
                        "provenance": { "predicateType": "https://slsa.dev/provenance/v1" }
                    }
                }
            },
            "1.0.0": {
                "name": "trust-checked-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{uri}/trust-checked-pkg/-/trust-checked-pkg-1.0.0.tgz"),
                    "integrity": dep_integrity
                }
            }
        }
    });
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};
    Mock::given(method("GET"))
        .and(path("/trust-checked-pkg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&full_packument))
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/trust-checked-pkg/-/trust-checked-pkg-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(dep_tgz))
        .mount(mock.server())
        .await;
    mock.with_package("plain-sibling-pkg", "1.0.0", &plain_tgz)
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "replay-trust-policy-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    write_members(
        &project,
        &[
            (
                "a",
                r#"{
  "name": "@ws/a",
  "version": "1.0.0",
  "dependencies": { "trust-checked-pkg": "1.0.0" }
}"#,
                "module.exports = 'a';\n",
            ),
            (
                "b",
                r#"{
  "name": "@ws/b",
  "version": "1.0.0",
  "dependencies": { "plain-sibling-pkg": "1.0.0" }
}"#,
                "module.exports = 'b';\n",
            ),
        ],
    );

    // Prime lockfile & warm store without trust-policy.
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    // First verify that BEFORE enabling trust-policy, warm replay actually takes
    // the consolidated replay path (confirming trust-policy is what triggers bailout).
    for rel in [
        "node_modules",
        "packages/a/node_modules",
        "packages/b/node_modules",
        ".lpm/install-hash",
        "packages/a/.lpm/install-hash",
        "packages/b/.lpm/install-hash",
        ".lpm/workspace-sync-noop.json",
    ] {
        let p = project.path().join(rel);
        if p.is_dir() {
            std::fs::remove_dir_all(&p).unwrap();
        } else if p.exists() {
            std::fs::remove_file(&p).unwrap();
        }
    }
    let baseline = lpm_with_registry(&project, &mock.url())
        .env("RUST_LOG", "lpm_workspace_replay=debug")
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        baseline.status.success(),
        "baseline warm replay failed:\n{}",
        String::from_utf8_lossy(&baseline.stderr)
    );
    assert!(
        String::from_utf8_lossy(&baseline.stderr)
            .contains("consolidated_workspace_warm_replay_used"),
        "baseline workspace warm replay must use consolidated path before trust-policy is enabled"
    );

    // Enable `trust-policy = "no-downgrade"` and clear workspace node_modules.
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    std::fs::write(
        lpm_dir.join("config.toml"),
        "trust-policy = \"no-downgrade\"\n",
    )
    .unwrap();
    for rel in [
        "node_modules",
        "packages/a/node_modules",
        "packages/b/node_modules",
        ".lpm/install-hash",
        "packages/a/.lpm/install-hash",
        "packages/b/.lpm/install-hash",
        ".lpm/workspace-sync-noop.json",
    ] {
        let p = project.path().join(rel);
        if p.is_dir() {
            std::fs::remove_dir_all(&p).unwrap();
        } else if p.exists() {
            std::fs::remove_file(&p).unwrap();
        }
    }

    let refused = lpm_with_registry(&project, &mock.url())
        .env("RUST_LOG", "lpm_workspace_replay=debug")
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        !String::from_utf8_lossy(&refused.stderr)
            .contains("consolidated_workspace_warm_replay_used"),
        "trust-policy=no-downgrade must bail out of consolidated replay"
    );
    assert!(
        !refused.status.success(),
        "warm workspace replay must refuse downgraded package under trust-policy = no-downgrade:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&refused.stdout),
        String::from_utf8_lossy(&refused.stderr)
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&refused.stdout),
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(
        combined.to_ascii_lowercase().contains("trust")
            || combined.to_ascii_lowercase().contains("downgrade"),
        "refusal message should explain trust downgrade; got:\n{combined}"
    );
}

#[tokio::test]
async fn filtered_workspace_replay_omitting_root_bails_when_root_has_cleanup_unused_catalogs() {
    let mock = MockRegistry::start().await;
    let dep_tgz = make_tarball("cat-dep-a", "1.0.0");
    let dep_b_tgz = make_tarball("cat-dep-b", "1.0.0");
    mock.with_package("cat-dep-a", "1.0.0", &dep_tgz).await;
    mock.with_package("cat-dep-b", "1.0.0", &dep_b_tgz).await;

    let project = TempProject::empty(
        r#"{
  "name": "filtered-root-policy-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "catalog": {
    "cat-dep-a": "1.0.0",
    "unused-cat-entry": "1.0.0"
  },
  "lpm": {
    "cleanupUnusedCatalogs": true
  }
}"#,
    );
    write_members(
        &project,
        &[
            (
                "a",
                r#"{
  "name": "@ws/a",
  "version": "1.0.0",
  "dependencies": { "cat-dep-a": "catalog:" }
}"#,
                "module.exports = 'a';\n",
            ),
            (
                "b",
                r#"{
  "name": "@ws/b",
  "version": "1.0.0",
  "dependencies": { "cat-dep-b": "1.0.0" }
}"#,
                "module.exports = 'b';\n",
            ),
        ],
    );

    // Prime lockfile & store.
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    // Re-add an unused catalog entry to root, clear member node_modules, and run
    // filtered install omitting root (`--filter './packages/*'`).
    project.write_file(
        "package.json",
        r#"{
  "name": "filtered-root-policy-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "catalog": {
    "cat-dep-a": "1.0.0",
    "unused-cat-entry": "1.0.0"
  },
  "lpm": {
    "cleanupUnusedCatalogs": true
  }
}"#,
    );
    for rel in [
        "node_modules",
        "packages/a/node_modules",
        "packages/b/node_modules",
        ".lpm/install-hash",
        "packages/a/.lpm/install-hash",
        "packages/b/.lpm/install-hash",
        ".lpm/workspace-sync-noop.json",
    ] {
        let p = project.path().join(rel);
        if p.is_dir() {
            std::fs::remove_dir_all(&p).unwrap();
        } else if p.exists() {
            std::fs::remove_file(&p).unwrap();
        }
    }

    let out = lpm_with_registry(&project, &mock.url())
        .env("RUST_LOG", "lpm_workspace_replay=debug")
        .args([
            "install",
            "--filter",
            "./packages/*",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "filtered workspace replay failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("consolidated_workspace_warm_replay_used"),
        "filtered replay omitting root must bail out of consolidated replay when root enables cleanupUnusedCatalogs"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_workspace_member_warns_on_install_and_up_to_date_and_names_target_in_error() {
    use std::os::unix::fs::symlink;

    let external_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        external_dir.path().join("package.json"),
        r#"{"name":"@ext/linked-lib","version":"1.0.0","private":true}"#,
    )
    .unwrap();

    let project = TempProject::empty(
        r#"{
  "name": "symlink-member-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0","private":true}"#,
    );
    symlink(
        external_dir.path(),
        project.path().join("packages/linked-lib"),
    )
    .unwrap();

    let ext_str = external_dir.path().to_string_lossy().to_string();
    let redact_warnings = |warnings: &serde_json::Value| -> serde_json::Value {
        let mut cloned = warnings.clone();
        if let Some(arr) = cloned.as_array_mut() {
            for item in arr {
                if let Some(target) = item.get("target").and_then(|v| v.as_str()) {
                    item["target"] = serde_json::json!(target.replace(&ext_str, "<EXTERNAL_DIR>"));
                }
                if let Some(msg) = item.get("message").and_then(|v| v.as_str()) {
                    item["message"] = serde_json::json!(msg.replace(&ext_str, "<EXTERNAL_DIR>"));
                }
            }
        }
        cloned
    };

    // 1. Fresh install emits structured warning in JSON.
    let first = lpm(&project)
        .args([
            "install",
            "--json",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .unwrap();
    assert_install_succeeded(&first, "fresh install with symlinked member");
    let first_json = support::assertions::parse_json_output(&first.stdout);
    let first_warnings = first_json["warning_details"]
        .as_array()
        .expect("fresh install must emit warning_details");
    let symlink_warnings: Vec<_> = first_warnings
        .iter()
        .filter(|w| w["code"] == "workspace_member_symlink_skipped")
        .cloned()
        .collect();
    assert_eq!(symlink_warnings.len(), 1, "{first_json:#}");
    assert_eq!(symlink_warnings[0]["path"], "packages/linked-lib");
    assert_eq!(symlink_warnings[0]["target"], ext_str);
    assert!(
        first_json["warnings"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|w| {
                w.as_str()
                    .is_some_and(|s| s.contains("packages/linked-lib"))
            })),
        "fresh install must also include human-readable warning string: {first_json:#}"
    );
    insta::assert_json_snapshot!(
        redact_warnings(&serde_json::Value::Array(symlink_warnings)),
        @r#"
    [
      {
        "code": "workspace_member_symlink_skipped",
        "path": "packages/linked-lib",
        "target": "<EXTERNAL_DIR>",
        "message": "Skipped symlinked workspace member 'packages/linked-lib' (target: '<EXTERNAL_DIR>'); workspace members must be real directories inside the workspace root. Move the package to a real path or use a `link:` dependency."
      }
    ]
    "#
    );

    // 2. Up-to-date fast path STILL emits the structured warning in JSON.
    let second = lpm(&project)
        .args([
            "install",
            "--json",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .unwrap();
    assert_install_succeeded(&second, "up-to-date install with symlinked member");
    let second_json = support::assertions::parse_json_output(&second.stdout);
    assert_eq!(second_json["up_to_date"], true, "{second_json:#}");
    let noop_warnings: Vec<_> = second_json["warning_details"]
        .as_array()
        .expect("up-to-date report must emit warning_details")
        .iter()
        .filter(|w| w["code"] == "workspace_member_symlink_skipped")
        .cloned()
        .collect();
    assert_eq!(noop_warnings.len(), 1, "{second_json:#}");
    assert_eq!(noop_warnings[0]["path"], "packages/linked-lib");
    assert!(
        second_json["warnings"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|w| {
                w.as_str()
                    .is_some_and(|s| s.contains("packages/linked-lib"))
            })),
        "up-to-date report must also include human-readable warning string: {second_json:#}"
    );
    insta::assert_json_snapshot!(
        redact_warnings(&serde_json::Value::Array(noop_warnings)),
        @r#"
    [
      {
        "code": "workspace_member_symlink_skipped",
        "path": "packages/linked-lib",
        "target": "<EXTERNAL_DIR>",
        "message": "Skipped symlinked workspace member 'packages/linked-lib' (target: '<EXTERNAL_DIR>'); workspace members must be real directories inside the workspace root. Move the package to a real path or use a `link:` dependency."
      }
    ]
    "#
    );

    // 3. `lpm doctor --json` surfaces `workspace_member_symlink_skipped`.
    let doctor = lpm(&project).args(["doctor", "--json"]).output().unwrap();
    let doctor_json = support::assertions::parse_json_output(&doctor.stdout);
    let doctor_check = doctor_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["code"] == "workspace_member_symlink_skipped")
        .unwrap_or_else(|| {
            panic!("expected workspace_member_symlink_skipped check: {doctor_json:#}")
        });
    assert_eq!(doctor_check["severity"], "warn");

    // 4. `workspace:*` dependency on the skipped symlinked package names the skipped symlink and target.
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0","private":true,"dependencies":{"@ext/linked-lib":"workspace:*"}}"#,
    );
    let failed = lpm(&project)
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .unwrap();
    assert!(!failed.status.success());
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        stderr.contains("packages/linked-lib")
            && stderr.contains(&ext_str)
            && stderr.contains("link:"),
        "error should name skipped symlink path, target, and suggest link:, got:\n{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn deleted_workspace_member_dangling_symlink_is_cleaned_up_on_reinstall() {
    let project = TempProject::empty(
        r#"{
  "name": "dangling-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{"name":"@ws/lib","version":"1.0.0","private":true}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0","private":true,"dependencies":{"@ws/lib":"workspace:*"}}"#,
    );

    let first = lpm(&project)
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .unwrap();
    assert_install_succeeded(&first, "initial workspace install");
    let link_path = project.path().join("packages/app/node_modules/@ws/lib");
    assert!(
        std::fs::symlink_metadata(&link_path).is_ok(),
        "expected workspace member link"
    );

    // Delete member and remove dependency, then reinstall.
    std::fs::remove_dir_all(project.path().join("packages/lib")).unwrap();
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0","private":true}"#,
    );

    let second = lpm(&project)
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .unwrap();
    assert_install_succeeded(&second, "reinstall after deleting workspace member");
    assert!(
        std::fs::symlink_metadata(&link_path).is_err(),
        "dangling symlink for deleted workspace member must be removed"
    );
}

#[test]
fn non_semver_workspace_member_version_links_cleanly() {
    let project = TempProject::empty(
        r#"{
  "name": "non-semver-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{"name":"@ws/lib","version":"private","private":true}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0","private":true,"dependencies":{"@ws/lib":"workspace:*"}}"#,
    );

    let out = lpm(&project)
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .unwrap();
    assert_install_succeeded(&out, "workspace install with non-semver member version");
    assert!(
        project
            .path()
            .join("packages/app/node_modules/@ws/lib/package.json")
            .is_file()
    );
}

#[cfg(unix)]
#[test]
fn backslash_in_workspace_member_dir_rejected_before_linking_node_modules() {
    let project = TempProject::empty(
        r#"{
  "name": "backslash-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/good/package.json",
        r#"{"name":"@ws/good","version":"1.0.0","private":true}"#,
    );
    let bad_dir = project.path().join("packages").join(r"bad\name");
    std::fs::create_dir_all(&bad_dir).unwrap();
    std::fs::write(
        bad_dir.join("package.json"),
        r#"{"name":"@ws/bad","version":"1.0.0","private":true}"#,
    )
    .unwrap();

    let out = lpm(&project)
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("backslash") && stderr.contains(r"bad\name"),
        "expected backslash error naming offending folder, got:\n{stderr}"
    );
    assert!(
        !project.path().join("packages/good/node_modules").exists(),
        "rejection must happen before linking node_modules"
    );
}

#[tokio::test]
async fn workspace_root_commands_cover_member_dependencies_end_to_end() {
    let mock = MockRegistry::start().await;
    let alpha_tarball = make_tarball("alpha", "1.0.0");
    let beta_tarball = make_tarball("beta", "2.0.0");
    mock.with_package("alpha", "1.0.0", &alpha_tarball).await;
    mock.with_package("beta", "2.0.0", &beta_tarball).await;

    let project = TempProject::empty(
        r#"{
  "name": "root-coverage-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{"name":"@ws/lib","version":"1.0.0","private":true,"dependencies":{"alpha":"^1.0.0"}}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0","private":true,"dependencies":{"@ws/lib":"workspace:*","beta":"^2.0.0"}}"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .unwrap();
    assert_install_succeeded(&install, "workspace install for root coverage");

    // 1. `lpm licenses --json` at root sees both member dependencies.
    let licenses_out = lpm(&project).args(["licenses", "--json"]).output().unwrap();
    assert!(
        licenses_out.status.success(),
        "licenses failed: {}",
        String::from_utf8_lossy(&licenses_out.stderr)
    );
    let licenses_str = String::from_utf8_lossy(&licenses_out.stdout);
    assert!(
        licenses_str.contains("\"alpha\"") && licenses_str.contains("\"beta\""),
        "licenses at workspace root must include member deps:\n{licenses_str}"
    );

    // 2. `lpm sbom` at root sees both member dependencies.
    let sbom_out = lpm(&project).args(["sbom"]).output().unwrap();
    assert!(
        sbom_out.status.success(),
        "sbom failed: {}",
        String::from_utf8_lossy(&sbom_out.stderr)
    );
    let sbom_str = String::from_utf8_lossy(&sbom_out.stdout);
    assert!(
        sbom_str.contains("\"alpha\"") && sbom_str.contains("\"beta\""),
        "sbom at workspace root must include member deps:\n{sbom_str}"
    );

    // 3. `lpm graph --json` and `lpm why alpha --json` at root traverse member deps.
    let graph_out = lpm(&project).args(["graph", "--json"]).output().unwrap();
    assert!(
        graph_out.status.success(),
        "graph failed: {}",
        String::from_utf8_lossy(&graph_out.stderr)
    );
    let graph_str = String::from_utf8_lossy(&graph_out.stdout);
    assert!(
        graph_str.contains("\"alpha\"") && graph_str.contains("\"beta\""),
        "graph at workspace root must include member deps:\n{graph_str}"
    );

    let why_out = lpm(&project)
        .args(["why", "alpha", "--json"])
        .output()
        .unwrap();
    assert!(
        why_out.status.success(),
        "why alpha failed: {}",
        String::from_utf8_lossy(&why_out.stderr)
    );
    let why_str = String::from_utf8_lossy(&why_out.stdout);
    assert!(
        why_str.contains("alpha"),
        "why at workspace root must find member dep alpha:\n{why_str}"
    );

    // 4. `lpm query` at root sees member deps and `--against lpm.lock` reports zero `:added`.
    let query_all = lpm(&project)
        .args(["query", "*", "--json"])
        .output()
        .unwrap();
    assert!(
        query_all.status.success(),
        "query * failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&query_all.stdout),
        String::from_utf8_lossy(&query_all.stderr)
    );
    let query_all_str = String::from_utf8_lossy(&query_all.stdout);
    assert!(
        query_all_str.contains("\"alpha\"") && query_all_str.contains("\"beta\""),
        "query * at workspace root must include member deps:\n{query_all_str}"
    );

    let query_added = lpm(&project)
        .args(["query", ":added", "--against", "lpm.lock", "--json"])
        .output()
        .unwrap();
    assert!(
        query_added.status.success(),
        "query :added --against failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&query_added.stdout),
        String::from_utf8_lossy(&query_added.stderr)
    );
    let query_added_json = support::assertions::parse_json_output(&query_added.stdout);
    assert_eq!(
        query_added_json["count"].as_u64(),
        Some(0),
        "workspace members must not falsely report as :added against identical lpm.lock: {query_added_json:#}"
    );

    // 5. `lpm doctor --json` catches member lockfile drift when a member adds an unlocked dep.
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0","private":true,"dependencies":{"@ws/lib":"workspace:*","beta":"^2.0.0","gamma":"^1.0.0"}}"#,
    );
    let doctor_out = lpm(&project).args(["doctor", "--json"]).output().unwrap();
    let doctor_json = support::assertions::parse_json_output(&doctor_out.stdout);
    let sync_check = doctor_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| {
            c["code"]
                .as_str()
                .is_some_and(|code| code.starts_with("deps_sync_"))
        })
        .expect("expected deps_sync check in doctor output");
    assert_ne!(
        sync_check["severity"], "pass",
        "doctor at workspace root must flag member lockfile drift: {sync_check:#}"
    );
    assert!(
        sync_check["detail"]
            .as_str()
            .is_some_and(|d| d.contains("packages/app")),
        "doctor drift check must name drifted member packages/app: {sync_check:#}"
    );
}

#[cfg(unix)]
#[test]
fn replacing_symlinked_literal_member_with_real_dir_invalidates_up_to_date() {
    use std::os::unix::fs::symlink;

    let external_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        external_dir.path().join("package.json"),
        r#"{"name":"@ws/literal-lib","version":"1.0.0","private":true}"#,
    )
    .unwrap();

    let project = TempProject::empty(
        r#"{
  "name": "literal-symlink-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/app", "packages/literal-lib"]
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0","private":true}"#,
    );
    symlink(
        external_dir.path(),
        project.path().join("packages/literal-lib"),
    )
    .unwrap();

    let first = lpm(&project)
        .args([
            "install",
            "--json",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .unwrap();
    assert_install_succeeded(&first, "initial install with literal symlinked member");

    let second = lpm(&project)
        .args([
            "install",
            "--json",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .unwrap();
    assert_install_succeeded(&second, "up-to-date install with literal symlinked member");
    let second_json = support::assertions::parse_json_output(&second.stdout);
    assert_eq!(second_json["up_to_date"], true, "{second_json:#}");

    // Replace the symlink with a real directory containing a workspace member.
    std::fs::remove_file(project.path().join("packages/literal-lib")).unwrap();
    project.write_file(
        "packages/literal-lib/package.json",
        r#"{"name":"@ws/literal-lib","version":"1.0.0","private":true}"#,
    );

    let third = lpm(&project)
        .args([
            "install",
            "--json",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .unwrap();
    assert_install_succeeded(&third, "install after replacing symlink with real dir");
    let third_json = support::assertions::parse_json_output(&third.stdout);
    assert_ne!(
        third_json["up_to_date"], true,
        "replacing symlinked literal member with real directory must invalidate up-to-date: {third_json:#}"
    );
    assert!(
        third_json["warning_details"]
            .as_array()
            .is_none_or(|arr| arr
                .iter()
                .all(|w| w["code"] != "workspace_member_symlink_skipped")),
        "warning must disappear once symlink is replaced by a real directory: {third_json:#}"
    );
}
