use super::copy::copy_member_source;
#[cfg(unix)]
use super::copy::retarget_internal_node_modules_symlinks;
use super::lockfile_prune::write_pruned_deploy_lockfile_if_possible;
use super::manifest_rewrite::{
    apply_dependency_selection_to_deploy_manifest, apply_dependency_selection_to_manifest_path,
    copy_workspace_dependency_closure, rewrite_workspace_protocol_in_deploy_manifest,
    strip_dev_dependencies_from_deploy_manifest,
};
use super::paths::DeployPlan;
#[cfg(unix)]
use super::paths::canonicalize_or_partial;
use super::*;
use serde_json::json;
use std::collections::HashSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

const TEST_SECURITY_SECRET: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn resolve_deploy_target(
    cwd: &Path,
    output_dir: &Path,
    filters: &[String],
    force: bool,
) -> Result<DeployPlan, LpmError> {
    super::paths::resolve_deploy_target(cwd, output_dir, filters, &[], &[], &[], force)
}

async fn run(
    cwd: &Path,
    output_dir: &Path,
    filters: &[String],
    force: bool,
    dry_run: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    let security_root = tempfile::tempdir().unwrap();
    let lpm_home = security_root.path().join("lpm-home");
    let security_dir = security_root.path().join("security");
    let policy_path = security_root.path().join("security-policy.toml");
    // An install reads the npm configuration before it knows it has nothing
    // to fetch, and this machine's could name a file that isn't there.
    let npmrc = security_root.path().join("empty.npmrc");
    std::fs::write(&npmrc, "").unwrap();
    let _security_env = crate::test_env::ScopedEnv::update([
        ("LPM_HOME", Some(lpm_home.as_os_str().to_owned())),
        ("NPM_CONFIG_USERCONFIG", Some(npmrc.as_os_str().to_owned())),
        (
            "NPM_CONFIG_GLOBALCONFIG",
            Some(npmrc.as_os_str().to_owned()),
        ),
        ("LPM_NPM_ROUTE", Some(OsString::from("direct"))),
        (
            "LPM_SECURITY_DIR",
            Some(security_dir.as_os_str().to_owned()),
        ),
        (
            "LPM_SECURITY_POLICY_PATH",
            Some(policy_path.as_os_str().to_owned()),
        ),
        (
            "LPM_TEST_SECURITY_SECRET_HEX",
            Some(OsString::from(TEST_SECURITY_SECRET)),
        ),
        (
            "LPM_TEST_SECURITY_AUTH_RESULT",
            Some(OsString::from("deny")),
        ),
    ]);
    // No deploy here needs a registry, so none can reach a real one.
    let client = RegistryClient::new()
        .with_base_url("http://127.0.0.1:9")
        .with_npm_registry_url("http://127.0.0.1:9");
    let result = super::run(
        &client,
        cwd,
        output_dir,
        filters,
        &[],
        &[],
        &[],
        force,
        false,
        false,
        dry_run,
        false,
        json_output,
    )
    .await;
    // A metadata write runs on a task of its own, which could outlive the home.
    client.flush_pending_cache_writes().await;
    result
}

/// Helper: build a real on-disk workspace fixture with the given members.
fn write_workspace_fixture(root: &Path, members: &[(&str, &str)]) {
    std::fs::create_dir_all(root).unwrap();
    let workspace_globs: Vec<String> = members.iter().map(|(_, p)| (*p).to_string()).collect();
    let root_pkg = json!({
        "name": "monorepo",
        "private": true,
        "workspaces": workspace_globs,
    });
    std::fs::write(
        root.join("package.json"),
        serde_json::to_string_pretty(&root_pkg).unwrap(),
    )
    .unwrap();
    for (name, path) in members {
        let dir = root.join(path);
        std::fs::create_dir_all(&dir).unwrap();
        let pkg = json!({"name": name, "version": "1.0.0"});
        std::fs::write(
            dir.join("package.json"),
            serde_json::to_string_pretty(&pkg).unwrap(),
        )
        .unwrap();
    }
}

// ── target resolution tests ─────────────────────────────────────────

#[test]
fn resolve_deploy_target_with_filter_matching_one_member_succeeds() {
    let tmp = tempfile::tempdir().unwrap();
    write_workspace_fixture(
        tmp.path(),
        &[("api", "packages/api"), ("web", "packages/web")],
    );

    // Output dir is OUTSIDE the workspace tree
    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("prod-api");

    let plan = resolve_deploy_target(tmp.path(), &output, &["api".to_string()], false).unwrap();

    assert!(plan.member_manifest.ends_with("packages/api/package.json"));
    assert!(plan.member_dir.ends_with("packages/api"));
}

#[test]
fn resolve_deploy_target_with_filter_matching_zero_members_hard_errors() {
    let tmp = tempfile::tempdir().unwrap();
    write_workspace_fixture(tmp.path(), &[("api", "packages/api")]);
    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("out");

    let err = resolve_deploy_target(tmp.path(), &output, &["nonexistent".to_string()], false)
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("matched no workspace members"), "got: {msg}");
}

#[test]
fn resolve_deploy_target_with_filter_matching_multiple_members_hard_errors() {
    let tmp = tempfile::tempdir().unwrap();
    write_workspace_fixture(
        tmp.path(),
        &[
            ("ui-button", "packages/ui-button"),
            ("ui-card", "packages/ui-card"),
        ],
    );
    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("out");

    let err = resolve_deploy_target(tmp.path(), &output, &["ui-*".to_string()], false).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("matched 2 workspace members") && msg.contains("exactly one"),
        "got: {msg}"
    );
}

#[test]
fn resolve_deploy_target_in_non_workspace_hard_errors() {
    // Standalone project (no workspace) — install_targets surfaces this
    // as "--filter requires a workspace"
    let tmp = tempfile::tempdir().unwrap();
    let pkg = json!({"name": "solo"});
    std::fs::write(
        tmp.path().join("package.json"),
        serde_json::to_string_pretty(&pkg).unwrap(),
    )
    .unwrap();
    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("out");

    let err = resolve_deploy_target(tmp.path(), &output, &["foo".to_string()], false).unwrap_err();
    assert!(err.to_string().contains("workspace"));
}

#[test]
fn resolve_deploy_target_to_existing_non_empty_output_without_force_hard_errors() {
    let tmp = tempfile::tempdir().unwrap();
    write_workspace_fixture(tmp.path(), &[("api", "packages/api")]);

    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("prod-api");
    std::fs::create_dir_all(&output).unwrap();
    // Make it non-empty
    std::fs::write(output.join("stale-file"), "leftover").unwrap();

    let err = resolve_deploy_target(tmp.path(), &output, &["api".to_string()], false).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("not empty"));
    assert!(msg.contains("--force"));
}

#[test]
fn resolve_deploy_target_to_existing_non_empty_output_with_force_succeeds() {
    let tmp = tempfile::tempdir().unwrap();
    write_workspace_fixture(tmp.path(), &[("api", "packages/api")]);

    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("prod-api");
    std::fs::create_dir_all(&output).unwrap();
    std::fs::write(output.join("stale-file"), "leftover").unwrap();

    // --force allows the non-empty output dir
    let plan = resolve_deploy_target(tmp.path(), &output, &["api".to_string()], true).unwrap();
    assert!(plan.member_dir.ends_with("packages/api"));
}

#[test]
fn resolve_deploy_target_to_empty_existing_output_succeeds() {
    let tmp = tempfile::tempdir().unwrap();
    write_workspace_fixture(tmp.path(), &[("api", "packages/api")]);

    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("prod-api");
    std::fs::create_dir_all(&output).unwrap();
    // Empty dir is fine without --force

    let plan = resolve_deploy_target(tmp.path(), &output, &["api".to_string()], false).unwrap();
    assert!(plan.member_dir.ends_with("packages/api"));
}

#[test]
fn resolve_deploy_target_to_nonexistent_output_succeeds() {
    let tmp = tempfile::tempdir().unwrap();
    write_workspace_fixture(tmp.path(), &[("api", "packages/api")]);

    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("does-not-exist-yet");
    // Output dir does not exist — that's the typical fresh deploy case

    let plan = resolve_deploy_target(tmp.path(), &output, &["api".to_string()], false).unwrap();
    assert!(plan.member_dir.ends_with("packages/api"));
}

#[test]
fn resolve_deploy_target_with_output_inside_workspace_hard_errors_self_loop() {
    let tmp = tempfile::tempdir().unwrap();
    write_workspace_fixture(tmp.path(), &[("api", "packages/api")]);

    // Output is INSIDE the workspace tree — must be rejected as a self-loop
    let output = tmp.path().join("deploy-output");

    let err = resolve_deploy_target(tmp.path(), &output, &["api".to_string()], false).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("inside the workspace") && msg.contains("self-deploy"),
        "got: {msg}"
    );
}

#[test]
fn resolve_deploy_target_with_output_inside_workspace_member_dir_also_errors() {
    // Even if the output is nested deep inside a member dir, it must
    // still be flagged as inside the workspace.
    let tmp = tempfile::tempdir().unwrap();
    write_workspace_fixture(tmp.path(), &[("api", "packages/api")]);

    let output = tmp.path().join("packages").join("api").join("dist-deploy");

    let err = resolve_deploy_target(tmp.path(), &output, &["api".to_string()], false).unwrap_err();
    assert!(err.to_string().contains("inside the workspace"));
}

/// macOS names the data volume's directories through firmlinks too
/// (`/System/Volumes/Data/private/var/…` for `/private/var/…`), a spelling
/// `canonicalize` keeps apart from the other; `--force` then cleared the
/// workspace.
#[cfg(target_os = "macos")]
#[test]
fn an_output_naming_the_workspace_another_way_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("ws");
    write_workspace_fixture(&workspace, &[("api", "packages/api")]);
    let firmlinked = |path: &Path| {
        Path::new("/System/Volumes/Data")
            .join(path.canonicalize().unwrap().strip_prefix("/").unwrap())
    };
    if !lpm_workspace::is_same_directory(&firmlinked(&workspace), &workspace) {
        return;
    }

    for (output, refusal) in [
        (firmlinked(tmp.path()), "overlaps the workspace"),
        (firmlinked(&workspace), "inside the workspace"),
        (firmlinked(&workspace).join("dist"), "inside the workspace"),
        // The data volume's root, which no canonical ancestor names.
        (
            Path::new("/System/Volumes/Data").to_path_buf(),
            "overlaps the workspace",
        ),
    ] {
        let error = resolve_deploy_target(&workspace, &output, &["api".to_string()], true)
            .unwrap_err()
            .to_string();
        assert!(error.contains(refusal), "{}: {error}", output.display());
    }
}

#[cfg(unix)]
#[test]
fn a_force_deploy_never_clears_a_mount_point() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("ws");
    write_workspace_fixture(&workspace, &[("api", "packages/api")]);
    // A file system of its own on every Unix.
    let mounted = Path::new("/dev");

    let error = resolve_deploy_target(&workspace, mounted, &["api".to_string()], true)
        .unwrap_err()
        .to_string();
    assert!(error.contains("is a mount point"), "{error}");
    let error = resolve_deploy_target(&workspace, mounted, &["api".to_string()], false)
        .unwrap_err()
        .to_string();
    assert!(error.contains("is not empty"), "{error}");
}

/// The mounts as the system lists them.
fn mounts() -> super::paths::Mounts {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        super::paths::Mounts::read().unwrap()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        super::paths::Mounts::read()
    }
}

/// Another user who can rename, remove or replace an entry on the output's
/// path could redirect what the deploy writes there by name.
#[cfg(unix)]
#[test]
fn an_output_other_users_could_redirect_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = tempfile::tempdir().unwrap();
    let shared = tmp.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
    for output in ["shared/out", "shared/nested/out", "shared"] {
        let error =
            super::paths::validate_output_dir(
                tmp.path(),
                Path::new(output),
                false,
                || Ok(mounts()),
            )
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("other users can change"),
            "{output}: {error}"
        );
    }
}

/// Only an entry's owner can move it out of a sticky directory, as `/tmp`.
#[cfg(unix)]
#[test]
fn an_output_in_a_sticky_directory_anyone_can_write_is_accepted() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = tempfile::tempdir().unwrap();
    let shared = tmp.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777)).unwrap();
    super::paths::validate_output_dir(tmp.path(), Path::new("shared/out"), false, || Ok(mounts()))
        .unwrap();
}

#[test]
fn the_deploy_creates_its_output_and_its_missing_parents() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("nested/out");

    let output = super::paths::Output::prepare(&path).unwrap();

    assert!(path.is_dir());
    output.verify().unwrap();
    super::paths::Output::prepare(&path).unwrap();
}

#[test]
fn the_deploy_stops_when_its_output_is_replaced_between_steps() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("out");
    let output = super::paths::Output::prepare(&path).unwrap();

    std::fs::rename(&path, tmp.path().join("moved")).unwrap();
    std::fs::create_dir(&path).unwrap();

    let error = output.verify().unwrap_err().to_string();
    assert!(error.contains("changed while the deploy ran"), "{error}");
}

/// An overlap a mount makes is seen only in the system's list of mounts.
#[test]
fn a_deploy_stops_where_the_mounts_can_t_be_read() {
    let tmp = tempfile::tempdir().unwrap();
    let error = super::paths::validate_output_dir(tmp.path(), Path::new("out"), false, || {
        Err(std::io::Error::other("no mount table"))
    })
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("can't read the system's mounts") && error.contains("no mount table"),
        "{error}"
    );
}

/// A deploy writes a directory, so an output that is a file is refused,
/// and `--force` leaves the file as it was.
#[test]
fn an_output_that_is_a_file_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("ws");
    write_workspace_fixture(&workspace, &[("api", "packages/api")]);
    let file = tmp.path().join("notes.txt");
    std::fs::write(&file, "kept").unwrap();
    for force in [false, true] {
        let error = resolve_deploy_target(&workspace, &file, &["api".to_string()], force)
            .unwrap_err()
            .to_string();
        assert!(error.contains("is not a directory"), "{error}");
    }
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "kept");
}

/// Git runs a git directory's hooks and reads its config, so a deploy
/// writes into none: a repository's `.git` under any name git reads as one,
/// a bare repository, or a directory a `.git` file points at.
#[test]
fn an_output_in_a_git_directory_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("ws");
    write_workspace_fixture(&workspace, &[("api", "packages/api")]);
    let git_directory = |directory: &Path| {
        for name in ["objects", "refs/heads", "hooks"] {
            std::fs::create_dir_all(directory.join(name)).unwrap();
        }
        std::fs::write(directory.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    };
    git_directory(&tmp.path().join("victim/.git"));
    git_directory(&tmp.path().join("bare.git"));
    git_directory(&tmp.path().join("separate"));
    for output in [
        "victim/.git",
        "victim/.git/hooks",
        "victim/.git/hooks/new",
        "victim/.GIT/hooks",
        "victim/git~1/hooks",
        "elsewhere/.git",
        "bare.git/hooks",
        "separate/hooks",
    ] {
        for force in [false, true] {
            let error = resolve_deploy_target(
                &workspace,
                &tmp.path().join(output),
                &["api".to_string()],
                force,
            )
            .unwrap_err()
            .to_string();
            assert!(
                error.contains("is in the git directory"),
                "{output}: {error}"
            );
        }
    }
    resolve_deploy_target(
        &workspace,
        &tmp.path().join("victim/out"),
        &["api".to_string()],
        false,
    )
    .unwrap();
}

#[cfg(unix)]
#[test]
fn the_mount_table_names_the_mount_points_below_a_directory() {
    assert!(super::paths::mount_point_within(Path::new("/"), &mounts()).is_some());
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(
        super::paths::mount_point_within(tmp.path(), &mounts()),
        None
    );
}

/// Mounts are told by their paths alone, so one that can't answer, such as
/// a network share whose server is gone, can't stall the check.
#[cfg(unix)]
#[test]
fn a_mount_below_the_output_is_told_by_its_path_alone() {
    let mounts = [
        PathBuf::from("/"),
        PathBuf::from("/nonexistent/stalled-share"),
        PathBuf::from("/nonexistent/out/vol"),
    ];
    let within = |spellings: &[&str]| {
        let spellings: Vec<PathBuf> = spellings.iter().map(PathBuf::from).collect();
        super::paths::mounts_within(&mounts, &spellings)
    };
    assert_eq!(
        within(&["/nonexistent/out"]),
        Some(PathBuf::from("/nonexistent/out/vol"))
    );
    assert_eq!(within(&["/nonexistent/outside"]), None);
    assert_eq!(within(&["/nonexistent/ou"]), None);
}

/// A bind mount shows a directory under a path no ancestor walk reaches,
/// as toolbox's `/run/host` shows the host's.
#[cfg(target_os = "linux")]
#[test]
fn a_directory_a_bind_mount_shows_is_inside_what_holds_its_files() {
    let table = lpm_common::mounts::parse_mount_table(
        b"22 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
          30 22 8:2 /u /home/u rw - ext4 /dev/sda2 rw\n\
          40 22 8:1 / /run/host rw - ext4 /dev/sda1 rw\n\
          41 40 8:2 / /run/host/home rw - ext4 /dev/sda2 rw\n",
    )
    .unwrap();
    let located = |inner: &str, outer: &str| {
        super::paths::located_within(&table, Path::new(inner), Path::new(outer))
    };
    assert!(located("/home/u", "/run/host/home"));
    assert!(located("/home/u/ws", "/run/host"));
    assert!(!located("/home/u", "/run/host/home/v"));
    assert!(!located("/home/u", "/tmp/out"));
}

/// The removal searches the output's parent and never lists it, as
/// `remove_dir_all` doesn't: a shared deploy root this user may write and
/// search, but not read, holds an output `--force` clears.
#[cfg(unix)]
#[test]
fn an_output_in_a_directory_this_user_can_t_list_is_removed() {
    use std::os::unix::fs::PermissionsExt as _;
    if lpm_common::current_uid() == 0 {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let parent = tmp.path().join("deploys");
    let out = parent.join("api");
    std::fs::create_dir_all(out.join("sub")).unwrap();
    std::fs::write(out.join("old.txt"), "x").unwrap();
    std::fs::write(out.join("sub/old.txt"), "x").unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o300)).unwrap();

    let removed = super::paths::remove_output(&out);

    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
    removed.unwrap();
    assert!(!out.exists());
}

/// NFS mounts are placed by the server directory their source names: a
/// view of the home's parent mounted with other options, so on another
/// device, or under another name, holds the home, and another export of the
/// same server doesn't.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn directories_on_nfs_are_placed_by_the_server_directory_their_source_names() {
    let table = lpm_common::mounts::parse_mount_table(
        b"22 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
          50 22 0:52 / /home/u rw - nfs4 fs1:/export/home/u rw,vers=4.2,addr=10.0.0.5\n\
          51 22 0:53 / /net/fs1 rw - nfs4 fs1:/ rw,vers=4.2,soft,addr=10.0.0.5\n\
          52 22 0:52 / /proj/app rw - nfs4 fs1:/export/proj/app rw,vers=4.2,addr=10.0.0.5\n\
          53 22 0:52 / /m/home-u rw - nfs4 fs1:/export/home/u rw,vers=4.2,addr=10.0.0.5\n\
          54 22 0:52 / /m/view rw - nfs4 fs1:/export rw,vers=4.2,addr=10.0.0.5\n",
    )
    .unwrap();
    let located = |inner: &str, outer: &str| {
        super::paths::located_within(&table, Path::new(inner), Path::new(outer))
    };
    assert!(located("/home/u", "/net/fs1/export/home"));
    assert!(located("/m/home-u", "/m/view/home"));
    assert!(!located("/home/u/deploy/out", "/proj/app"));
    assert!(!located("/home/u", "/net/fs1/export/proj"));
}

/// macOS lists an NFS mount's source as `getfsstat`'s `f_mntfromname`.
#[cfg(target_os = "macos")]
#[test]
fn a_macos_nfs_volume_is_placed_by_its_source() {
    let volume =
        super::paths::nfs_volume(PathBuf::from("/net/fs1/export"), b"fs1:/export", "nfs").unwrap();
    assert_eq!(
        volume.shows,
        Some(("nfs fs1 ".to_string(), PathBuf::from("/export")))
    );
    assert!(
        super::paths::nfs_volume(PathBuf::from("/Volumes/x"), b"/dev/disk4s1", "apfs").is_none()
    );
}

#[test]
fn a_view_of_a_directory_under_its_own_names_holds_it() {
    let same = |shown: &Path, inner: &Path| {
        shown == Path::new("/net/fs1/export/home/u") && inner == Path::new("/home/u")
    };
    let shows = |inner: &str, outer: &str| {
        super::paths::shows_by_identity(Path::new(inner), Path::new(outer), same)
    };
    assert!(shows("/home/u", "/net/fs1/export/home"));
    assert!(shows("/home/u", "/net/fs1/export"));
    assert!(!shows("/home/u", "/net/fs2"));
    assert!(!shows("/home/v", "/net/fs1/export/home"));
}

/// A Windows path's drive and root come before its names; joined onto
/// another path, they would name the path itself again.
#[cfg(windows)]
#[test]
fn a_view_is_told_by_the_names_that_end_a_path_not_its_drive() {
    let same = |shown: &Path, inner: &Path| shown == inner;
    assert!(!super::paths::shows_by_identity(
        Path::new(r"C:\ws\proj"),
        Path::new(r"C:\out"),
        same
    ));
    assert!(super::paths::shows_by_identity(
        Path::new(r"C:\ws\proj"),
        Path::new(r"C:\ws"),
        |shown: &Path, inner: &Path| shown == Path::new(r"C:\ws\proj") && inner == shown
    ));
}

/// A link in the output that leads to a directory is removed, not entered,
/// so the directory isn't in the output.
#[cfg(unix)]
#[test]
fn a_link_in_the_output_to_a_directory_doesn_t_put_it_there() {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    std::fs::create_dir_all(root.join("home/u")).unwrap();
    std::fs::create_dir(root.join("out")).unwrap();
    std::os::unix::fs::symlink(root.join("home/u"), root.join("out/u")).unwrap();
    assert!(!super::paths::shows_by_identity(
        &root.join("home/u"),
        &root.join("out"),
        super::paths::is_same_directory_reached_directly
    ));
    std::fs::create_dir_all(root.join("view/u")).unwrap();
    assert!(super::paths::is_same_directory_reached_directly(
        &root.join("view/u"),
        &root.join("view/u")
    ));
}

/// The removal would stop at a mount point below the output with part of
/// the output deleted, so `--force` refuses the output before it removes
/// anything.
#[cfg(target_os = "macos")]
#[test]
fn a_force_deploy_never_clears_a_directory_holding_a_mount_point() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("ws");
    write_workspace_fixture(&workspace, &[("api", "packages/api")]);
    let out = tmp.path().join("out");
    let volume = out.join("vol");
    std::fs::create_dir_all(&volume).unwrap();
    std::fs::write(out.join("old.txt"), "x").unwrap();
    let image = tmp.path().join("volume.dmg");
    let _attached = lpm_common::test_disk_image::AttachedImage::new(
        &image,
        &volume,
        &["-size", "2m", "-fs", "HFS+", "-volname", "lpm-deploy-held"],
        &[],
    );
    std::fs::write(volume.join("precious.txt"), "kept").unwrap();

    // The output as `/` names it, and as the data volume's mount point
    // does, where `getfsstat` lists the image's mount from `/`.
    let canonical = std::fs::canonicalize(&out).unwrap();
    let data_volume = Path::new("/System/Volumes/Data").join(canonical.strip_prefix("/").unwrap());
    for output in [out, data_volume] {
        let error = resolve_deploy_target(&workspace, &output, &["api".to_string()], true)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("holds the mount point"),
            "{output:?}: {error}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(volume.join("precious.txt")).unwrap(),
        "kept"
    );
}

#[cfg(unix)]
#[test]
fn removing_an_output_removes_links_not_what_they_lead_to() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(out.join("a/b/c")).unwrap();
    std::fs::write(out.join("a/b/c/d.txt"), "x").unwrap();
    std::fs::write(out.join("top.txt"), "x").unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("kept.txt"), "kept").unwrap();
    std::os::unix::fs::symlink(&outside, out.join("a/link")).unwrap();

    super::paths::remove_output(&out).unwrap();

    assert!(!out.exists());
    assert_eq!(
        std::fs::read_to_string(outside.join("kept.txt")).unwrap(),
        "kept"
    );
}

/// Linux before 5.8 has `statx` say nothing of a mount's root; then the
/// mounts the two descriptors are on tell, and nothing telling refuses.
#[test]
fn a_mount_the_kernel_doesn_t_report_is_told_by_mount_ids() {
    use super::paths::mount_answer;
    let ids = |parent: u64, directory: u64| move || Ok((parent, directory));
    assert!(mount_answer(Some(true), ids(1, 1)).unwrap());
    assert!(!mount_answer(Some(false), ids(1, 2)).unwrap());
    assert!(mount_answer(None, ids(1, 2)).unwrap());
    assert!(!mount_answer(None, ids(3, 3)).unwrap());
    assert!(mount_answer(None, || Err(std::io::Error::other("no fdinfo"))).is_err());
    assert_eq!(
        super::paths::parse_mount_id(b"pos:\t0\nflags:\t02100000\nmnt_id:\t42\nino:\t7\n"),
        Some(42)
    );
    assert_eq!(super::paths::parse_mount_id(b"pos:\t0\n"), None);
}

#[cfg(target_os = "linux")]
#[test]
fn a_directory_and_its_parent_on_one_mount_share_its_id() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join("child")).unwrap();
    let parent = std::fs::File::open(tmp.path()).unwrap();
    let child = std::fs::File::open(tmp.path().join("child")).unwrap();
    assert_eq!(
        super::paths::mount_id(&parent).unwrap(),
        super::paths::mount_id(&child).unwrap()
    );
}

/// A volume mounted below the output after the guard looked stops the
/// removal at its mount point, leaving the volume's files.
#[cfg(target_os = "macos")]
#[test]
fn removing_an_output_never_enters_a_volume_mounted_in_it() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    let volume = out.join("deep/vol");
    std::fs::create_dir_all(&volume).unwrap();
    let image = tmp.path().join("volume.dmg");
    let _attached = lpm_common::test_disk_image::AttachedImage::new(
        &image,
        &volume,
        &[
            "-size",
            "2m",
            "-fs",
            "HFS+",
            "-volname",
            "lpm-deploy-removal",
        ],
        &[],
    );
    std::fs::write(volume.join("precious.txt"), "kept").unwrap();

    let error = super::paths::remove_output(&out).unwrap_err().to_string();

    assert!(error.contains("another volume"), "{error}");
    assert_eq!(
        std::fs::read_to_string(volume.join("precious.txt")).unwrap(),
        "kept"
    );
}

/// The data volume's mount point, and with it the home directory, is below
/// `/System/Volumes`, which is no ancestor of the home directory's path.
#[cfg(target_os = "macos")]
#[test]
fn an_output_holding_the_data_volume_s_mount_point_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("ws");
    write_workspace_fixture(&workspace, &[("api", "packages/api")]);
    for output in ["/System/Volumes", "/System"] {
        let error =
            resolve_deploy_target(&workspace, Path::new(output), &["api".to_string()], true)
                .unwrap_err()
                .to_string();
        assert!(
            [
                "overlaps the workspace",
                "holds the home directory",
                "overlaps the LPM home"
            ]
            .iter()
            .any(|reason| error.contains(reason)),
            "{output}: {error}"
        );
    }
}

#[test]
fn a_mount_point_is_told_from_a_directory_and_a_link_to_one() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(!super::paths::is_mount_point(tmp.path(), &mounts()));
    #[cfg(unix)]
    {
        for mounted in ["/", "/dev"] {
            assert!(
                super::paths::is_mount_point(Path::new(mounted), &mounts()),
                "{mounted}"
            );
        }
        let link = tmp.path().join("dev");
        std::os::unix::fs::symlink("/dev", &link).unwrap();
        assert!(!super::paths::is_mount_point(&link, &mounts()));
    }
    #[cfg(windows)]
    {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        assert!(super::paths::is_mount_point(
            Path::new(&format!("{drive}\\")),
            &mounts()
        ));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn the_mount_table_lists_the_mount_points_by_path() {
    for mounted in ["/", "/proc"] {
        assert!(
            super::paths::listed_in_mount_table(Path::new(mounted), &mounts()),
            "{mounted}"
        );
    }
    assert!(!super::paths::listed_in_mount_table(
        tempfile::tempdir().unwrap().path(),
        &mounts()
    ));
}

// ── regression (High): self-loop guard bypass ────

#[cfg(unix)]
#[test]
fn canonicalize_or_partial_resolves_symlink_through_nonexistent_tail() {
    // Regression guard:
    // canonicalize_or_partial is the load-bearing helper that fixes the
    // self-loop guard bypass. When the path itself does not exist, it
    // walks up to the deepest existing ancestor, canonicalizes that
    // (which follows symlinks), then re-appends the missing tail.
    //
    // This unit test pins the helper's contract: a symlinked-prefix
    // path with a missing tail must produce the symlink-resolved form.
    let tmp = tempfile::tempdir().unwrap();
    let real_dir = tmp.path().join("real");
    std::fs::create_dir_all(&real_dir).unwrap();
    let real_canonical = std::fs::canonicalize(&real_dir).unwrap();

    let alias = tmp.path().join("alias");
    std::os::unix::fs::symlink(&real_dir, &alias).unwrap();

    // The path itself does not exist; the parent (the symlink) does.
    let with_missing_tail = alias.join("nested").join("does-not-exist");
    let resolved = canonicalize_or_partial(&with_missing_tail);
    let expected = real_canonical.join("nested").join("does-not-exist");
    assert_eq!(
        resolved, expected,
        "canonicalize_or_partial must follow symlinks at the deepest existing ancestor and \
         re-append the missing tail in original order"
    );

    // Sanity: the bare alias resolves to the real canonical form.
    assert_eq!(canonicalize_or_partial(&alias), real_canonical);

    // Sanity: a fully existing canonical path is returned canonically.
    assert_eq!(canonicalize_or_partial(&real_dir), real_canonical);
}

#[cfg(unix)]
#[test]
fn resolve_deploy_target_via_symlinked_alias_to_workspace_is_caught_as_self_loop() {
    // Regression guard:
    // The pre-fix self-loop guard compared a canonicalized workspace
    // root against a LEXICALLY-normalized output path. When the user
    // passed an output path that lexically appeared OUTSIDE the
    // workspace but actually resolved INSIDE it via a symlink (the
    // macOS `/tmp → /private/tmp` case is the canonical example), the
    // prefix comparison silently missed the relationship and the
    // deploy proceeded straight into self-recursion territory.
    //
    // Reproduction: create a real workspace, create a sibling symlink
    // pointing at it, then pass the canonical workspace as `cwd` and
    // the SYMLINKED alias as the output prefix. Pre-fix:
    //   workspace_canonical = real_root             (canonicalized)
    //   output_lexical      = alias_root/dist       (NOT canonicalized)
    //   alias_root/dist .starts_with(real_root)     → false → bypass
    // Post-fix:
    //   canonicalize_or_partial(alias_root/dist)    → real_root/dist
    //   real_root/dist .starts_with(real_root)      → true → guard fires
    let tmp = tempfile::tempdir().unwrap();
    let real_root = tmp.path().join("real-workspace");
    write_workspace_fixture(&real_root, &[("api", "packages/api")]);

    // Create a symlink alias pointing at the real workspace root.
    let alias_root = tmp.path().join("alias-workspace");
    std::os::unix::fs::symlink(&real_root, &alias_root).unwrap();

    // Sanity: the alias resolves to the real workspace.
    assert_eq!(
        std::fs::canonicalize(&alias_root).unwrap(),
        std::fs::canonicalize(&real_root).unwrap(),
        "test setup: alias must resolve to real workspace",
    );

    // Output is supplied via the alias prefix. Lexically it does NOT
    // start with `real_root` — that's exactly what the old code missed.
    let output_via_alias = alias_root.join("dist-deploy");

    let err = resolve_deploy_target(&real_root, &output_via_alias, &["api".to_string()], false)
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("inside the workspace") && msg.contains("self-deploy"),
        "symlink-aliased output that resolves into the workspace must be caught as a self-deploy loop. got: {msg}"
    );
}

#[cfg(unix)]
#[test]
fn resolve_deploy_target_canonical_output_inside_symlinked_workspace_is_also_caught() {
    // Mirror image of the previous test: this time the WORKSPACE is
    // accessed via a symlink and the output is supplied as the
    // canonical real path. Without canonicalize_or_partial on BOTH
    // sides, the comparison would still be asymmetric and miss the
    // relationship. With the fix, both sides resolve to the real
    // workspace and the guard fires.
    let tmp = tempfile::tempdir().unwrap();
    let real_root = tmp.path().join("real-workspace");
    write_workspace_fixture(&real_root, &[("api", "packages/api")]);

    let alias_root = tmp.path().join("alias-workspace");
    std::os::unix::fs::symlink(&real_root, &alias_root).unwrap();

    // cwd via the alias, output via the real canonical path.
    let output_via_real = real_root.join("dist-deploy");

    let err = resolve_deploy_target(&alias_root, &output_via_real, &["api".to_string()], false)
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("inside the workspace") && msg.contains("self-deploy"),
        "canonical output inside a symlink-accessed workspace must also be caught. got: {msg}"
    );
}

// ── dry-run tests ───────────────────────────────────────────────────

#[tokio::test]
async fn run_dry_run_succeeds_after_target_resolution() {
    let tmp = tempfile::tempdir().unwrap();
    write_workspace_fixture(tmp.path(), &[("api", "packages/api")]);

    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("prod-api");

    let result = run(
        tmp.path(),
        &output,
        &["api".to_string()],
        false,
        true, // dry_run
        true, // json_output
    )
    .await;

    assert!(result.is_ok(), "dry-run should succeed: {result:?}");
    // Output dir was NOT created (dry-run is read-only)
    assert!(
        !output.exists(),
        "dry-run must not create the output directory"
    );
}

#[tokio::test]
async fn run_dry_run_propagates_target_resolution_errors() {
    // Even in dry-run mode, target resolution errors should surface.
    let tmp = tempfile::tempdir().unwrap();
    write_workspace_fixture(tmp.path(), &[("api", "packages/api")]);

    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("prod-api");

    let result = run(
        tmp.path(),
        &output,
        &["nonexistent".to_string()],
        false,
        true,
        true,
    )
    .await;

    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("matched no"));
}

// ── end-to-end (no-deps fixture) ────────────────────────────────────
//
// The install pipeline at the deploy output dir runs for real. We test
// it against fixtures that have empty `dependencies` so the resolver
// hits the no-deps short-circuit and returns success without any
// network calls. The fix to the empty-deps early return makes this
// path emit a clean JSON success object.

#[tokio::test]
async fn run_full_pipeline_with_empty_deps_member_succeeds_human_mode() {
    // Member has no dependencies → install pipeline short-circuits.
    // Deploy should produce a successful end-to-end run.
    let tmp = tempfile::tempdir().unwrap();
    write_workspace_fixture(tmp.path(), &[("api", "packages/api")]);
    // Add a source file so the copy has something to do
    let api_src = tmp.path().join("packages").join("api").join("src");
    std::fs::create_dir_all(&api_src).unwrap();
    std::fs::write(api_src.join("index.js"), "module.exports = {}").unwrap();

    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("prod-api");

    let result = run(
        tmp.path(),
        &output,
        &["api".to_string()],
        false,
        false,
        false, // human output mode
    )
    .await;

    assert!(result.is_ok(), "deploy should succeed: {result:?}");

    // The copy actually happened
    assert!(output.join("package.json").exists());
    assert!(output.join("src").join("index.js").exists());
}

#[tokio::test]
async fn run_full_pipeline_with_empty_deps_member_succeeds_json_mode() {
    let tmp = tempfile::tempdir().unwrap();
    write_workspace_fixture(tmp.path(), &[("api", "packages/api")]);
    let api_src = tmp.path().join("packages").join("api").join("src");
    std::fs::create_dir_all(&api_src).unwrap();
    std::fs::write(api_src.join("index.js"), "module.exports = {}").unwrap();

    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("prod-api");

    let result = run(
        tmp.path(),
        &output,
        &["api".to_string()],
        false,
        false,
        true, // json output
    )
    .await;

    assert!(result.is_ok());
    // The deploy command emits its summary JSON to stdout. We can't
    // easily capture stdout in a unit test, but we can verify the
    // filesystem state matches what JSON mode would describe.
    assert!(output.join("package.json").exists());
    let pkg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(output.join("package.json")).unwrap())
            .unwrap();
    assert_eq!(pkg["name"], "api");
}

#[tokio::test]
async fn run_full_pipeline_workspace_protocol_dep_is_localized_in_output() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace_root = build_workspace_with_only_workspace_deps(tmp.path());

    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("prod-api");

    let result = run(
        &workspace_root,
        &output,
        &["@scope/api".to_string()],
        false,
        false,
        true,
    )
    .await;

    assert!(result.is_ok(), "deploy should succeed: {result:?}");
    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(output.join("package.json")).unwrap())
            .unwrap();
    let local = after["dependencies"]["@scope/auth"]
        .as_str()
        .unwrap()
        .strip_prefix("file:")
        .expect("deployment retains a local dependency");
    assert!(output.join(local).join("package.json").is_file());

    // CRITICAL: source workspace manifest is unchanged (still has workspace:*)
    let source: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(workspace_root.join("packages/api/package.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        source["dependencies"]["@scope/auth"], "workspace:*",
        "source workspace manifest must NOT be modified by deploy"
    );
}

#[tokio::test]
async fn run_dry_run_with_json_emits_dry_run_marker() {
    let tmp = tempfile::tempdir().unwrap();
    write_workspace_fixture(tmp.path(), &[("api", "packages/api")]);

    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("prod-api");

    let result = run(
        tmp.path(),
        &output,
        &["api".to_string()],
        false,
        true, // dry_run
        true, // json
    )
    .await;
    assert!(result.is_ok());

    // Output dir was NOT created (dry-run is fully read-only)
    assert!(!output.exists(), "dry-run must not create the output dir");
}

#[tokio::test]
async fn run_force_flag_allows_overwrite_of_non_empty_output() {
    let tmp = tempfile::tempdir().unwrap();
    write_workspace_fixture(tmp.path(), &[("api", "packages/api")]);

    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("prod-api");
    std::fs::create_dir_all(&output).unwrap();
    std::fs::write(output.join("stale-file"), "leftover").unwrap();

    // Without --force this would error
    let result = run(
        tmp.path(),
        &output,
        &["api".to_string()],
        true, // force
        false,
        false,
    )
    .await;
    assert!(
        result.is_ok(),
        "force should allow non-empty output: {result:?}"
    );
    assert!(output.join("package.json").exists());
}

#[tokio::test]
async fn run_force_actually_cleans_stale_files_from_output_dir() {
    // Regression guard:
    // Pre-fix, `--force` only suppressed the "output dir not empty"
    // error in validate_output_dir. The install pipeline then ran
    // in-place over whatever was already in the dir, leaving stale
    // files from a previous deploy (orphaned source files, old
    // lockfiles, leftover node_modules) in the output. That violates
    // the "deploy output is a clean snapshot" invariant and can mask
    // real bugs (e.g., "I deleted this file from the source but it's
    // still in my Docker image because the previous deploy left it
    // there").
    //
    // The fix removes the dir tree and recreates an empty dir before
    // any copy step. This test plants stale files at multiple depths
    // and asserts every one is gone after the deploy completes.
    let tmp = tempfile::tempdir().unwrap();
    write_workspace_fixture(tmp.path(), &[("api", "packages/api")]);
    let api_src = tmp.path().join("packages").join("api").join("src");
    std::fs::create_dir_all(&api_src).unwrap();
    std::fs::write(api_src.join("index.js"), "module.exports = {}").unwrap();

    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("prod-api");
    std::fs::create_dir_all(&output).unwrap();

    // Plant stale files / dirs at root and at depth.
    std::fs::write(output.join("STALE.txt"), "from a previous deploy").unwrap();
    std::fs::write(
        output.join("legacy-config.json"),
        r#"{"removed":"feature"}"#,
    )
    .unwrap();
    std::fs::create_dir_all(output.join("legacy-subdir").join("inner")).unwrap();
    std::fs::write(
        output
            .join("legacy-subdir")
            .join("inner")
            .join("orphan.txt"),
        "orphan",
    )
    .unwrap();
    // Plant a stale node_modules to simulate a previous install.
    std::fs::create_dir_all(output.join("node_modules").join("react")).unwrap();
    std::fs::write(
        output.join("node_modules").join("react").join("index.js"),
        "// stale react from previous deploy",
    )
    .unwrap();

    let result = run(
        tmp.path(),
        &output,
        &["api".to_string()],
        true, // force
        false,
        false,
    )
    .await;
    assert!(
        result.is_ok(),
        "deploy with --force should succeed: {result:?}"
    );

    // Positive: the fresh deploy artifacts are present.
    assert!(
        output.join("package.json").exists(),
        "fresh package.json must be copied"
    );
    assert!(
        output.join("src").join("index.js").exists(),
        "fresh src files must be copied"
    );

    // CRITICAL: every stale entry from before the deploy is GONE.
    assert!(
        !output.join("STALE.txt").exists(),
        "--force must clean stale root files"
    );
    assert!(
        !output.join("legacy-config.json").exists(),
        "--force must clean stale root files"
    );
    assert!(
        !output.join("legacy-subdir").exists(),
        "--force must clean stale subdirs"
    );
    // node_modules is recreated by the install pipeline (the empty-deps
    // member short-circuits, so it may or may not exist post-install).
    // The load-bearing assertion is that the STALE react file from
    // before the deploy is gone, NOT that node_modules itself is empty.
    assert!(
        !output
            .join("node_modules")
            .join("react")
            .join("index.js")
            .exists(),
        "--force must clean stale node_modules contents"
    );
}

#[tokio::test]
async fn run_without_force_does_not_remove_existing_dir_tree() {
    // Defensive guard: the --force cleanup must NOT run when --force
    // is false. Without --force the validate_output_dir check rejects
    // a non-empty output dir with an error, and we must NOT have
    // removed anything before that error fires. This test exercises
    // the empty-existing-dir path (which IS allowed without --force)
    // and asserts the dir is not deleted out from under the user.
    let tmp = tempfile::tempdir().unwrap();
    write_workspace_fixture(tmp.path(), &[("api", "packages/api")]);
    let api_src = tmp.path().join("packages").join("api").join("src");
    std::fs::create_dir_all(&api_src).unwrap();
    std::fs::write(api_src.join("index.js"), "module.exports = {}").unwrap();

    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("prod-api");
    std::fs::create_dir_all(&output).unwrap();
    // Empty dir is allowed without --force.

    let result = run(
        tmp.path(),
        &output,
        &["api".to_string()],
        false, // NOT force
        false,
        false,
    )
    .await;
    assert!(
        result.is_ok(),
        "deploy into empty dir should succeed: {result:?}"
    );
    assert!(output.join("package.json").exists());
}

#[tokio::test]
async fn read_member_name_falls_back_to_dir_name_when_name_field_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let manifest = tmp.path().join("my-pkg").join("package.json");
    std::fs::create_dir_all(manifest.parent().unwrap()).unwrap();
    std::fs::write(&manifest, "{}").unwrap();

    let name = read_member_name(&manifest);
    assert_eq!(name, "my-pkg");
}

#[tokio::test]
async fn read_member_name_extracts_name_from_manifest() {
    let tmp = tempfile::tempdir().unwrap();
    let manifest = tmp.path().join("dir").join("package.json");
    std::fs::create_dir_all(manifest.parent().unwrap()).unwrap();
    std::fs::write(&manifest, r#"{"name": "@scope/api", "version": "1.0.0"}"#).unwrap();

    let name = read_member_name(&manifest);
    assert_eq!(name, "@scope/api");
}

// ── end-to-end integration: deny list + local workspace deps ────────

#[tokio::test]
async fn run_e2e_combines_deny_list_and_local_workspace_dep_rewrite() {
    // Comprehensive end-to-end test: workspace with workspace:* deps,
    // member containing .env files and a node_modules, deploy it, and
    // verify EVERY invariant in one place:
    //
    // 1. Source files are copied (positive assertion)
    // 2. .env files are NOT in the deploy output (security)
    // 3. source node_modules is NOT copied into the deploy output
    // 4. workspace:* deps are rewritten to local file dependencies
    // 5. The source workspace's manifests are byte-identical
    let tmp = tempfile::tempdir().unwrap();
    let workspace_root = build_workspace_with_only_workspace_deps(tmp.path());

    // Add some files that should be deployed and some that should NOT
    let api_dir = workspace_root.join("packages").join("api");
    std::fs::create_dir_all(api_dir.join("src")).unwrap();
    std::fs::write(
        api_dir.join("src").join("server.ts"),
        "export const app = {};",
    )
    .unwrap();
    std::fs::write(api_dir.join("README.md"), "# api\n").unwrap();

    // Deny-list entries that MUST NOT be deployed
    std::fs::write(
        api_dir.join(".env"),
        "DATABASE_URL=postgres://prod-secret\n",
    )
    .unwrap();
    std::fs::write(api_dir.join(".env.production"), "API_KEY=hunter2\n").unwrap();
    std::fs::create_dir_all(api_dir.join("node_modules").join("react")).unwrap();
    std::fs::write(
        api_dir.join("node_modules").join("react").join("index.js"),
        "module.exports = 'leaked react';",
    )
    .unwrap();

    // Snapshot the source manifests
    let source_root_before = std::fs::read(workspace_root.join("package.json")).unwrap();
    let source_auth_before =
        std::fs::read(workspace_root.join("packages/auth/package.json")).unwrap();
    let source_api_before =
        std::fs::read(workspace_root.join("packages/api/package.json")).unwrap();

    let output_parent = tempfile::tempdir().unwrap();
    let output = output_parent.path().join("prod-api");
    let result = run(
        &workspace_root,
        &output,
        &["@scope/api".to_string()],
        false,
        false,
        true,
    )
    .await;
    assert!(result.is_ok(), "deploy should succeed: {result:?}");

    // ── Positive: deployed source files exist ──────────────────────────
    assert!(output.join("package.json").exists(), "package.json copied");
    assert!(
        output.join("src").join("server.ts").exists(),
        "src files copied"
    );
    assert!(output.join("README.md").exists(), "README copied");

    // ── Security: .env files not present ──────────────────────────────
    assert!(
        !output.join(".env").exists(),
        "SECURITY: .env must not be in deploy output"
    );
    assert!(
        !output.join(".env.production").exists(),
        "SECURITY: .env.production must not be in deploy output"
    );

    // ── Security: source node_modules content not copied ──────────────
    assert!(
        !output
            .join("node_modules")
            .join("react")
            .join("index.js")
            .exists(),
        "source node_modules content must not be copied into deploy output"
    );

    // ── workspace:* deps rewritten to local file dependencies ─────────
    let deployed_pkg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(output.join("package.json")).unwrap())
            .unwrap();
    let local = deployed_pkg["dependencies"]["@scope/auth"]
        .as_str()
        .unwrap()
        .strip_prefix("file:")
        .expect("deployment retains a local dependency");
    assert!(output.join(local).join("package.json").is_file());

    // ── Read-only on source: every source manifest is byte-identical ──
    assert_eq!(
        std::fs::read(workspace_root.join("package.json")).unwrap(),
        source_root_before,
        "source workspace root must not be modified"
    );
    assert_eq!(
        std::fs::read(workspace_root.join("packages/auth/package.json")).unwrap(),
        source_auth_before,
        "source auth member must not be modified"
    );
    assert_eq!(
        std::fs::read(workspace_root.join("packages/api/package.json")).unwrap(),
        source_api_before,
        "source api member must not be modified (CRITICAL: hardlink-mutation regression guard)"
    );
}

// ── manifest rewrite tests ──────────────────────────────────────────

/// Helper: build a fixture workspace with two members where one depends
/// on the other via workspace:*. Returns the workspace root path.
fn build_workspace_with_workspace_protocol_dep(tmp: &Path) -> PathBuf {
    let root = tmp.join("workspace");
    std::fs::create_dir_all(&root).unwrap();
    // Root manifest declares the workspace
    let root_pkg = json!({
        "name": "monorepo",
        "private": true,
        "workspaces": ["packages/auth", "packages/api"],
    });
    std::fs::write(
        root.join("package.json"),
        serde_json::to_string_pretty(&root_pkg).unwrap(),
    )
    .unwrap();

    // auth member with version 1.5.0
    std::fs::create_dir_all(root.join("packages").join("auth")).unwrap();
    let auth_pkg = json!({
        "name": "@scope/auth",
        "version": "1.5.0",
    });
    std::fs::write(
        root.join("packages").join("auth").join("package.json"),
        serde_json::to_string_pretty(&auth_pkg).unwrap(),
    )
    .unwrap();

    // api member with workspace:* dep on auth and a regular npm dep
    std::fs::create_dir_all(root.join("packages").join("api")).unwrap();
    let api_pkg = json!({
        "name": "@scope/api",
        "version": "2.0.0",
        "dependencies": {
            "@scope/auth": "workspace:*",
            "express": "^4.0.0",
        },
        "devDependencies": {
            "@scope/auth": "workspace:^",
        },
        "peerDependencies": {
            "@scope/auth": "workspace:~",
        },
    });
    std::fs::write(
        root.join("packages").join("api").join("package.json"),
        serde_json::to_string_pretty(&api_pkg).unwrap(),
    )
    .unwrap();

    root
}

/// The same workspace without its registry dependency, for a deploy that
/// has to finish with no registry to ask.
fn build_workspace_with_only_workspace_deps(tmp: &Path) -> PathBuf {
    let root = build_workspace_with_workspace_protocol_dep(tmp);
    let manifest = root.join("packages").join("api").join("package.json");
    let mut api: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest).unwrap()).unwrap();
    api["dependencies"]
        .as_object_mut()
        .unwrap()
        .remove("express");
    std::fs::write(&manifest, serde_json::to_string_pretty(&api).unwrap()).unwrap();
    root
}

#[test]
fn copy_workspace_dependency_closure_copies_unpublished_member_and_localizes_spec() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace_root = build_workspace_with_workspace_protocol_dep(tmp.path());
    let output = tempfile::tempdir().unwrap();
    copy_member_source(&workspace_root.join("packages/api"), output.path()).unwrap();
    apply_dependency_selection_to_deploy_manifest(output.path(), DependencyMode::Production, false)
        .unwrap();

    let (members_copied, rewrites, copy_stats, _selection_stats) =
        copy_workspace_dependency_closure(
            output.path(),
            &workspace_root,
            &workspace_root.join("packages/api"),
            DependencyMode::Production,
            false,
        )
        .unwrap();
    let deployed_pkg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(output.path().join("package.json")).unwrap())
            .unwrap();

    assert_eq!(members_copied, 1);
    assert_eq!(rewrites, 2);
    assert!(copy_stats.files_copied > 0);
    let local = deployed_pkg["dependencies"]["@scope/auth"]
        .as_str()
        .unwrap()
        .strip_prefix("file:")
        .expect("deployment retains a local dependency");
    assert!(output.path().join(local).join("package.json").is_file());
}

#[cfg(unix)]
#[test]
fn the_output_s_gitignore_takes_back_what_the_deploy_wrote_and_nothing_else() {
    let repository = tempfile::tempdir().unwrap();
    let git = |arguments: &[&str]| {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(repository.path())
            .args(arguments)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        output.stdout
    };
    git(&["init", "-q"]);
    std::fs::write(
        repository.path().join(".gitignore"),
        "a*\nspaced*\nline*\nback*\n*]/\ndist/\nsub/\nnode_modules/\n*.log\nlogs/\n.env\n",
    )
    .unwrap();
    let out = repository.path().join("out");
    let write = |relative: &str| {
        let path = out.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "x").unwrap();
    };
    let written = [
        "a*b",
        "spaced ",
        "\nenv",
        "back\\slash",
        "[x]/in.js",
        "dist/sub/f.js",
        "node_modules/x/y.js",
        "node_modules/x/node_modules/z/sub/w.js",
    ];
    for relative in written {
        write(relative);
    }
    // No `.gitignore` line can name `line\nbreak`, so the rules outside
    // apply to it.
    write("line\nbreak");
    let tree = OutputTree::read(&out).unwrap();
    std::fs::write(out.join(".gitignore"), tree.take_backs()).unwrap();
    for added in [
        "axb",
        "spaced",
        "backxslash",
        ".env",
        "dist/sub/late.log",
        "logs/x.txt",
    ] {
        write(added);
    }

    let offered = git(&["ls-files", "--others", "--exclude-standard", "-z"]);
    let mut offered: Vec<String> = offered
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .map(|path| String::from_utf8_lossy(path).into_owned())
        .collect();
    offered.sort();
    let mut expected: Vec<String> = written
        .iter()
        .chain([&".gitignore"])
        .map(|relative| format!("out/{relative}"))
        .collect();
    expected.push(".gitignore".into());
    expected.sort();
    assert_eq!(offered, expected, "{}", tree.take_backs());
}

/// HFS+ lists every name decomposed, and APFS one made that way, while git
/// on macOS matches the composed name.
#[cfg(target_os = "macos")]
#[test]
fn the_output_s_gitignore_takes_back_a_name_git_reads_composed() {
    let repository = tempfile::tempdir().unwrap();
    let git = |arguments: &[&str]| {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(repository.path())
            .args(arguments)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        output.stdout
    };
    git(&["init", "-q"]);
    git(&["config", "core.precomposeunicode", "true"]);
    std::fs::write(repository.path().join(".gitignore"), "dist/\n").unwrap();
    let out = repository.path().join("out");
    let dist = out.join("cafe\u{301}").join("dist");
    std::fs::create_dir_all(&dist).unwrap();
    std::fs::write(dist.join("b.js"), "x").unwrap();
    let tree = OutputTree::read(&out).unwrap();
    std::fs::write(out.join(".gitignore"), tree.take_backs()).unwrap();

    let offered = git(&["ls-files", "--others", "--exclude-standard", "-z"]);
    let offered: Vec<&[u8]> = offered
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .collect();
    assert!(
        offered.contains(&"out/caf\u{E9}/dist/b.js".as_bytes()),
        "{offered:?}\n{}",
        tree.take_backs()
    );
}

#[test]
fn the_output_walk_names_dependency_ignore_files_under_every_spelling_git_reads() {
    let out = tempfile::tempdir().unwrap();
    let write = |relative: &str| {
        let path = out.path().join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "dist/\n").unwrap();
    };
    for relative in [
        "index.js",
        "dist/lib.js",
        ".lpm/.gitignore",
        ".lpm/store/v2/objects/a/.gitignore",
        ".lpm/store/v2/objects/b/.git\u{200C}ignore",
        ".lpm/store/v2/objects/b/lib/x.js",
        "node_modules/c/.GITIGNORE",
        "node_modules/c/lib/y.js",
        "node_modules/d/.g\u{131}tignore",
    ] {
        write(relative);
    }

    let tree = OutputTree::read(out.path()).unwrap();

    assert_eq!(
        tree.dependency_ignore_files,
        [
            ".lpm/store/v2/objects/a/.gitignore",
            ".lpm/store/v2/objects/b/.git\u{200C}ignore",
            "node_modules/c/.GITIGNORE",
            "node_modules/d/.g\u{131}tignore",
        ]
    );
    assert_eq!(
        tree.written,
        [".lpm/", "dist/", "index.js", "node_modules/"]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn the_output_walk_reads_directories_whose_names_are_not_utf8() {
    use std::os::unix::ffi::OsStrExt as _;
    let out = tempfile::tempdir().unwrap();
    let directory = out
        .path()
        .join(".lpm/store")
        .join(std::ffi::OsStr::from_bytes(b"pkg-\xff"));
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(".gitignore"), "dist/\n").unwrap();

    let tree = OutputTree::read(out.path()).unwrap();

    assert_eq!(
        tree.dependency_ignore_files,
        [".lpm/store/pkg-\u{FFFD}/.gitignore"]
    );
}

#[test]
fn a_file_cut_short_while_its_scan_read_it_binds_only_what_it_held() {
    let dir = tempfile::tempdir().unwrap();
    let file_at = |name: &str, content: &[u8]| {
        let path = dir.path().join(name);
        std::fs::write(&path, content).unwrap();
        std::fs::File::open(path).unwrap()
    };
    // Each file was 70 KiB when it was opened, and ended after 1,000 bytes
    // when the scan read it: one the scan reads whole, and a binary it reads
    // the start of.
    for (name, held) in [("a.txt", vec![b'x'; 1000]), ("a.bin", vec![0u8; 1000])] {
        let mut secrets = DeploySecretScan::new();
        let scanned = super::copy::scan_bound(
            &mut secrets,
            "pkg",
            dir.path(),
            name,
            std::io::Cursor::new(held.clone()),
            70 * 1024,
        )
        .unwrap();

        let appended = [&held[..], b"\nwritten after the scan\n"].concat();
        assert!(
            !scanned.match_file(&file_at(name, &appended)).unwrap(),
            "{name}"
        );
        assert!(scanned.match_file(&file_at(name, &held)).unwrap(), "{name}");
    }

    // A binary that held more than the start the scan reads still binds that
    // start only.
    let held = vec![0u8; 70 * 1024];
    let mut secrets = DeploySecretScan::new();
    let scanned = super::copy::scan_bound(
        &mut secrets,
        "pkg",
        dir.path(),
        "b.bin",
        std::io::Cursor::new(held.clone()),
        held.len() as u64,
    )
    .unwrap();
    let mut rewritten_end = held;
    *rewritten_end.last_mut().unwrap() = 1;
    assert!(
        scanned
            .match_file(&file_at("b.bin", &rewritten_end))
            .unwrap()
    );
}

fn deploy_output_without_dependencies() -> tempfile::TempDir {
    let output = tempfile::tempdir().unwrap();
    std::fs::write(output.path().join("package.json"), r#"{"name":"api"}"#).unwrap();
    output
}

#[test]
fn write_pruned_deploy_lockfile_reports_an_unparsable_source_lockfile_as_a_lockfile_error() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace_root = tmp.path().join("workspace");
    write_workspace_fixture(&workspace_root, &[("api", "packages/api")]);
    std::fs::write(
        workspace_root.join(lpm_lockfile::LOCKFILE_NAME),
        "this is = [not toml",
    )
    .unwrap();
    let output = deploy_output_without_dependencies();

    let error = write_pruned_deploy_lockfile_if_possible(&workspace_root, &[], output.path())
        .expect_err("an unparsable source lockfile must stop the deploy");

    assert!(
        matches!(
            &error,
            LpmError::Lockfile(message)
                if message.starts_with("deploy: failed to read source lockfile")
        ),
        "{error:?}"
    );
}

#[test]
fn write_pruned_deploy_lockfile_reports_a_failed_write_into_the_output_as_an_io_error() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace_root = tmp.path().join("workspace");
    write_workspace_fixture(&workspace_root, &[("api", "packages/api")]);
    lpm_lockfile::Lockfile::new()
        .write_all(&workspace_root.join(lpm_lockfile::LOCKFILE_NAME))
        .unwrap();
    let output = deploy_output_without_dependencies();
    let blocked = output.path().join(lpm_lockfile::LOCKFILE_NAME);
    std::fs::create_dir(&blocked).unwrap();
    std::fs::write(blocked.join("keep"), "").unwrap();

    let error = write_pruned_deploy_lockfile_if_possible(&workspace_root, &[], output.path())
        .expect_err("a lockfile path the output cannot take must stop the deploy");

    assert!(
        matches!(
            &error,
            LpmError::Io(error)
                if error.to_string().starts_with("deploy: failed to write pruned lockfile: ")
                    && error.to_string().contains(&blocked.display().to_string())
        ),
        "{error:?}"
    );
}

#[test]
fn write_pruned_deploy_lockfile_keeps_only_reachable_registry_packages() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace_root = tmp.path().join("workspace");
    write_workspace_fixture(&workspace_root, &[("api", "packages/api")]);

    let source = "registry+https://registry.npmjs.org";
    let runtime_id =
        lpm_common::PackageInstanceId::derive("runtime", "1.2.3", source, "root/runtime");
    let first_transitive_id =
        lpm_common::PackageInstanceId::derive("transitive", "2.0.0", source, "root/runtime/first");
    let second_transitive_id =
        lpm_common::PackageInstanceId::derive("transitive", "2.0.0", source, "root/runtime/second");
    let selected_transitive_id = first_transitive_id.max(second_transitive_id);
    let unrelated_id =
        lpm_common::PackageInstanceId::derive("unrelated", "9.9.9", source, "root/unrelated");
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.add_package(lpm_lockfile::LockedPackage {
        instance_id: Some(runtime_id),
        dependency_targets: std::collections::BTreeMap::from([(
            "transitive".to_string(),
            selected_transitive_id,
        )]),
        name: "runtime".to_string(),
        version: "1.2.3".to_string(),
        source: Some(source.to_string()),
        dependencies: vec!["transitive@2.0.0".to_string()],
        ..Default::default()
    });
    for instance_id in [first_transitive_id, second_transitive_id] {
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(instance_id),
            name: "transitive".to_string(),
            version: "2.0.0".to_string(),
            source: Some(source.to_string()),
            ..Default::default()
        });
    }
    lockfile.add_package(lpm_lockfile::LockedPackage {
        instance_id: Some(unrelated_id),
        name: "unrelated".to_string(),
        version: "9.9.9".to_string(),
        source: Some(source.to_string()),
        dependencies: vec!["transitive@2.0.0".to_string()],
        dependency_targets: std::collections::BTreeMap::from([(
            "transitive".to_string(),
            if selected_transitive_id == first_transitive_id {
                second_transitive_id
            } else {
                first_transitive_id
            },
        )]),
        ..Default::default()
    });
    lockfile.root_resolutions.insert(
        "runtime".to_string(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(runtime_id),
            package: "runtime".to_string(),
            version: "1.2.3".to_string(),
            source: Some(source.to_string()),
        },
    );
    lockfile.root_resolutions.insert(
        "unrelated".to_string(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(unrelated_id),
            package: "unrelated".to_string(),
            version: "9.9.9".to_string(),
            source: Some(source.to_string()),
        },
    );
    lockfile
        .write_all(&workspace_root.join(lpm_lockfile::LOCKFILE_NAME))
        .unwrap();

    let output = tempfile::tempdir().unwrap();
    std::fs::write(
        output.path().join("package.json"),
        serde_json::to_string_pretty(&json!({
            "name": "api",
            "dependencies": {"runtime": "^1.0.0"}
        }))
        .unwrap(),
    )
    .unwrap();

    let pruned =
        write_pruned_deploy_lockfile_if_possible(&workspace_root, &[], output.path()).unwrap();
    let deployed_lockfile =
        lpm_lockfile::Lockfile::read_from_file(&output.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();
    let names: HashSet<String> = deployed_lockfile
        .packages
        .iter()
        .map(|package| package.name.clone())
        .collect();

    assert_eq!(pruned.as_ref().map(|p| p.package_count), Some(2));
    assert!(
        pruned.as_ref().is_some_and(|p| p.strict_frozen),
        "pure registry pruned deploy lockfile must be strict-frozen eligible"
    );
    assert!(names.contains("runtime"));
    assert!(names.contains("transitive"));
    assert!(!names.contains("unrelated"));
    assert_eq!(
        deployed_lockfile.root_resolutions["runtime"].instance_id,
        Some(runtime_id)
    );
    let runtime = deployed_lockfile
        .packages
        .iter()
        .find(|package| package.instance_id == Some(runtime_id))
        .expect("runtime instance must remain");
    assert_eq!(
        runtime.dependency_targets.get("transitive"),
        Some(&selected_transitive_id)
    );
    assert!(
        deployed_lockfile
            .packages
            .iter()
            .any(|package| package.instance_id == Some(selected_transitive_id))
    );
}

#[test]
fn deploy_pin_verification_rejects_sibling_member_version_and_missing_output_lockfile() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace_root = tmp.path().join("workspace");
    write_workspace_fixture(
        &workspace_root,
        &[("app", "packages/app"), ("sibling", "packages/sibling")],
    );

    let source = "registry+https://registry.npmjs.org";
    let app_dep_id = lpm_common::PackageInstanceId::derive("foo", "1.0.0", source, "app/foo");
    let sib_dep_id = lpm_common::PackageInstanceId::derive("foo", "1.1.0", source, "sibling/foo");

    let mut app_lock = lpm_lockfile::Lockfile::new();
    app_lock.add_package(lpm_lockfile::LockedPackage {
        instance_id: Some(app_dep_id),
        name: "foo".to_string(),
        version: "1.0.0".to_string(),
        source: Some(source.to_string()),
        integrity: Some(
            "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                .to_string(),
        ),
        ..Default::default()
    });
    app_lock.root_resolutions.insert(
        "foo".to_string(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(app_dep_id),
            package: "foo".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
        },
    );
    app_lock.importers.insert(
        ".".to_string(),
        lpm_lockfile::ImporterSnapshot {
            dependencies: std::collections::BTreeMap::from([(
                "foo".to_string(),
                "^1.0.0".to_string(),
            )]),
            ..Default::default()
        },
    );

    let mut sib_lock = lpm_lockfile::Lockfile::new();
    sib_lock.add_package(lpm_lockfile::LockedPackage {
        instance_id: Some(sib_dep_id),
        name: "foo".to_string(),
        version: "1.1.0".to_string(),
        source: Some(source.to_string()),
        integrity: Some(
            "sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=="
                .to_string(),
        ),
        ..Default::default()
    });
    sib_lock.root_resolutions.insert(
        "foo".to_string(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(sib_dep_id),
            package: "foo".to_string(),
            version: "1.1.0".to_string(),
            source: Some(source.to_string()),
        },
    );
    sib_lock.importers.insert(
        ".".to_string(),
        lpm_lockfile::ImporterSnapshot {
            dependencies: std::collections::BTreeMap::from([(
                "foo".to_string(),
                "^1.0.0".to_string(),
            )]),
            ..Default::default()
        },
    );

    let mut union = lpm_lockfile::Lockfile::new();
    union.absorb_importer("packages/app", app_lock).unwrap();
    union.absorb_importer("packages/sibling", sib_lock).unwrap();
    union
        .write_all(&workspace_root.join(lpm_lockfile::LOCKFILE_NAME))
        .unwrap();

    let output = tempfile::tempdir().unwrap();
    std::fs::write(
        output.path().join("package.json"),
        serde_json::to_string_pretty(&json!({
            "name": "app",
            "dependencies": { "foo": "^1.0.0" }
        }))
        .unwrap(),
    )
    .unwrap();

    let pruned = write_pruned_deploy_lockfile_if_possible(
        &workspace_root.join("packages/app"),
        &[],
        output.path(),
    )
    .unwrap()
    .expect("pruned lockfile should be written for member");
    assert_eq!(pruned.package_count, 1);
    assert!(pruned.strict_frozen);
    super::lockfile_prune::verify_deployed_registry_pins_match_pruned(Some(&pruned), output.path())
        .unwrap();

    // Missing output lockfile when dependencies are declared must fail closed.
    std::fs::remove_file(output.path().join(lpm_lockfile::LOCKFILE_NAME)).unwrap();
    let missing_err = super::lockfile_prune::verify_deployed_registry_pins_match_pruned(
        Some(&pruned),
        output.path(),
    )
    .expect_err("missing output lockfile must fail verification");
    assert!(
        missing_err.to_string().contains("expected output lockfile"),
        "{missing_err}"
    );

    let mut bad_out_lock = lpm_lockfile::Lockfile::new();
    bad_out_lock.add_package(lpm_lockfile::LockedPackage {
        instance_id: Some(sib_dep_id),
        name: "foo".to_string(),
        version: "1.1.0".to_string(),
        source: Some(source.to_string()),
        integrity: Some(
            "sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=="
                .to_string(),
        ),
        ..Default::default()
    });
    bad_out_lock.root_resolutions.insert(
        "foo".to_string(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(sib_dep_id),
            package: "foo".to_string(),
            version: "1.1.0".to_string(),
            source: Some(source.to_string()),
        },
    );
    bad_out_lock.importers.insert(
        ".".to_string(),
        lpm_lockfile::ImporterSnapshot {
            dependencies: std::collections::BTreeMap::from([(
                "foo".to_string(),
                "^1.0.0".to_string(),
            )]),
            ..Default::default()
        },
    );
    bad_out_lock
        .write_all(&output.path().join(lpm_lockfile::LOCKFILE_NAME))
        .unwrap();

    let drift_err = super::lockfile_prune::verify_deployed_registry_pins_match_pruned(
        Some(&pruned),
        output.path(),
    )
    .expect_err("sibling member version must not be accepted for app deploy");
    assert!(drift_err.to_string().contains("foo@1.1.0"), "{drift_err}");
}

#[cfg(unix)]
fn assert_retarget_internal_node_modules_symlinks_for_store_version(store_version: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let output = tmp.path().join("deploy");
    let target = output.join(format!(".lpm/store/{store_version}/links/runtime"));
    let link = output.join("node_modules/runtime");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let retargeted = retarget_internal_node_modules_symlinks(&output).unwrap();
    let new_target = std::fs::read_link(&link).unwrap();

    assert_eq!(retargeted, 1);
    assert!(
        !new_target.is_absolute(),
        "deploy-internal symlink target must be relative after retargeting"
    );
    assert_eq!(
        new_target,
        PathBuf::from(format!("../.lpm/store/{store_version}/links/runtime"))
    );
}

#[cfg(unix)]
#[test]
fn retarget_internal_node_modules_symlinks_handles_default_v2_links() {
    assert_retarget_internal_node_modules_symlinks_for_store_version("v2");
}

#[cfg(unix)]
#[test]
fn retarget_internal_node_modules_symlinks_handles_experimental_v3_links() {
    assert_retarget_internal_node_modules_symlinks_for_store_version("v3");
}

#[test]
fn rewrite_workspace_protocol_in_dependencies_replaces_with_concrete_version() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace_root = build_workspace_with_workspace_protocol_dep(tmp.path());

    // Stage the deploy output with a copy of api's manifest
    let output = tmp.path().join("output");
    std::fs::create_dir_all(&output).unwrap();
    let api_manifest = workspace_root.join("packages/api/package.json");
    std::fs::copy(&api_manifest, output.join("package.json")).unwrap();

    let rewritten =
        rewrite_workspace_protocol_in_deploy_manifest(&output, &workspace_root).unwrap();
    assert!(
        rewritten >= 1,
        "should have rewritten at least one workspace ref"
    );

    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(output.join("package.json")).unwrap())
            .unwrap();
    // workspace:* → 1.5.0 (auth's version)
    assert_eq!(after["dependencies"]["@scope/auth"], "1.5.0");
    // Non-workspace deps untouched
    assert_eq!(after["dependencies"]["express"], "^4.0.0");
}

#[test]
fn rewrite_workspace_protocol_caret_form_yields_caret_range() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace_root = build_workspace_with_workspace_protocol_dep(tmp.path());
    let output = tmp.path().join("output");
    std::fs::create_dir_all(&output).unwrap();
    std::fs::copy(
        workspace_root.join("packages/api/package.json"),
        output.join("package.json"),
    )
    .unwrap();

    rewrite_workspace_protocol_in_deploy_manifest(&output, &workspace_root).unwrap();

    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(output.join("package.json")).unwrap())
            .unwrap();
    // workspace:^ → ^1.5.0
    assert_eq!(after["devDependencies"]["@scope/auth"], "^1.5.0");
}

#[test]
fn rewrite_workspace_protocol_tilde_form_yields_tilde_range() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace_root = build_workspace_with_workspace_protocol_dep(tmp.path());
    let output = tmp.path().join("output");
    std::fs::create_dir_all(&output).unwrap();
    std::fs::copy(
        workspace_root.join("packages/api/package.json"),
        output.join("package.json"),
    )
    .unwrap();

    rewrite_workspace_protocol_in_deploy_manifest(&output, &workspace_root).unwrap();

    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(output.join("package.json")).unwrap())
            .unwrap();
    // workspace:~ → ~1.5.0
    assert_eq!(after["peerDependencies"]["@scope/auth"], "~1.5.0");
}

#[test]
fn rewrite_workspace_protocol_no_workspace_deps_no_op() {
    // Member with no workspace:* refs at all — manifest should not
    // change (we only write back if at least one rewrite happened).
    let tmp = tempfile::tempdir().unwrap();
    let workspace_root = tmp.path().join("workspace");
    std::fs::create_dir_all(workspace_root.join("packages/foo")).unwrap();
    let root_pkg = json!({
        "name": "monorepo",
        "private": true,
        "workspaces": ["packages/foo"],
    });
    std::fs::write(
        workspace_root.join("package.json"),
        serde_json::to_string_pretty(&root_pkg).unwrap(),
    )
    .unwrap();
    let foo_pkg = json!({
        "name": "foo",
        "version": "1.0.0",
        "dependencies": {"express": "^4.0.0"},
    });
    std::fs::write(
        workspace_root.join("packages/foo/package.json"),
        serde_json::to_string_pretty(&foo_pkg).unwrap(),
    )
    .unwrap();

    let output = tmp.path().join("output");
    std::fs::create_dir_all(&output).unwrap();
    let original_bytes = std::fs::read(workspace_root.join("packages/foo/package.json")).unwrap();
    std::fs::write(output.join("package.json"), &original_bytes).unwrap();

    let rewritten =
        rewrite_workspace_protocol_in_deploy_manifest(&output, &workspace_root).unwrap();

    assert_eq!(rewritten, 0);
    // Bytes should be byte-identical because we skipped the write
    assert_eq!(
        std::fs::read(output.join("package.json")).unwrap(),
        original_bytes
    );
}

#[test]
fn rewrite_workspace_protocol_unresolvable_member_hard_errors() {
    // Member references a workspace:* dep on a name that's not in the
    // workspace. Should hard-error with the unresolvable name.
    let tmp = tempfile::tempdir().unwrap();
    let workspace_root = tmp.path().join("workspace");
    std::fs::create_dir_all(workspace_root.join("packages/api")).unwrap();
    let root_pkg = json!({
        "name": "monorepo",
        "private": true,
        "workspaces": ["packages/api"],
    });
    std::fs::write(
        workspace_root.join("package.json"),
        serde_json::to_string_pretty(&root_pkg).unwrap(),
    )
    .unwrap();
    let api_pkg = json!({
        "name": "@scope/api",
        "version": "1.0.0",
        "dependencies": {"@scope/missing": "workspace:*"},
    });
    std::fs::write(
        workspace_root.join("packages/api/package.json"),
        serde_json::to_string_pretty(&api_pkg).unwrap(),
    )
    .unwrap();

    let output = tmp.path().join("output");
    std::fs::create_dir_all(&output).unwrap();
    std::fs::copy(
        workspace_root.join("packages/api/package.json"),
        output.join("package.json"),
    )
    .unwrap();

    let err = rewrite_workspace_protocol_in_deploy_manifest(&output, &workspace_root).unwrap_err();
    assert!(err.to_string().contains("@scope/missing"));
}

#[test]
fn rewrite_workspace_protocol_breaks_hardlinks_to_protect_source() {
    // An output package.json that shares the source's inode, which a
    // hard link makes, must not carry the rewrite into the source: the
    // rewrite writes a fresh file at the path, never through it.
    let tmp = tempfile::tempdir().unwrap();
    let workspace_root = build_workspace_with_workspace_protocol_dep(tmp.path());
    let source_manifest = workspace_root.join("packages/api/package.json");
    let source_bytes_before = std::fs::read(&source_manifest).unwrap();

    // Set up the deploy output with a HARDLINK to the source manifest
    let output = tmp.path().join("output");
    std::fs::create_dir_all(&output).unwrap();
    let output_manifest = output.join("package.json");
    std::fs::hard_link(&source_manifest, &output_manifest).unwrap();
    // Sanity: both paths now point to the same inode
    let src_inode = std::fs::metadata(&source_manifest).unwrap();
    let dst_inode = std::fs::metadata(&output_manifest).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            src_inode.ino(),
            dst_inode.ino(),
            "test setup: source and output should be hardlinked"
        );
    }
    // Suppress unused-variable warnings on non-unix
    let _ = (&src_inode, &dst_inode);

    // Run the rewrite — it should write to the output WITHOUT
    // mutating the source.
    rewrite_workspace_protocol_in_deploy_manifest(&output, &workspace_root).unwrap();

    // CRITICAL: source manifest is byte-identical
    let source_bytes_after = std::fs::read(&source_manifest).unwrap();
    assert_eq!(
        source_bytes_after, source_bytes_before,
        "SECURITY: rewrite must NOT mutate the source manifest through a hardlink"
    );

    // The output manifest IS modified (workspace:* → 1.5.0)
    let output_doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&output_manifest).unwrap()).unwrap();
    assert_eq!(output_doc["dependencies"]["@scope/auth"], "1.5.0");

    #[cfg(unix)]
    {
        // Source and output now have DIFFERENT inodes
        use std::os::unix::fs::MetadataExt;
        let src_after = std::fs::metadata(&source_manifest).unwrap();
        let dst_after = std::fs::metadata(&output_manifest).unwrap();
        assert_ne!(
            src_after.ino(),
            dst_after.ino(),
            "rewrite must have broken the hardlink — source and output should have different inodes"
        );
    }
}

#[test]
fn rewrite_workspace_protocol_does_not_modify_source_workspace_manifests() {
    // CRITICAL invariant: deploy is read-only on the source side. The
    // manifest rewrite must NEVER touch the source workspace's files.
    let tmp = tempfile::tempdir().unwrap();
    let workspace_root = build_workspace_with_workspace_protocol_dep(tmp.path());

    // Snapshot all source manifests before the rewrite
    let root_before = std::fs::read(workspace_root.join("package.json")).unwrap();
    let auth_before = std::fs::read(workspace_root.join("packages/auth/package.json")).unwrap();
    let api_before = std::fs::read(workspace_root.join("packages/api/package.json")).unwrap();

    // Set up the deploy output and run the rewrite
    let output = tmp.path().join("output");
    std::fs::create_dir_all(&output).unwrap();
    std::fs::copy(
        workspace_root.join("packages/api/package.json"),
        output.join("package.json"),
    )
    .unwrap();

    rewrite_workspace_protocol_in_deploy_manifest(&output, &workspace_root).unwrap();

    // Verify all source manifests are byte-identical
    assert_eq!(
        std::fs::read(workspace_root.join("package.json")).unwrap(),
        root_before,
        "source workspace root manifest must not be modified"
    );
    assert_eq!(
        std::fs::read(workspace_root.join("packages/auth/package.json")).unwrap(),
        auth_before,
        "source auth member manifest must not be modified"
    );
    assert_eq!(
        std::fs::read(workspace_root.join("packages/api/package.json")).unwrap(),
        api_before,
        "source api member manifest must not be modified"
    );
}

#[test]
fn rewrite_workspace_protocol_in_dev_dependencies_too() {
    // Even though install doesn't use devDependencies, deploy rewrites
    // them so the deploy output's package.json is clean.
    let tmp = tempfile::tempdir().unwrap();
    let workspace_root = build_workspace_with_workspace_protocol_dep(tmp.path());
    let output = tmp.path().join("output");
    std::fs::create_dir_all(&output).unwrap();
    std::fs::copy(
        workspace_root.join("packages/api/package.json"),
        output.join("package.json"),
    )
    .unwrap();

    rewrite_workspace_protocol_in_deploy_manifest(&output, &workspace_root).unwrap();

    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(output.join("package.json")).unwrap())
            .unwrap();
    // devDependencies workspace:^ → ^1.5.0
    assert_eq!(after["devDependencies"]["@scope/auth"], "^1.5.0");
    // peerDependencies workspace:~ → ~1.5.0
    assert_eq!(after["peerDependencies"]["@scope/auth"], "~1.5.0");
}

#[test]
fn rewrite_workspace_protocol_returns_count_of_rewrites() {
    // The function returns the total number of workspace:* refs rewritten
    // across all sections. The fixture has 3 such refs (deps, devDeps, peerDeps).
    let tmp = tempfile::tempdir().unwrap();
    let workspace_root = build_workspace_with_workspace_protocol_dep(tmp.path());
    let output = tmp.path().join("output");
    std::fs::create_dir_all(&output).unwrap();
    std::fs::copy(
        workspace_root.join("packages/api/package.json"),
        output.join("package.json"),
    )
    .unwrap();

    let rewritten =
        rewrite_workspace_protocol_in_deploy_manifest(&output, &workspace_root).unwrap();

    assert_eq!(
        rewritten, 3,
        "fixture has workspace refs in dependencies, devDependencies, and peerDependencies"
    );
}

#[test]
fn rewrite_workspace_protocol_errors_when_output_manifest_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace_root = build_workspace_with_workspace_protocol_dep(tmp.path());
    let output = tmp.path().join("output");
    std::fs::create_dir_all(&output).unwrap();
    // No package.json copied — file is missing

    let err = rewrite_workspace_protocol_in_deploy_manifest(&output, &workspace_root).unwrap_err();
    assert!(err.to_string().contains("read deploy manifest"));
}

// ── source file copier tests ────────────────────────────────────────
//
// These tests focus on the security boundary (the deny list) and the
// happy paths. The negative assertions are the load-bearing ones —
// each .env* / node_modules / .git assertion is a regression guard
// for a security failure.

/// Helper: build a fixture member dir with a representative file tree.
/// Returns the path to the member dir, ready to be passed as `src_dir`
/// to `copy_member_source`.
fn build_member_fixture(tmp: &Path) -> PathBuf {
    let member = tmp.join("member");
    std::fs::create_dir_all(&member).unwrap();

    // Files that SHOULD be copied
    std::fs::write(
        member.join("package.json"),
        r#"{"name":"foo","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(member.join("README.md"), "# foo\n").unwrap();
    std::fs::write(member.join("LICENSE"), "MIT\n").unwrap();
    std::fs::write(member.join("tsconfig.json"), "{}").unwrap();

    std::fs::create_dir_all(member.join("src")).unwrap();
    std::fs::write(member.join("src").join("index.ts"), "export {}").unwrap();
    std::fs::write(member.join("src").join("util.ts"), "export {}").unwrap();

    std::fs::create_dir_all(member.join("dist")).unwrap();
    std::fs::write(member.join("dist").join("index.js"), "module.exports = {}").unwrap();

    // Files that MUST NOT be copied (the deny list)
    std::fs::write(member.join(".env"), "SECRET=hunter2\n").unwrap();
    std::fs::write(member.join(".env.local"), "LOCAL_SECRET=foo\n").unwrap();
    std::fs::write(member.join(".env.production"), "PROD=bar\n").unwrap();
    std::fs::write(member.join(".env.test"), "TEST=baz\n").unwrap();

    std::fs::write(member.join("lpm.lock"), "stub-lockfile").unwrap();
    std::fs::write(member.join("lpm.lockb"), b"stub-bin").unwrap();

    std::fs::create_dir_all(member.join("node_modules").join("react")).unwrap();
    std::fs::write(
        member.join("node_modules").join("react").join("index.js"),
        "module.exports = 'react'",
    )
    .unwrap();

    std::fs::create_dir_all(member.join(".lpm").join("cache")).unwrap();
    std::fs::write(member.join(".lpm").join("state.json"), "{}").unwrap();

    std::fs::create_dir_all(member.join(".git").join("objects")).unwrap();
    std::fs::write(member.join(".git").join("HEAD"), "ref: refs/heads/main").unwrap();

    std::fs::write(member.join(".gitignore"), "node_modules\n").unwrap();
    std::fs::write(member.join(".DS_Store"), b"mac cruft").unwrap();

    member
}

// ── Happy path: files that should be copied ────────────────────────────

#[test]
fn copy_member_source_copies_package_json_and_readme() {
    let tmp = tempfile::tempdir().unwrap();
    let src = build_member_fixture(tmp.path());
    let dst = tmp.path().join("output");

    copy_member_source(&src, &dst).unwrap();

    assert!(dst.join("package.json").exists());
    assert!(dst.join("README.md").exists());
    assert!(dst.join("LICENSE").exists());
    assert!(dst.join("tsconfig.json").exists());
}

#[test]
fn copy_member_source_copies_nested_src_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let src = build_member_fixture(tmp.path());
    let dst = tmp.path().join("output");

    copy_member_source(&src, &dst).unwrap();

    assert!(dst.join("src").join("index.ts").exists());
    assert!(dst.join("src").join("util.ts").exists());
}

#[test]
fn copy_member_source_preserves_dist_directory() {
    // dist/ is a build artifact that callers may want to deploy.
    // It is NOT in the deny list — explicit positive assertion.
    let tmp = tempfile::tempdir().unwrap();
    let src = build_member_fixture(tmp.path());
    let dst = tmp.path().join("output");

    copy_member_source(&src, &dst).unwrap();

    assert!(
        dst.join("dist").join("index.js").exists(),
        "dist/ build artifacts must be preserved"
    );
}

#[test]
fn copy_member_source_leaves_out_an_lpm_home_inside_the_member() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("member");
    let home = src.join("lpm-home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join(".credentials"), "ciphertext").unwrap();
    std::fs::write(
        src.join("package.json"),
        r#"{"name":"pkg","version":"1.0.0","files":["*"]}"#,
    )
    .unwrap();
    std::fs::write(src.join("index.js"), "module.exports = {}").unwrap();
    let _env = crate::test_env::ScopedEnv::set([("LPM_HOME", home.into_os_string())]);

    let dst = tmp.path().join("output");
    copy_member_source(&src, &dst).unwrap();

    assert!(dst.join("index.js").exists());
    assert!(!dst.join("lpm-home").exists());
}

#[cfg(windows)]
#[test]
fn copy_member_source_refuses_an_entrypoint_naming_an_env_file_by_its_short_name() {
    use crate::commands::publish_common::ntfs_short_name;
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("member");
    std::fs::create_dir_all(src.join(".envs")).unwrap();
    std::fs::write(
        src.join(".env-cmdrc"),
        r#"{"production":{"TOKEN":"private"}}"#,
    )
    .unwrap();
    std::fs::write(src.join(".envs/production.json"), r#"{"TOKEN":"private"}"#).unwrap();
    // A volume that makes no short names has nothing to check.
    let (Some(rc), Some(envs)) = (
        ntfs_short_name(&src.join(".env-cmdrc")),
        ntfs_short_name(&src.join(".envs")),
    ) else {
        return;
    };
    for (entrypoint, listed) in [
        (rc, r#"it is listed as ".env-cmdrc""#.to_owned()),
        (
            format!("{envs}/production.json"),
            format!(r#"{envs:?} is listed as ".envs""#),
        ),
    ] {
        std::fs::write(
            src.join("package.json"),
            serde_json::to_vec(&serde_json::json!({
                "name": "pkg",
                "version": "1.0.0",
                "files": [],
                "main": entrypoint,
            }))
            .unwrap(),
        )
        .unwrap();

        let error = copy_member_source(&src, &tmp.path().join("output"))
            .unwrap_err()
            .to_string();

        assert!(
            error.contains(&format!("names {entrypoint:?}, but {listed}")),
            "{entrypoint}: {error}"
        );
    }
}

#[test]
fn copy_member_source_withholds_names_under_every_case_a_disk_folds() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("member");
    std::fs::create_dir_all(src.join(".\u{17F}vn")).unwrap();
    std::fs::write(src.join(".\u{17F}vn/entries"), "svn metadata").unwrap();
    std::fs::write(src.join(".gitattribute\u{17F}"), "* text=auto\n").unwrap();
    std::fs::write(src.join("index.js"), "module.exports = {}").unwrap();
    // `ſ` reaches `s` only where the disk folds case beyond ASCII.
    if !src.join(".svn").exists() {
        return;
    }
    std::fs::write(
        src.join("package.json"),
        r#"{"name":"pkg","version":"1.0.0","files":["*"]}"#,
    )
    .unwrap();

    let dst = tmp.path().join("output");
    copy_member_source(&src, &dst).unwrap();

    let mut copied: Vec<_> = std::fs::read_dir(&dst)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    copied.sort();
    assert_eq!(copied, ["index.js", "package.json"]);
}

#[test]
fn copy_member_source_refuses_a_respelled_entrypoint_and_leaves_the_source_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("member");
    std::fs::create_dir_all(src.join("lib")).unwrap();
    std::fs::write(src.join("index.js"), "module.exports = 1;").unwrap();
    std::fs::write(src.join("lib/index.js"), "module.exports = 2;").unwrap();
    std::fs::write(src.join(".gitattributes"), "* text=auto\n").unwrap();
    for (manifest, typed) in [
        (
            r#"{"name":"pkg","version":"1.0.0","main":"INDEX.JS"}"#,
            "INDEX.JS",
        ),
        (
            r#"{"name":"pkg","version":"1.0.0","files":["lib"],"main":"lib/Index.js"}"#,
            "lib/Index.js",
        ),
        // A name deploy withholds, which `ſ` reaches only where the disk
        // folds case beyond ASCII.
        (
            r#"{"name":"pkg","version":"1.0.0","files":[],"main":".gitattribute\u017f"}"#,
            ".gitattribute\u{17F}",
        ),
    ] {
        // A filesystem that compares names exactly finds none of these.
        if !src.join(typed).exists() {
            continue;
        }
        std::fs::write(src.join("package.json"), manifest).unwrap();
        let dst = tmp.path().join("output");

        let error = copy_member_source(&src, &dst).unwrap_err().to_string();

        assert!(
            error.contains(&format!(
                "package.json main names {typed:?}, but it is listed as"
            )),
            "{manifest}: {error}"
        );
        assert!(!dst.exists(), "{manifest}");
        assert_eq!(
            std::fs::read_to_string(src.join("index.js")).unwrap(),
            "module.exports = 1;"
        );
        assert_eq!(
            std::fs::read_to_string(src.join("lib/index.js")).unwrap(),
            "module.exports = 2;"
        );
    }
}

#[test]
fn a_file_already_in_the_output_is_never_written_over() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("member")).unwrap();
    std::fs::create_dir_all(tmp.path().join("output")).unwrap();
    std::fs::write(tmp.path().join("member/index.js"), "module.exports = 1;").unwrap();
    let open = |name: &str| {
        cap_std::fs::Dir::open_ambient_dir(tmp.path().join(name), cap_std::ambient_authority())
            .unwrap()
    };
    let (source, output) = (open("member"), open("output"));
    let relative = Path::new("index.js");

    super::copy::place_file(&source, &output, relative, None).unwrap();
    let again = super::copy::place_file(&source, &output, relative, None).unwrap_err();
    std::fs::remove_file(tmp.path().join("output/index.js")).unwrap();
    std::fs::write(tmp.path().join("output/index.js"), "kept").unwrap();
    let copied_again = super::copy::copy_new(&source, &output, relative, None).unwrap_err();

    assert_eq!(again.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(copied_again.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("member/index.js")).unwrap(),
        "module.exports = 1;"
    );
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("output/index.js")).unwrap(),
        "kept"
    );
}

#[test]
fn a_copy_of_a_file_written_since_its_scan_is_taken_back() {
    use std::io::Write as _;
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("member")).unwrap();
    std::fs::create_dir_all(tmp.path().join("output")).unwrap();
    let source_file = tmp.path().join("member/index.js");
    std::fs::write(&source_file, "module.exports = 1;").unwrap();
    let scanned = super::copy::ScannedBytes::of_whole(b"module.exports = 1;");
    let open = |name: &str| {
        cap_std::fs::Dir::open_ambient_dir(tmp.path().join(name), cap_std::ambient_authority())
            .unwrap()
    };
    let relative = Path::new("index.js");
    std::fs::OpenOptions::new()
        .append(true)
        .open(&source_file)
        .unwrap()
        .write_all(b"\nmodule.exports.key = 2;")
        .unwrap();

    let error = super::copy::copy_new(&open("member"), &open("output"), relative, Some(&scanned))
        .unwrap_err();

    assert!(
        error.to_string().contains("after the secret scan read it"),
        "{error}"
    );
    assert!(!tmp.path().join("output/index.js").exists());
    let rescanned = super::copy::ScannedBytes::of_whole(&std::fs::read(&source_file).unwrap());
    super::copy::copy_new(&open("member"), &open("output"), relative, Some(&rescanned)).unwrap();
}

#[test]
fn a_copied_file_keeps_its_permissions_and_leaves_the_source_alone() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("member/bin")).unwrap();
    std::fs::create_dir_all(tmp.path().join("output/bin")).unwrap();
    let source_file = tmp.path().join("member/bin/cli.js");
    std::fs::write(&source_file, "#!/usr/bin/env node\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&source_file, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let open = |name: &str| {
        cap_std::fs::Dir::open_ambient_dir(tmp.path().join(name), cap_std::ambient_authority())
            .unwrap()
    };

    super::copy::copy_new(
        &open("member"),
        &open("output"),
        Path::new("bin/cli.js"),
        None,
    )
    .unwrap();

    let copied = tmp.path().join("output/bin/cli.js");
    assert_eq!(
        std::fs::read_to_string(&copied).unwrap(),
        "#!/usr/bin/env node\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&copied).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }
    std::fs::write(&copied, "changed").unwrap();
    assert_eq!(
        std::fs::read_to_string(&source_file).unwrap(),
        "#!/usr/bin/env node\n"
    );
}

#[test]
fn copy_member_source_honors_package_files_field() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("member");
    std::fs::create_dir_all(src.join("dist")).unwrap();
    std::fs::create_dir_all(src.join("src")).unwrap();
    std::fs::write(
        src.join("package.json"),
        r#"{"name":"pkg","version":"1.0.0","files":["dist"]}"#,
    )
    .unwrap();
    std::fs::write(src.join("README.md"), "# pkg\n").unwrap();
    std::fs::write(src.join("dist").join("index.js"), "module.exports = {}").unwrap();
    std::fs::write(src.join("src").join("index.ts"), "export {};").unwrap();

    let dst = tmp.path().join("output");
    copy_member_source(&src, &dst).unwrap();

    assert!(dst.join("package.json").exists());
    assert!(dst.join("README.md").exists());
    assert!(dst.join("dist").join("index.js").exists());
    assert!(
        !dst.join("src").exists(),
        "files=[\"dist\"] must exclude source paths outside the publish set"
    );
}

#[test]
fn copy_member_source_honors_npmignore_before_gitignore() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("member");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("package.json"),
        r#"{"name":"pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(src.join(".npmignore"), "secret.txt\n").unwrap();
    std::fs::write(src.join(".gitignore"), "!secret.txt\nignored-by-git.txt\n").unwrap();
    std::fs::write(src.join("secret.txt"), "secret").unwrap();
    std::fs::write(src.join("ignored-by-git.txt"), "git-only").unwrap();

    let dst = tmp.path().join("output");
    copy_member_source(&src, &dst).unwrap();

    assert!(
        !dst.join("secret.txt").exists(),
        ".npmignore must exclude files from deploy copy"
    );
    assert!(
        dst.join("ignored-by-git.txt").exists(),
        ".npmignore must take precedence over .gitignore when both exist"
    );
    assert!(
        !dst.join(".npmignore").exists(),
        ".npmignore controls selection but is not deploy payload"
    );
}

// ── Security regressions: deny list ────────────────────────────────────

#[test]
fn copy_member_source_never_copies_dotenv() {
    // CRITICAL: .env file must never end up in a deploy output. This is
    // the single most important security guarantee deploy makes.
    let tmp = tempfile::tempdir().unwrap();
    let src = build_member_fixture(tmp.path());
    let dst = tmp.path().join("output");

    copy_member_source(&src, &dst).unwrap();

    assert!(
        !dst.join(".env").exists(),
        "SECURITY: .env must NEVER be copied to a deploy output"
    );
}

#[test]
fn copy_member_source_never_copies_dotenv_local() {
    let tmp = tempfile::tempdir().unwrap();
    let src = build_member_fixture(tmp.path());
    let dst = tmp.path().join("output");

    copy_member_source(&src, &dst).unwrap();

    assert!(
        !dst.join(".env.local").exists(),
        "SECURITY: .env.local must NEVER be copied to a deploy output"
    );
}

#[test]
fn copy_member_source_never_copies_any_dotenv_variant() {
    // Iterate every .env variant in the deny list — each one is its
    // own security regression.
    let tmp = tempfile::tempdir().unwrap();
    let src = build_member_fixture(tmp.path());
    let dst = tmp.path().join("output");

    copy_member_source(&src, &dst).unwrap();

    for variant in [".env", ".env.local", ".env.production", ".env.test"] {
        assert!(
            !dst.join(variant).exists(),
            "SECURITY: {variant} must NEVER be copied to a deploy output"
        );
    }
}

#[test]
fn copy_member_source_never_copies_a_dotenv_file_under_a_spelling_hfs_folds() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("member");
    std::fs::create_dir_all(src.join("config")).unwrap();
    std::fs::write(
        src.join("package.json"),
        r#"{"name":"pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(src.join("index.js"), "module.exports = 1;").unwrap();
    // HFS+ leaves zero-width and directional marks out of names.
    let spellings = [".e\u{200C}nv.example", "config/\u{FEFF}.ENV.local"];
    for spelling in spellings {
        std::fs::write(src.join(spelling), "API_URL=https://example.invalid\n").unwrap();
    }
    let dst = tmp.path().join("output");

    copy_member_source(&src, &dst).unwrap();

    for spelling in spellings {
        assert!(!dst.join(spelling).exists(), "{spelling}");
    }
    assert!(dst.join("index.js").is_file());
}

#[test]
fn a_deployed_file_shares_nothing_with_the_workspace() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("member");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("package.json"),
        r#"{"name":"pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(src.join("index.js"), "module.exports = 1;").unwrap();
    let dst = tmp.path().join("output");

    copy_member_source(&src, &dst).unwrap();
    std::fs::write(src.join("index.js"), "module.exports = 'edited later';").unwrap();
    std::fs::write(dst.join("package.json"), "{}").unwrap();

    assert_eq!(
        std::fs::read_to_string(dst.join("index.js")).unwrap(),
        "module.exports = 1;"
    );
    assert_eq!(
        std::fs::read_to_string(src.join("package.json")).unwrap(),
        r#"{"name":"pkg","version":"1.0.0"}"#
    );
}

#[test]
fn copy_member_source_never_copies_node_modules() {
    let tmp = tempfile::tempdir().unwrap();
    let src = build_member_fixture(tmp.path());
    let dst = tmp.path().join("output");

    copy_member_source(&src, &dst).unwrap();

    assert!(
        !dst.join("node_modules").exists(),
        "node_modules must not be copied (the install pipeline recreates it)"
    );
}

#[test]
fn copy_member_source_never_copies_dot_lpm() {
    let tmp = tempfile::tempdir().unwrap();
    let src = build_member_fixture(tmp.path());
    let dst = tmp.path().join("output");

    copy_member_source(&src, &dst).unwrap();

    assert!(
        !dst.join(".lpm").exists(),
        ".lpm internal state must not be copied"
    );
}

#[test]
fn copy_member_source_never_copies_lockfiles() {
    let tmp = tempfile::tempdir().unwrap();
    let src = build_member_fixture(tmp.path());
    let dst = tmp.path().join("output");

    copy_member_source(&src, &dst).unwrap();

    assert!(!dst.join("lpm.lock").exists());
    assert!(!dst.join("lpm.lockb").exists());
}

#[test]
fn copy_member_source_never_copies_git_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let src = build_member_fixture(tmp.path());
    let dst = tmp.path().join("output");

    copy_member_source(&src, &dst).unwrap();

    assert!(
        !dst.join(".git").exists(),
        ".git directory must not be copied"
    );
    assert!(
        !dst.join(".gitignore").exists(),
        ".gitignore must not be copied (deploy output is not a repo)"
    );
}

#[test]
fn copy_member_source_never_copies_ds_store() {
    let tmp = tempfile::tempdir().unwrap();
    let src = build_member_fixture(tmp.path());
    let dst = tmp.path().join("output");

    copy_member_source(&src, &dst).unwrap();

    assert!(!dst.join(".DS_Store").exists());
}

#[test]
fn copy_member_source_skips_nested_node_modules_too() {
    // The deny list applies at every nesting level, not just root.
    // Verify that a `nested/sub/node_modules/foo` is also excluded.
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("member");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("package.json"), "{}").unwrap();

    let nested = src
        .join("packages")
        .join("inner")
        .join("node_modules")
        .join("foo");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(nested.join("index.js"), "leaked").unwrap();
    std::fs::write(src.join("packages").join("inner").join("index.js"), "kept").unwrap();

    let dst = tmp.path().join("output");
    copy_member_source(&src, &dst).unwrap();

    assert!(dst.join("packages").join("inner").join("index.js").exists());
    assert!(
        !dst.join("packages")
            .join("inner")
            .join("node_modules")
            .exists(),
        "nested node_modules must also be denied"
    );
}

#[test]
fn copy_member_source_skips_nested_dotenv_too() {
    // CRITICAL: same defense at depth — `packages/foo/.env` must not
    // be copied even if the user accidentally checked one in.
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("member");
    std::fs::create_dir_all(src.join("config")).unwrap();
    std::fs::write(src.join("package.json"), "{}").unwrap();
    std::fs::write(src.join("config").join(".env"), "NESTED_SECRET=oops").unwrap();
    std::fs::write(src.join("config").join("settings.json"), "{}").unwrap();

    let dst = tmp.path().join("output");
    copy_member_source(&src, &dst).unwrap();

    assert!(dst.join("config").join("settings.json").exists());
    assert!(
        !dst.join("config").join(".env").exists(),
        "SECURITY: nested .env at any depth must be denied"
    );
}

// ── Stats accuracy ─────────────────────────────────────────────────────

#[test]
fn copy_member_source_counts_what_it_copies() {
    let tmp = tempfile::tempdir().unwrap();
    let src = build_member_fixture(tmp.path());
    let dst = tmp.path().join("output");

    let stats = copy_member_source(&src, &dst).unwrap();

    assert_eq!(
        stats.files_copied, 7,
        "package.json, README.md, LICENSE, tsconfig.json, src/index.ts, src/util.ts, dist/index.js"
    );
    assert_eq!(
        stats.files_skipped, 0,
        "a publish already leaves out .env, LPM state, VCS files and OS cruft"
    );
    assert_eq!(
        stats.bytes_copied,
        std::fs::metadata(src.join("package.json")).unwrap().len()
            + "# foo\n".len() as u64
            + "MIT\n".len() as u64
            + "{}".len() as u64
            + 2 * "export {}".len() as u64
            + "module.exports = {}".len() as u64
    );
}

#[test]
fn copy_member_source_withholds_secrets_the_files_field_selects() {
    // A publish refuses these through its secret scan; a deploy has none,
    // so it must leave them out of the output on its own.
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("member");
    std::fs::create_dir_all(src.join("config")).unwrap();
    std::fs::create_dir_all(src.join("dist")).unwrap();
    std::fs::write(
        src.join("package.json"),
        r#"{"name":"app","version":"1.0.0","files":["dist",".env.production",".env.example","credentials.json",".npmrc","config"]}"#,
    )
    .unwrap();
    std::fs::write(src.join("dist").join("index.js"), "module.exports = {}").unwrap();
    std::fs::write(src.join(".env.production"), "TOKEN=prod").unwrap();
    std::fs::write(src.join(".env.example"), "TOKEN=").unwrap();
    std::fs::write(src.join("credentials.json"), "{}").unwrap();
    std::fs::write(src.join(".npmrc"), "//registry.npmjs.org/:_authToken=x").unwrap();
    std::fs::write(src.join("config").join(".ENV.local"), "TOKEN=local").unwrap();
    std::fs::write(src.join("config").join("routes.json"), "{}").unwrap();

    let dst = tmp.path().join("output");
    let stats = copy_member_source(&src, &dst).unwrap();

    for withheld in [
        ".env.production",
        ".env.example",
        "credentials.json",
        ".npmrc",
        "config/.ENV.local",
    ] {
        assert!(
            !dst.join(withheld).exists(),
            "SECURITY: {withheld} must not reach a deploy output"
        );
    }
    assert!(dst.join("dist").join("index.js").exists());
    assert!(dst.join("config").join("routes.json").exists());
    assert_eq!(
        stats.files_copied, 3,
        "package.json, dist/index.js, config/routes.json"
    );
    assert_eq!(
        stats.files_skipped, 4,
        "the selected .env files and credentials.json"
    );
}

#[cfg(unix)]
#[test]
fn copy_member_source_leaves_out_symbolic_links_as_a_publish_does() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside.txt");
    std::fs::write(&outside, "not part of the member").unwrap();
    let src = tmp.path().join("member");
    std::fs::create_dir_all(src.join("src")).unwrap();
    std::fs::write(src.join("package.json"), "{}").unwrap();
    std::fs::write(src.join("src").join("index.js"), "module.exports = {}").unwrap();
    std::os::unix::fs::symlink(&outside, src.join("src").join("linked.txt")).unwrap();
    std::os::unix::fs::symlink(tmp.path(), src.join("parent")).unwrap();

    let dst = tmp.path().join("output");
    copy_member_source(&src, &dst).unwrap();

    assert!(dst.join("src").join("index.js").exists());
    assert!(std::fs::symlink_metadata(dst.join("src").join("linked.txt")).is_err());
    assert!(std::fs::symlink_metadata(dst.join("parent")).is_err());
}

// ── Filesystem invariants ──────────────────────────────────────────────

#[test]
fn copy_member_source_creates_output_dir_if_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let src = build_member_fixture(tmp.path());
    // Output dir does NOT exist yet
    let dst = tmp.path().join("does").join("not").join("exist");

    copy_member_source(&src, &dst).unwrap();

    assert!(dst.exists());
    assert!(dst.join("package.json").exists());
}

#[test]
fn dependency_selection_production_strips_dev_and_keeps_optional_by_default() {
    let tmp = tempfile::tempdir().unwrap();
    let manifest = tmp.path().join("package.json");
    std::fs::write(
        &manifest,
        serde_json::to_string_pretty(&json!({
            "name": "api",
            "dependencies": {"runtime": "^1.0.0"},
            "devDependencies": {"test-only": "^2.0.0"},
            "optionalDependencies": {"optional-native": "^3.0.0"}
        }))
        .unwrap(),
    )
    .unwrap();

    let stats =
        apply_dependency_selection_to_manifest_path(&manifest, DependencyMode::Production, false)
            .unwrap();
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest).unwrap()).unwrap();

    assert_eq!(stats.dev_dependencies_stripped, 1);
    assert!(doc.get("devDependencies").is_none());
    assert_eq!(doc["dependencies"]["runtime"], "^1.0.0");
    assert_eq!(doc["optionalDependencies"]["optional-native"], "^3.0.0");
}

#[test]
fn dependency_selection_dev_strips_production_and_optional_sections() {
    let tmp = tempfile::tempdir().unwrap();
    let manifest = tmp.path().join("package.json");
    std::fs::write(
        &manifest,
        serde_json::to_string_pretty(&json!({
            "name": "api",
            "dependencies": {"runtime": "^1.0.0"},
            "devDependencies": {"test-only": "^2.0.0"},
            "optionalDependencies": {"optional-native": "^3.0.0"}
        }))
        .unwrap(),
    )
    .unwrap();

    let stats =
        apply_dependency_selection_to_manifest_path(&manifest, DependencyMode::Development, false)
            .unwrap();
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest).unwrap()).unwrap();

    assert_eq!(stats.production_dependencies_stripped, 1);
    assert_eq!(stats.optional_dependencies_stripped, 1);
    assert!(doc.get("dependencies").is_none());
    assert!(doc.get("optionalDependencies").is_none());
    assert_eq!(doc["devDependencies"]["test-only"], "^2.0.0");
}

#[test]
fn dependency_selection_no_optional_strips_optional_in_production_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let manifest = tmp.path().join("package.json");
    std::fs::write(
        &manifest,
        serde_json::to_string_pretty(&json!({
            "name": "api",
            "dependencies": {"runtime": "^1.0.0"},
            "optionalDependencies": {"optional-native": "^3.0.0"}
        }))
        .unwrap(),
    )
    .unwrap();

    let stats =
        apply_dependency_selection_to_manifest_path(&manifest, DependencyMode::Production, true)
            .unwrap();
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest).unwrap()).unwrap();

    assert_eq!(stats.optional_dependencies_stripped, 1);
    assert!(doc.get("optionalDependencies").is_none());
    assert_eq!(doc["dependencies"]["runtime"], "^1.0.0");
}

#[test]
fn copy_member_source_does_not_modify_source_directory() {
    // CRITICAL invariant: the deploy command is read-only on the source
    // side. Snapshot the source dir before the copy and verify nothing
    // changed.
    let tmp = tempfile::tempdir().unwrap();
    let src = build_member_fixture(tmp.path());
    let dst = tmp.path().join("output");

    // Snapshot relevant source files
    let pkg_before = std::fs::read_to_string(src.join("package.json")).unwrap();
    let env_before = std::fs::read_to_string(src.join(".env")).unwrap();
    let index_before = std::fs::read_to_string(src.join("src").join("index.ts")).unwrap();

    copy_member_source(&src, &dst).unwrap();

    // Verify the source is byte-identical
    assert_eq!(
        std::fs::read_to_string(src.join("package.json")).unwrap(),
        pkg_before
    );
    assert_eq!(
        std::fs::read_to_string(src.join(".env")).unwrap(),
        env_before
    );
    assert_eq!(
        std::fs::read_to_string(src.join("src").join("index.ts")).unwrap(),
        index_before
    );
}

#[test]
fn copy_member_source_errors_when_source_does_not_exist() {
    let tmp = tempfile::tempdir().unwrap();
    let absent = tmp.path().join("does-not-exist");
    let dst = tmp.path().join("output");

    let err = copy_member_source(&absent, &dst).unwrap_err();
    assert!(err.to_string().contains("does not exist"));
}

// ────────────────────────────────────────────────────────────────────
// deploy stays prod-only after `lpm install` learned to
// resolve devDependencies. `strip_dev_dependencies_from_deploy_manifest`
// is the load-bearing step that keeps dev-only packages (vitest, tsup,
// eslint, etc.) out of the deploy closure.
// ────────────────────────────────────────────────────────────────────

#[test]
fn strip_dev_dependencies_removes_section_entirely() {
    let tmp = tempfile::tempdir().unwrap();
    let output = tmp.path().to_path_buf();
    std::fs::write(
        output.join("package.json"),
        r#"{
            "name": "api",
            "version": "1.0.0",
            "dependencies": { "express": "^4.0.0" },
            "devDependencies": { "vitest": "^1.0.0", "tsup": "^8.0.0" }
        }"#,
    )
    .unwrap();

    let stripped = strip_dev_dependencies_from_deploy_manifest(&output).unwrap();

    assert_eq!(stripped, 2, "both vitest and tsup should be counted");

    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(output.join("package.json")).unwrap())
            .unwrap();
    assert!(
        after.get("devDependencies").is_none(),
        "devDependencies key must be gone, not just emptied"
    );
    // dependencies must be preserved byte-for-byte
    assert_eq!(
        after["dependencies"]["express"].as_str(),
        Some("^4.0.0"),
        "stripping devDeps must not touch dependencies"
    );
}

#[test]
fn strip_dev_dependencies_is_noop_when_section_absent() {
    let tmp = tempfile::tempdir().unwrap();
    let output = tmp.path().to_path_buf();
    let original = r#"{
            "name": "api",
            "version": "1.0.0",
            "dependencies": { "express": "^4.0.0" }
        }"#;
    std::fs::write(output.join("package.json"), original).unwrap();

    let stripped = strip_dev_dependencies_from_deploy_manifest(&output).unwrap();

    assert_eq!(stripped, 0);
    // No-op case must leave the bytes untouched — important for preserving
    // hand-authored formatting when nothing needed to change.
    assert_eq!(
        std::fs::read_to_string(output.join("package.json")).unwrap(),
        original
    );
}

#[test]
fn strip_dev_dependencies_is_noop_when_section_empty() {
    let tmp = tempfile::tempdir().unwrap();
    let output = tmp.path().to_path_buf();
    let original = r#"{
            "name": "api",
            "version": "1.0.0",
            "dependencies": { "express": "^4.0.0" },
            "devDependencies": {}
        }"#;
    std::fs::write(output.join("package.json"), original).unwrap();

    let stripped = strip_dev_dependencies_from_deploy_manifest(&output).unwrap();

    assert_eq!(stripped, 0);
    // Empty section is treated as "nothing to do" — the bytes stay.
    assert_eq!(
        std::fs::read_to_string(output.join("package.json")).unwrap(),
        original
    );
}

#[test]
fn strip_dev_dependencies_breaks_hardlink_to_protect_source() {
    // As for the workspace-protocol rewrite: a hard-linked output manifest
    // must not carry the strip into the source.
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source");
    let output = tmp.path().join("output");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::create_dir_all(&output).unwrap();

    let source_manifest = source.join("package.json");
    let output_manifest = output.join("package.json");
    let original = r#"{
            "name": "api",
            "version": "1.0.0",
            "dependencies": { "express": "^4.0.0" },
            "devDependencies": { "vitest": "^1.0.0" }
        }"#;
    std::fs::write(&source_manifest, original).unwrap();
    // Force a hardlink — `copy_member_source` would have done this
    // naturally when source and output live on the same filesystem.
    std::fs::hard_link(&source_manifest, &output_manifest).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let source_inode_before = source_manifest.metadata().unwrap();
        let output_inode_before = output_manifest.metadata().unwrap();
        assert_eq!(
            source_inode_before.ino(),
            output_inode_before.ino(),
            "setup precondition: source and output must share an inode"
        );
    }

    let stripped = strip_dev_dependencies_from_deploy_manifest(&output).unwrap();
    assert_eq!(stripped, 1);

    // 1. The source manifest is byte-identical — the hardlink was
    //    broken BEFORE the write.
    assert_eq!(
        std::fs::read_to_string(&source_manifest).unwrap(),
        original,
        "source manifest must be byte-identical after deploy strip"
    );

    // 2. The output manifest IS modified — devDeps gone, deps preserved.
    let after_output: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&output_manifest).unwrap()).unwrap();
    assert!(after_output.get("devDependencies").is_none());
    assert_eq!(
        after_output["dependencies"]["express"].as_str(),
        Some("^4.0.0")
    );

    // 3. The two paths now point at DIFFERENT inodes — proof the
    //    hardlink was actually broken, not merely avoided via copy.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_ne!(
            source_manifest.metadata().unwrap().ino(),
            output_manifest.metadata().unwrap().ino(),
            "hardlink must be broken by strip — otherwise any future \
             modification risks leaking into the source"
        );
    }
}

#[test]
fn strip_dev_dependencies_preserves_other_dep_sections() {
    let tmp = tempfile::tempdir().unwrap();
    let output = tmp.path().to_path_buf();
    std::fs::write(
        output.join("package.json"),
        r#"{
            "name": "api",
            "version": "1.0.0",
            "dependencies": { "express": "^4.0.0" },
            "devDependencies": { "vitest": "^1.0.0" },
            "peerDependencies": { "react": "^18.0.0" },
            "optionalDependencies": { "fsevents": "^2.0.0" }
        }"#,
    )
    .unwrap();

    strip_dev_dependencies_from_deploy_manifest(&output).unwrap();

    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(output.join("package.json")).unwrap())
            .unwrap();
    assert!(after.get("devDependencies").is_none());
    assert_eq!(after["dependencies"]["express"].as_str(), Some("^4.0.0"));
    assert_eq!(
        after["peerDependencies"]["react"].as_str(),
        Some("^18.0.0"),
        "peerDependencies must survive — only devDependencies are prod-stripped"
    );
    assert_eq!(
        after["optionalDependencies"]["fsevents"].as_str(),
        Some("^2.0.0"),
        "optionalDependencies must survive — only devDependencies are prod-stripped"
    );
}

/// A deploy ships the `lpm.json` a publish would, whether or not `files`
/// selects it, and never rewrites the source through a hard link.
#[test]
fn copy_member_source_ships_the_lpm_json_a_publish_ships() {
    let source_lpm_json = r#"{"vault":"vlt_fixture","vaultSync":{"personalVersion":3},"tasks":{"build":{"command":"tsc"}}}"#;
    for files in [Some(json!(["index.js"])), None] {
        let source = tempfile::tempdir().unwrap();
        let mut manifest = json!({"name": "app", "version": "1.0.0"});
        if let Some(files) = &files {
            manifest["files"] = files.clone();
        }
        std::fs::write(source.path().join("package.json"), manifest.to_string()).unwrap();
        std::fs::write(source.path().join("index.js"), "module.exports = 1\n").unwrap();
        std::fs::write(source.path().join("lpm.json"), source_lpm_json).unwrap();
        let output = tempfile::tempdir().unwrap();

        copy_member_source(source.path(), output.path()).unwrap();

        let shipped: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(output.path().join("lpm.json")).unwrap())
                .unwrap();
        assert_eq!(
            shipped,
            json!({"tasks": {"build": {"command": "tsc"}}}),
            "files = {files:?}"
        );
        assert_eq!(
            std::fs::read_to_string(source.path().join("lpm.json")).unwrap(),
            source_lpm_json
        );
    }
}

#[test]
fn the_deploy_secret_scan_reads_what_the_deploy_copies_and_nothing_it_withholds() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("member");
    let key = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n";
    for (path, content) in [
        ("package.json", r#"{"name":"pkg","version":"1.0.0"}"#),
        ("index.js", "module.exports = 1;"),
        ("certs/server.key", key),
        ("assets/identity.bin", key),
        (".env.local", key),
        ("id_rsa", key),
        ("lpm.lock", key),
        ("node_modules/dep/key.pem", key),
    ] {
        let path = src.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    std::fs::write(
        src.join("lpm.json"),
        format!(r#"{{"x-note":"sk_live_{}"}}"#, "FAKEFAKEFAKEFAKEFAKE"),
    )
    .unwrap();

    let mut scan = super::secret_scan::DeploySecretScan::new();
    super::copy::select_member_source(&src, None, Some(&mut scan)).unwrap();

    let mut found = scan.found();
    found.sort_unstable();
    assert_eq!(
        found,
        [
            ("assets/identity.bin", "private_key_pkcs8"),
            ("certs/server.key", "private_key_pkcs8"),
            ("lpm.json", "stripe_live_secret"),
        ]
    );
}

#[test]
fn the_deploy_secret_scan_opens_shared_directories_once() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("member");
    let deep = src.join("dist/assets/chunks");
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(
        src.join("package.json"),
        r#"{"name":"pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    for index in 0..50 {
        std::fs::write(deep.join(format!("{index:02}.js")), "export default 1;").unwrap();
    }
    let source =
        crate::commands::publish_common::open_tarball_source_root(&src.canonicalize().unwrap())
            .unwrap();
    let mut opener = crate::commands::publish_common::SourceFileCursor::new(&source).unwrap();

    for index in 0..50 {
        let path = format!("dist/assets/chunks/{index:02}.js");
        opener.open(Path::new(&path), &path).unwrap();
    }

    assert_eq!(opener.parent_opens(), 3);
}

#[test]
fn the_deploy_secret_scan_has_no_byte_or_file_limit_of_publish_s() {
    let mut scan = super::secret_scan::DeploySecretScan::new();
    let directory = Path::new("/workspace/packages/api");
    let past_publish_s_limit = lpm_security::behavioral::secrets::SECRET_SCAN_MAX_BYTES + 1;

    scan.scan_file(
        "api",
        directory,
        "data/geo.json",
        &mut &b"{\"type\":\"FeatureCollection\"}"[..],
        past_publish_s_limit,
    )
    .unwrap();
    for index in 0..lpm_security::behavioral::secrets::SECRET_SCAN_MAX_FILES {
        scan.scan_file(
            "api",
            directory,
            &format!("assets/{index}.bin"),
            &mut &b""[..],
            0,
        )
        .unwrap();
    }

    assert!(scan.found().is_empty());
}

#[test]
fn a_file_that_changes_after_the_secret_scan_is_not_deployed() {
    use std::io::Write as _;
    let key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n";
    for change in [
        None,
        Some("replaced"),
        Some("rewritten"),
        Some("rewritten in place, its time set back"),
        Some("grown past what the scan read"),
        Some("lpm.json"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("member");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("package.json"),
            r#"{"name":"pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(src.join("index.js"), "module.exports = 1;").unwrap();
        std::fs::write(src.join("z.pem"), "not yet a key\n").unwrap();
        // Read only for a key at its start, which a longer file could hold.
        std::fs::write(src.join("assets.bin"), b"\x89PNG").unwrap();
        std::fs::write(src.join("lpm.json"), r#"{"x-note":"plain"}"#).unwrap();
        let mut scan = super::secret_scan::DeploySecretScan::new();
        let selection = super::copy::select_member_source(&src, None, Some(&mut scan)).unwrap();
        assert!(scan.found().is_empty());

        match change {
            Some("replaced") => {
                std::fs::write(src.join("z.pem.new"), key).unwrap();
                std::fs::rename(src.join("z.pem.new"), src.join("z.pem")).unwrap();
            }
            Some("rewritten") => {
                let mut file = std::fs::OpenOptions::new()
                    .append(true)
                    .open(src.join("z.pem"))
                    .unwrap();
                file.write_all(key.as_bytes()).unwrap();
            }
            Some("rewritten in place, its time set back") => {
                let path = src.join("z.pem");
                let scanned = std::fs::metadata(&path).unwrap().modified().unwrap();
                let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
                (&file).write_all(&key.as_bytes()[..14]).unwrap();
                file.set_modified(scanned).unwrap();
                assert_eq!(std::fs::metadata(&path).unwrap().len(), 14);
            }
            Some("grown past what the scan read") => {
                let mut file = std::fs::OpenOptions::new()
                    .append(true)
                    .open(src.join("assets.bin"))
                    .unwrap();
                file.write_all(key.as_bytes()).unwrap();
            }
            Some(_) => std::fs::write(
                src.join("lpm.json"),
                format!(r#"{{"x-note":"sk_live_{}"}}"#, "FAKEFAKEFAKEFAKEFAKE"),
            )
            .unwrap(),
            None => {}
        }
        let dst = tmp.path().join("output");
        let written = super::copy::write_member_source(&selection, &dst);

        let Some(change) = change else {
            written.unwrap();
            assert!(dst.join("z.pem").is_file());
            continue;
        };
        let error = written.unwrap_err().to_string();
        assert!(
            error.contains("changed while the deploy ran"),
            "{change}: {error}"
        );
        for written in ["z.pem", "assets.bin", "lpm.json"] {
            let placed = dst.join(written);
            assert!(
                !placed.exists() || std::fs::read(&placed).unwrap() != key.as_bytes(),
                "{change}: {written}"
            );
        }
        assert!(!dst.join("lpm.json").exists(), "{change}");
    }
}

/// A scanned file that is no longer a readable file when it is placed
/// fails the deploy promptly, and the output keeps nothing under its name.
#[cfg(unix)]
#[test]
fn a_file_that_is_no_longer_a_readable_file_after_the_scan_is_not_deployed() {
    use std::os::unix::fs::PermissionsExt as _;
    for change in ["a FIFO", "a link", "unreadable"] {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("member");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("package.json"),
            r#"{"name":"pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(src.join("server.pem"), "not a key\n").unwrap();
        let mut scan = super::secret_scan::DeploySecretScan::new();
        let selection = super::copy::select_member_source(&src, None, Some(&mut scan)).unwrap();
        let path = src.join("server.pem");
        match change {
            "a FIFO" => {
                std::fs::remove_file(&path).unwrap();
                let made = std::process::Command::new("mkfifo")
                    .arg(&path)
                    .status()
                    .unwrap();
                assert!(made.success());
            }
            "a link" => {
                let key = tmp.path().join("key.pem");
                std::fs::write(&key, "-----BEGIN PRIVATE KEY-----\n").unwrap();
                std::fs::remove_file(&path).unwrap();
                std::os::unix::fs::symlink(&key, &path).unwrap();
            }
            _ => std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap(),
        }
        if change == "unreadable" && std::fs::File::open(&path).is_ok() {
            // Root reads it anyway.
            continue;
        }
        let dst = tmp.path().join("output");

        let (sent, received) = std::sync::mpsc::channel();
        let output = dst.clone();
        std::thread::spawn(move || {
            let _ = sent.send(super::copy::write_member_source(&selection, &output));
        });
        let written = received
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("{change}: placement blocked"));

        let error = written.unwrap_err().to_string();
        assert!(
            error.contains("changed while the deploy ran"),
            "{change}: {error}"
        );
        assert!(
            std::fs::symlink_metadata(dst.join("server.pem")).is_err(),
            "{change}: the output kept the entry"
        );
    }
}

#[test]
fn a_member_replaced_after_its_files_were_chosen_is_not_copied() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("member");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("package.json"),
        r#"{"name":"pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(src.join("index.js"), "module.exports = 1;").unwrap();
    let selection = super::copy::select_member_source(&src, None, None).unwrap();
    // Another directory now stands where the chosen one was.
    std::fs::rename(&src, tmp.path().join("chosen")).unwrap();
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("package.json"),
        r#"{"name":"pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(src.join("index.js"), "module.exports = 2;").unwrap();
    let dst = tmp.path().join("output");

    let error = super::copy::write_member_source(&selection, &dst)
        .unwrap_err()
        .to_string();

    assert!(error.contains("changed while the deploy ran"), "{error}");
    assert!(!dst.exists());
}
