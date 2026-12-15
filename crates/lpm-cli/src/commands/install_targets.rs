//! — shared target resolution for `lpm install` and
//! `lpm uninstall`.
//!
//! Both commands need to answer the same question: **which `package.json`
//! file(s) should I modify, and where should the install pipeline run for
//! each one?**
//!
//! The answer depends on:
//! 1. Whether we're inside a workspace
//! 2. Whether `--filter <expr>` was passed (one or more times)
//! 3. Whether `-w` / `--workspace-root` was passed
//! 4. Where the cwd is relative to the workspace (member dir vs root)
//! 5. Whether the user is adding/removing packages or just refreshing
//!
//! This module owns the precedence rules and returns a single
//! [`InstallTargets`] struct that the caller iterates over.
//!
//! ## Per-target install root
//!
//! the install pipeline runs **once
//! per target manifest, at that manifest's parent directory**. This was
//! initially designed as "one install at the workspace root" but that was
//! incorrect — LPM uses per-directory lockfiles and per-directory
//! `node_modules`, so a workspace-root install never picks up member-only
//! dependencies. The corrected model: each target manifest's parent IS the
//! install root for that target. Callers iterate.
//!
//! Use [`install_root_for`] to get the per-target install root.

use lpm_common::LpmError;
use lpm_task::graph::WorkspaceGraph;
use std::path::{Path, PathBuf};

/// The result of resolving CLI flags into a concrete set of `package.json`
/// files to operate on. Each target's install root is its manifest's parent
/// directory — see the module docs and [`install_root_for`].
#[derive(Debug, Clone)]
pub struct InstallTargets {
    /// Absolute paths to the `package.json` files that should be modified.
    /// One entry for `-w`, one for `cd member && lpm install`, one or more
    /// for `--filter`. Empty for the `--filter` no-match case (callers
    /// surface this via `--fail-if-no-match` semantics).
    pub member_manifests: Vec<PathBuf>,

    /// True when the operation will modify more than one `package.json`.
    /// Used by `install`/`uninstall` to gate the multi-target summary line
    /// and (in JSON mode) the JSON-Lines output format.
    pub multi_member: bool,
}

/// Return the install root for a single target manifest.
///
/// LPM uses per-directory lockfiles + `node_modules`, so the install pipeline
/// for a given `package.json` runs in that file's parent directory. For a
/// member manifest at `packages/web/package.json`, the install root is
/// `packages/web/`. For the workspace root manifest at
/// `<workspace>/package.json`, the install root is `<workspace>/`.
///
/// This is the per-target replacement for the old `InstallTargets.install_root`
/// field that incorrectly assumed a single workspace-wide install root.
pub fn install_root_for(manifest: &Path) -> &Path {
    manifest
        .parent()
        .expect("manifest path must have a parent directory")
}

/// Resolve install/uninstall targets from CLI flags.
///
/// See the module-level docs for the precedence rules. The behavior matrix
/// is reproduced as a table here for quick reference. Each result row lists
/// the resolved `member_manifests` — the install root for a given manifest
/// is always its parent directory, obtained via [`install_root_for`].
///
/// | Workspace? | `-w`? | `--filter`? | cwd location | Result |
/// |---|---|---|---|---|
/// | no  | -   | -   | anywhere       | `members = [cwd/package.json]` (standalone) |
/// | no  | yes | -   | anywhere       | error: `-w` requires workspace |
/// | no  | -   | yes | anywhere       | error: `--filter` requires workspace |
/// | yes | yes | -   | anywhere       | `members = [workspace_root/package.json]` |
/// | yes | -   | yes | anywhere       | `members = FilterEngine` result (may be 0..N) |
/// | yes | -   | -   | inside member  | `members = [current_member/package.json]` |
/// | yes | -   | -   | in a folder of a member with its own package.json the workspace doesn't declare | error: run in the member, or use `--filter` / `-w` |
/// | yes | -   | -   | at root        | error: ambiguous (only when `has_packages == true`) |
///
/// The argument parser rejects `-w` together with a filter, so no caller
/// passes both.
///
/// **Special case:** the ambiguous workspace-root error only fires when
/// the user is adding/removing packages. Bare `lpm install` (refresh from
/// `package.json`) is allowed at the workspace root with no flags.
///
/// **Empty filter result:** if `--filter` is supplied but the engine returns
/// no matches, this function returns an `InstallTargets` with an empty
/// `member_manifests` Vec. The caller decides how to surface that — typically
/// via a `--fail-if-no-match` flag mirroring.
pub fn resolve_install_targets(
    cwd: &Path,
    filters: &[String],
    filter_prod: &[String],
    changed_files_ignore_pattern: &[String],
    test_pattern: &[String],
    workspace_root_flag: bool,
    has_packages: bool,
) -> Result<InstallTargets, LpmError> {
    debug_assert!(
        !workspace_root_flag
            || (filters.is_empty()
                && filter_prod.is_empty()
                && changed_files_ignore_pattern.is_empty()
                && test_pattern.is_empty()),
        "the argument parser rejects `-w` with a workspace filter"
    );

    // ── Detect workspace ─────────────────────────────────────────────────
    let workspace = lpm_workspace::discover_workspace(cwd)
        .map_err(|e| LpmError::Workspace(format!("workspace discovery failed: {e}")))?;

    // ── Branch A: not in a workspace ─────────────────────────────────────
    let Some(workspace) = workspace else {
        if workspace_root_flag {
            return Err(LpmError::Workspace(
                "`-w` requires a workspace. The current directory is a standalone project — \
                 just run `lpm install` without `-w` to operate on the local package.json."
                    .into(),
            ));
        }
        if !filters.is_empty()
            || !filter_prod.is_empty()
            || !changed_files_ignore_pattern.is_empty()
            || !test_pattern.is_empty()
        {
            return Err(LpmError::Workspace(
                "`--filter` requires a workspace. This also applies to `--filter-prod`, \
                 `--changed-files-ignore-pattern`, and `--test-pattern`. The current directory \
                 is a standalone project. Run from inside a workspace, or omit filters for a regular install."
                    .into(),
            ));
        }
        // Standalone project: use cwd's package.json. This is the
        // pre-existing behavior, unchanged.
        let manifest = cwd.join("package.json");
        return Ok(InstallTargets {
            member_manifests: vec![manifest],
            multi_member: false,
        });
    };

    // ── Branch B: inside a workspace ─────────────────────────────────────

    // -w → workspace root manifest
    if workspace_root_flag {
        let root_manifest = workspace.root.join("package.json");
        return Ok(InstallTargets {
            member_manifests: vec![root_manifest],
            multi_member: false,
        });
    }

    // --filter / --filter-prod → consume the shared FilterEngine
    if !filters.is_empty() || !filter_prod.is_empty() {
        let graph = WorkspaceGraph::from_workspace(&workspace);

        let selected_set = crate::workspace_select::select_workspace_target_set(
            &graph,
            &workspace.root,
            filters,
            filter_prod,
            changed_files_ignore_pattern,
            test_pattern,
            false,
            "main",
        )?;
        let selected = topologically_sorted_selection(&graph, &selected_set);

        let member_manifests: Vec<PathBuf> = selected
            .iter()
            .map(|&id| graph.members[id].path.join("package.json"))
            .collect();

        let multi_member = member_manifests.len() > 1;
        return Ok(InstallTargets {
            member_manifests,
            multi_member,
        });
    }

    // No -w, no --filter → use cwd location to disambiguate
    let cwd_canonical = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
    let workspace_root_canonical = workspace
        .root
        .canonicalize()
        .unwrap_or_else(|_| workspace.root.clone());

    // The workspace member that is cwd, or else the one whose folder holds
    // it. An exact member wins over a member whose folder holds it. Each
    // member path is resolved once.
    let member_canonical_path = |m: &lpm_workspace::WorkspaceMember| {
        m.path.canonicalize().unwrap_or_else(|_| m.path.clone())
    };
    let members: Vec<(&lpm_workspace::WorkspaceMember, PathBuf)> = workspace
        .members
        .iter()
        .map(|m| (m, member_canonical_path(m)))
        .collect();
    let exact_member = members.iter().find(|(_, path)| cwd_canonical == *path);
    // Of the members whose folder holds cwd, the deepest one: a nested
    // member's folder is also inside the outer member's.
    let containing_member = exact_member.or_else(|| {
        members
            .iter()
            .filter(|(_, path)| cwd_canonical.starts_with(path))
            .max_by_key(|(_, path)| path.components().count())
    });

    // A folder inside a member with a package.json of its own, which the
    // workspace doesn't declare, such as the member's publish directory, is
    // neither the member nor a workspace project; so is any folder below it.
    // Adding to or removing from the member from there would change a
    // manifest the command doesn't run in, so say where to run it instead.
    if let Some((member, member_path)) = containing_member
        && exact_member.is_none()
        && let Some(project) = undeclared_project_between(&cwd_canonical, member_path)
    {
        // The folder with the package.json, which can be above cwd, named
        // as cwd names it.
        let levels_up = cwd_canonical
            .components()
            .count()
            .saturating_sub(project.components().count());
        let project = cwd
            .is_absolute()
            .then(|| cwd.ancestors().nth(levels_up))
            .flatten()
            .unwrap_or(&project);
        return Err(LpmError::Workspace(format!(
            "{} has a package.json of its own inside workspace member {}, but the workspace \
             doesn't declare it. Run the command in {}, select projects with `--filter` or `-w`, \
             or add the folder to the workspace's packages.",
            project.display(),
            member.package.name.as_deref().unwrap_or("(unnamed)"),
            member.path.display(),
        )));
    }

    if let Some((member, _)) = containing_member {
        let member_manifest = member.path.join("package.json");
        return Ok(InstallTargets {
            member_manifests: vec![member_manifest],
            multi_member: false,
        });
    }

    // We're at the workspace root (cwd matches workspace root or is some
    // unrelated subdir of it). With packages → ambiguous error. Without
    // packages → bare refresh, target = root.
    if cwd_canonical == workspace_root_canonical {
        if has_packages {
            return Err(LpmError::Ambiguous(
                "workspace root: `lpm install <pkg>` (or uninstall) here needs to know WHERE to \
                 add the package. Use one of:\n  \
                 - `-w` to add to the root package.json itself\n  \
                 - `--filter <member>` to add to a specific workspace member\n  \
                 - `cd packages/<member>` and run again"
                    .into(),
            ));
        }
        // Bare `lpm install` at workspace root: refresh from root package.json.
        let root_manifest = workspace.root.join("package.json");
        return Ok(InstallTargets {
            member_manifests: vec![root_manifest],
            multi_member: false,
        });
    }

    // We're somewhere inside the workspace tree but not in any member dir
    // (e.g., a tools/ subdir, or .git/). Treat this like the workspace root
    // case: ambiguous when packages are passed, otherwise refresh from root.
    if has_packages {
        return Err(LpmError::Workspace(format!(
            "the current directory {cwd:?} is inside the workspace but not in any member package. \
             Use `-w` to target the workspace root, `--filter <member>` to target a specific member, \
             or `cd` into a member directory."
        )));
    }
    let root_manifest = workspace.root.join("package.json");
    Ok(InstallTargets {
        member_manifests: vec![root_manifest],
        multi_member: false,
    })
}

/// The nearest folder from `cwd` up to, but not including, the member folder
/// `member` that holds a package.json: a project the workspace doesn't
/// declare, inside the member.
fn undeclared_project_between(cwd: &Path, member: &Path) -> Option<PathBuf> {
    cwd.ancestors()
        .take_while(|dir| *dir != member && dir.starts_with(member))
        .find(|dir| dir.join("package.json").is_file())
        .map(Path::to_path_buf)
}

fn topologically_sorted_selection(
    graph: &WorkspaceGraph,
    selected: &std::collections::HashSet<usize>,
) -> Vec<usize> {
    match graph.topological_levels() {
        Ok(levels) => levels
            .iter()
            .flat_map(|level| level.iter().filter(|id| selected.contains(id)).copied())
            .collect(),
        Err(_) => {
            let mut ids: Vec<usize> = selected.iter().copied().collect();
            ids.sort_unstable();
            ids
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    fn resolve_install_targets(
        cwd: &Path,
        filters: &[String],
        workspace_root_flag: bool,
        has_packages: bool,
    ) -> Result<InstallTargets, LpmError> {
        super::resolve_install_targets(
            cwd,
            filters,
            &[],
            &[],
            &[],
            workspace_root_flag,
            has_packages,
        )
    }

    /// Build a synthetic on-disk workspace at `root`. Each member is
    /// `(name, path_segments)` — `path_segments` is joined under the root
    /// to form the member dir.
    fn write_workspace(root: &Path, members: &[(&str, &str)]) {
        fs::create_dir_all(root).unwrap();
        let workspace_globs: Vec<String> = members
            .iter()
            .map(|(_, path)| (*path).to_string())
            .collect();
        let root_pkg = json!({
            "name": "monorepo",
            "private": true,
            "workspaces": workspace_globs,
        });
        fs::write(
            root.join("package.json"),
            serde_json::to_string_pretty(&root_pkg).unwrap(),
        )
        .unwrap();

        for (name, path) in members {
            let dir = root.join(path);
            fs::create_dir_all(&dir).unwrap();
            let pkg = json!({
                "name": name,
                "version": "0.0.0",
            });
            fs::write(
                dir.join("package.json"),
                serde_json::to_string_pretty(&pkg).unwrap(),
            )
            .unwrap();
        }
    }

    #[test]
    fn a_project_in_a_members_folder_the_workspace_does_not_declare_is_refused_with_guidance() {
        let tmp = tempfile::tempdir().unwrap();
        write_workspace(tmp.path(), &[("lib", "packages/lib")]);
        let dist = tmp.path().join("packages/lib/dist");
        fs::create_dir_all(&dist).unwrap();
        fs::write(dist.join("package.json"), r#"{ "name": "lib-dist" }"#).unwrap();

        let error = resolve_install_targets(&dist, &[], false, true)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("doesn't declare it") && error.contains("--filter"),
            "{error}"
        );
        // From a folder below it, the message names the folder with the
        // package.json.
        let esm = dist.join("esm");
        fs::create_dir_all(&esm).unwrap();
        let error = resolve_install_targets(&esm, &[], false, true)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(&format!("{} has a package.json", dist.display())),
            "{error}"
        );
        // `-w` still targets the root.
        let targets = resolve_install_targets(&dist, &[], true, true).unwrap();
        assert_eq!(
            targets.member_manifests,
            vec![tmp.path().join("package.json")]
        );

        // A folder inside the member without a manifest of its own still
        // targets the member.
        let src = tmp.path().join("packages/lib/src");
        fs::create_dir_all(&src).unwrap();
        let targets = resolve_install_targets(&src, &[], false, true).unwrap();
        assert_eq!(
            targets.member_manifests,
            vec![tmp.path().join("packages/lib/package.json")]
        );
    }

    #[test]
    fn inside_a_nested_member_the_deepest_member_holding_cwd_counts() {
        let tmp = tempfile::tempdir().unwrap();
        write_workspace(
            tmp.path(),
            &[("lib", "packages/lib"), ("lib-sub", "packages/lib/z-sub")],
        );
        let sub = tmp.path().join("packages/lib/z-sub");

        // A folder without a manifest of its own targets the nested member.
        let src = sub.join("src");
        fs::create_dir_all(&src).unwrap();
        let targets = resolve_install_targets(&src, &[], false, true).unwrap();
        assert_eq!(targets.member_manifests, vec![sub.join("package.json")]);

        // A folder with one the workspace doesn't declare is pointed at the
        // nested member, not the outer one.
        let dist = sub.join("dist");
        fs::create_dir_all(&dist).unwrap();
        fs::write(dist.join("package.json"), r#"{ "name": "sub-dist" }"#).unwrap();
        let error = resolve_install_targets(&dist, &[], false, true)
            .unwrap_err()
            .to_string();
        assert!(error.contains("lib-sub"), "{error}");
        assert!(error.contains(&sub.display().to_string()), "{error}");
    }

    #[test]
    fn a_member_inside_another_members_folder_is_its_own_target() {
        let tmp = tempfile::tempdir().unwrap();
        // Discovery lists `packages/lib` before `packages/lib/z-sub`, whose
        // folder it holds.
        write_workspace(
            tmp.path(),
            &[("lib", "packages/lib"), ("lib-sub", "packages/lib/z-sub")],
        );
        let workspace = lpm_workspace::discover_workspace(tmp.path())
            .unwrap()
            .unwrap();
        let names: Vec<_> = workspace
            .members
            .iter()
            .filter_map(|member| member.package.name.as_deref())
            .collect();
        assert_eq!(names, ["lib", "lib-sub"], "the outer member comes first");
        let sub = tmp.path().join("packages/lib/z-sub");

        let targets = resolve_install_targets(&sub, &[], false, true).unwrap();
        assert_eq!(targets.member_manifests, vec![sub.join("package.json")]);
    }

    /// Build a standalone (non-workspace) project at `root` with a single
    /// package.json.
    fn write_standalone(root: &Path) {
        fs::create_dir_all(root).unwrap();
        let pkg = json!({
            "name": "solo",
            "version": "0.0.0",
        });
        fs::write(
            root.join("package.json"),
            serde_json::to_string_pretty(&pkg).unwrap(),
        )
        .unwrap();
    }

    // ── Decision matrix cell 1: standalone, no flags ──────────────────────

    #[test]
    fn standalone_no_flags_targets_cwd_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        write_standalone(tmp.path());

        let targets = resolve_install_targets(tmp.path(), &[], false, true).unwrap();

        assert_eq!(
            targets.member_manifests,
            vec![tmp.path().join("package.json")]
        );
        // Per-target install root: parent of the manifest = the cwd itself
        assert_eq!(install_root_for(&targets.member_manifests[0]), tmp.path());
        assert!(!targets.multi_member);
    }

    // ── Decision matrix cell 2: standalone + -w → error ───────────────────

    #[test]
    fn standalone_with_w_flag_hard_errors() {
        let tmp = tempfile::tempdir().unwrap();
        write_standalone(tmp.path());

        let err = resolve_install_targets(tmp.path(), &[], true, true).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("`-w` requires a workspace"),
            "expected -w workspace error, got: {msg}"
        );
    }

    // ── Decision matrix cell 3: standalone + --filter → error ─────────────

    #[test]
    fn standalone_with_filter_flag_hard_errors() {
        let tmp = tempfile::tempdir().unwrap();
        write_standalone(tmp.path());

        let err =
            resolve_install_targets(tmp.path(), &["foo".to_string()], false, true).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("`--filter` requires a workspace"),
            "expected --filter workspace error, got: {msg}"
        );
    }

    // ── Decision matrix cell 5: workspace + -w → root manifest ────────────

    #[test]
    fn workspace_with_w_flag_targets_root_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        write_workspace(
            tmp.path(),
            &[("foo", "packages/foo"), ("bar", "packages/bar")],
        );

        let targets = resolve_install_targets(tmp.path(), &[], true, true).unwrap();

        assert_eq!(targets.member_manifests.len(), 1);
        assert_eq!(targets.member_manifests[0], tmp.path().join("package.json"));
        // -w → install root is the workspace root (= manifest's parent)
        assert_eq!(install_root_for(&targets.member_manifests[0]), tmp.path());
        assert!(!targets.multi_member);
    }

    // ── Decision matrix cell 6: workspace + --filter → engine result ──────

    #[test]
    fn workspace_with_filter_uses_engine_to_select_single_member() {
        let tmp = tempfile::tempdir().unwrap();
        write_workspace(
            tmp.path(),
            &[("foo", "packages/foo"), ("bar", "packages/bar")],
        );

        let targets =
            resolve_install_targets(tmp.path(), &["foo".to_string()], false, true).unwrap();

        assert_eq!(targets.member_manifests.len(), 1);
        assert!(
            targets.member_manifests[0].ends_with("packages/foo/package.json"),
            "expected packages/foo/package.json, got: {:?}",
            targets.member_manifests[0]
        );
        assert!(!targets.multi_member);
    }

    #[test]
    fn workspace_with_filter_glob_selects_multiple_members() {
        let tmp = tempfile::tempdir().unwrap();
        write_workspace(
            tmp.path(),
            &[
                ("ui-button", "packages/ui-button"),
                ("ui-card", "packages/ui-card"),
                ("auth", "packages/auth"),
            ],
        );

        let targets =
            resolve_install_targets(tmp.path(), &["ui-*".to_string()], false, true).unwrap();

        assert_eq!(targets.member_manifests.len(), 2);
        assert!(targets.multi_member);
        let manifest_strings: Vec<String> = targets
            .member_manifests
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect();
        assert!(manifest_strings.iter().any(|s| s.contains("ui-button")));
        assert!(manifest_strings.iter().any(|s| s.contains("ui-card")));
        assert!(!manifest_strings.iter().any(|s| s.contains("auth")));
    }

    #[test]
    fn workspace_with_filter_no_match_returns_empty_targets_not_error() {
        // The "no match" path returns `Ok` with an empty Vec — caller decides
        // whether to escalate via --fail-if-no-match. Mirrors D3.
        let tmp = tempfile::tempdir().unwrap();
        write_workspace(tmp.path(), &[("foo", "packages/foo")]);

        let targets =
            resolve_install_targets(tmp.path(), &["does-not-exist".to_string()], false, true)
                .unwrap();

        assert!(targets.member_manifests.is_empty());
        assert!(!targets.multi_member);
    }

    #[test]
    fn workspace_with_invalid_filter_syntax_hard_errors() {
        let tmp = tempfile::tempdir().unwrap();
        write_workspace(tmp.path(), &[("foo", "packages/foo")]);

        let err =
            resolve_install_targets(tmp.path(), &["foo!bar".to_string()], false, true).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("invalid --filter"));
    }

    // ── Decision matrix cell 7: workspace, no flags, inside member ────────

    #[test]
    fn workspace_no_flags_inside_member_targets_current_member() {
        let tmp = tempfile::tempdir().unwrap();
        write_workspace(
            tmp.path(),
            &[("foo", "packages/foo"), ("bar", "packages/bar")],
        );

        // Cwd is INSIDE packages/foo
        let cwd = tmp.path().join("packages").join("foo");
        let targets = resolve_install_targets(&cwd, &[], false, true).unwrap();

        assert_eq!(targets.member_manifests.len(), 1);
        assert!(targets.member_manifests[0].ends_with("packages/foo/package.json"));
        // Install root is the MEMBER dir, not the
        // workspace root. LPM uses per-directory lockfiles + node_modules,
        // so member-targeted installs must run their pipeline at the member.
        let expected = tmp.path().join("packages").join("foo");
        let actual = install_root_for(&targets.member_manifests[0]);
        assert_eq!(
            actual.canonicalize().unwrap(),
            expected.canonicalize().unwrap()
        );
        assert!(!targets.multi_member);
    }

    #[test]
    fn workspace_no_flags_inside_nested_subdir_of_member_still_targets_member() {
        // User runs `lpm install foo` from packages/foo/src/, not from packages/foo/
        let tmp = tempfile::tempdir().unwrap();
        write_workspace(tmp.path(), &[("foo", "packages/foo")]);
        let nested = tmp.path().join("packages").join("foo").join("src");
        fs::create_dir_all(&nested).unwrap();

        let targets = resolve_install_targets(&nested, &[], false, true).unwrap();

        assert_eq!(targets.member_manifests.len(), 1);
        assert!(targets.member_manifests[0].ends_with("packages/foo/package.json"));
    }

    #[test]
    fn workspace_no_flags_chooses_the_deepest_containing_member() {
        let tmp = tempfile::tempdir().unwrap();
        write_workspace(
            tmp.path(),
            &[
                ("parent", "packages/parent"),
                ("nested", "packages/parent/examples/nested"),
            ],
        );
        let cwd = tmp.path().join("packages/parent/examples/nested/Sources");
        fs::create_dir_all(&cwd).unwrap();

        let targets = resolve_install_targets(&cwd, &[], false, true).unwrap();

        assert_eq!(targets.member_manifests.len(), 1);
        assert!(
            targets.member_manifests[0].ends_with("packages/parent/examples/nested/package.json"),
            "resolved the wrong containing member: {:?}",
            targets.member_manifests
        );
    }

    // ── Decision matrix cell 8: workspace, no flags, at root, with packages ──

    #[test]
    fn workspace_no_flags_at_root_with_packages_hard_errors_with_guidance() {
        let tmp = tempfile::tempdir().unwrap();
        write_workspace(tmp.path(), &[("foo", "packages/foo")]);

        let err = resolve_install_targets(tmp.path(), &[], false, true).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.starts_with("ambiguous name: workspace root: `lpm install <pkg>`"),
            "{msg}"
        );
        assert!(msg.contains("`-w`"));
        assert!(msg.contains("`--filter"));
    }

    // ── Special case: bare refresh at workspace root is allowed ────────────

    #[test]
    fn workspace_no_flags_at_root_no_packages_targets_root_for_refresh() {
        // `lpm install` (no args) at the workspace root is the canonical
        // refresh-from-package.json operation. Must NOT error.
        let tmp = tempfile::tempdir().unwrap();
        write_workspace(tmp.path(), &[("foo", "packages/foo")]);

        let targets = resolve_install_targets(tmp.path(), &[], false, false).unwrap();

        assert_eq!(targets.member_manifests.len(), 1);
        assert_eq!(targets.member_manifests[0], tmp.path().join("package.json"));
    }

    #[test]
    fn workspace_no_flags_in_unrelated_subdir_no_packages_refreshes_root() {
        // User runs `lpm install` from a tools/ subdir that isn't a member.
        // Bare refresh should still work.
        let tmp = tempfile::tempdir().unwrap();
        write_workspace(tmp.path(), &[("foo", "packages/foo")]);
        let tools = tmp.path().join("tools");
        fs::create_dir_all(&tools).unwrap();

        let targets = resolve_install_targets(&tools, &[], false, false).unwrap();
        assert_eq!(targets.member_manifests.len(), 1);
        assert_eq!(targets.member_manifests[0], tmp.path().join("package.json"));
    }

    #[test]
    fn workspace_no_flags_in_unrelated_subdir_with_packages_hard_errors() {
        // Same situation but the user is trying to ADD a package — that
        // should still error because we don't know which member they want.
        let tmp = tempfile::tempdir().unwrap();
        write_workspace(tmp.path(), &[("foo", "packages/foo")]);
        let tools = tmp.path().join("tools");
        fs::create_dir_all(&tools).unwrap();

        let err = resolve_install_targets(&tools, &[], false, true).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("inside the workspace but not in any member package"));
    }

    // ── -w override from inside a member dir ──────────────────────────────

    #[test]
    fn workspace_w_flag_from_inside_member_still_targets_root() {
        // Important: `cd packages/foo && lpm install bar -w` adds bar to the
        // root package.json, not to foo's. The -w flag is an explicit override.
        let tmp = tempfile::tempdir().unwrap();
        write_workspace(tmp.path(), &[("foo", "packages/foo")]);
        let foo = tmp.path().join("packages").join("foo");

        let targets = resolve_install_targets(&foo, &[], true, true).unwrap();

        assert_eq!(targets.member_manifests.len(), 1);
        assert_eq!(targets.member_manifests[0], tmp.path().join("package.json"));
    }

    #[test]
    fn workspace_filter_from_inside_member_targets_filter_result_not_current_member() {
        // Same idea: cd into a member dir but pass --filter with a different
        // member's name. The filter wins.
        let tmp = tempfile::tempdir().unwrap();
        write_workspace(
            tmp.path(),
            &[("foo", "packages/foo"), ("bar", "packages/bar")],
        );
        let foo = tmp.path().join("packages").join("foo");

        let targets = resolve_install_targets(&foo, &["bar".to_string()], false, true).unwrap();

        assert_eq!(targets.member_manifests.len(), 1);
        assert!(targets.member_manifests[0].ends_with("packages/bar/package.json"));
    }

    // ── Per-target install root invariant ────────────────────────

    #[test]
    fn install_root_for_returns_manifest_parent_directory() {
        // The install root for any target manifest is its parent directory.
        // LPM uses per-directory lockfiles + node_modules, so the install
        // pipeline runs at the manifest's parent, not at some shared root.
        use std::path::PathBuf;
        let manifest = PathBuf::from("/workspace/packages/web/package.json");
        assert_eq!(
            install_root_for(&manifest),
            std::path::Path::new("/workspace/packages/web")
        );

        let root_manifest = PathBuf::from("/workspace/package.json");
        assert_eq!(
            install_root_for(&root_manifest),
            std::path::Path::new("/workspace")
        );
    }

    #[test]
    fn workspace_filter_install_root_is_member_dir_not_workspace_root() {
        // When --filter targets a member, the install root for that target is
        // the member's dir, NOT the
        // workspace root. The old (incorrect) implementation set
        // install_root to workspace_root and tripped the empty-deps
        // early-return on workspaces with no root dependencies.
        let tmp = tempfile::tempdir().unwrap();
        write_workspace(
            tmp.path(),
            &[("app", "packages/app"), ("core", "packages/core")],
        );

        let targets =
            resolve_install_targets(tmp.path(), &["app".to_string()], false, true).unwrap();

        assert_eq!(targets.member_manifests.len(), 1);
        let install_root = install_root_for(&targets.member_manifests[0]);
        assert_eq!(
            install_root.canonicalize().unwrap(),
            tmp.path()
                .join("packages")
                .join("app")
                .canonicalize()
                .unwrap(),
            "filtered install must run at the member dir, not the workspace root"
        );
        // Negative assertion: it must NOT be the workspace root.
        assert_ne!(
            install_root.canonicalize().unwrap(),
            tmp.path().canonicalize().unwrap(),
            "regression guard: install_root must not equal workspace root for filtered installs"
        );
    }
}
