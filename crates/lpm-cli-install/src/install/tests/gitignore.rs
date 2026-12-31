use super::*;

#[test]
fn removes_the_blocks_install_appended_and_keeps_everything_else() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join(".gitignore"),
        "node_modules/\n\n# LPM wrapper tree (auto-generated)\n.lpm/wrappers/\n\n# LPM hoisted state (auto-generated)\n.lpm/hoisted/\ndist/\n\n# LPM Agent Skills (auto-generated)\n.lpm/skills/\n",
    )
    .unwrap();

    remove_legacy_gitignore_entries(dir.path(), true);

    assert_eq!(
        std::fs::read_to_string(dir.path().join(".gitignore")).unwrap(),
        "node_modules/\ndist/\n"
    );
}

#[test]
fn removes_a_gitignore_install_created_with_nothing_else_in_it() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join(".gitignore"),
        "# LPM wrapper tree\n.lpm/wrappers/\n\n# LPM hoisted state (auto-generated)\n.lpm/hoisted/\n",
    )
    .unwrap();

    remove_legacy_gitignore_entries(dir.path(), true);

    assert!(!dir.path().join(".gitignore").exists());
}

#[test]
fn keeps_the_same_entries_written_another_way() {
    let dir = tempfile::tempdir().unwrap();
    let content = ".lpm/skills/\n# my own note\n.lpm/wrappers/\n# LPM Agent Skills (auto-generated)\n.lpm/skills/extra\n";
    std::fs::write(dir.path().join(".gitignore"), content).unwrap();

    remove_legacy_gitignore_entries(dir.path(), true);

    assert_eq!(
        std::fs::read_to_string(dir.path().join(".gitignore")).unwrap(),
        content
    );
}

#[test]
fn removes_blocks_from_a_gitignore_with_crlf_line_endings() {
    assert_eq!(
        without_legacy_gitignore_blocks(
            b"target\r\n\r\n# LPM Agent Skills (auto-generated)\r\n.lpm/skills/\r\nout\r\n"
        ),
        Some(b"target\r\nout\r\n".to_vec())
    );
}

#[test]
fn a_gitignore_without_the_blocks_is_left_untouched() {
    assert_eq!(without_legacy_gitignore_blocks(b"node_modules/\n"), None);
    let dir = tempfile::tempdir().unwrap();

    remove_legacy_gitignore_entries(dir.path(), true);

    assert!(!dir.path().join(".gitignore").exists());
}

#[cfg(unix)]
#[test]
fn a_linked_gitignore_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("rules");
    std::fs::write(&target, "# LPM Agent Skills\n.lpm/skills/\n").unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join(".gitignore")).unwrap();

    remove_legacy_gitignore_entries(dir.path(), true);

    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "# LPM Agent Skills\n.lpm/skills/\n"
    );
}

#[test]
fn gitignore_covers_lpm_dir_tracks_patterns_and_negations() {
    assert!(gitignore_covers_lpm_dir("node_modules/\n.lpm/\n"));
    assert!(gitignore_covers_lpm_dir(".lpm\n"));
    assert!(gitignore_covers_lpm_dir("/.lpm/\n"));
    assert!(gitignore_covers_lpm_dir("**/.lpm/\n"));
    assert!(!gitignore_covers_lpm_dir("node_modules/\n# .lpm/\n"));
    assert!(!gitignore_covers_lpm_dir(".lpm/\n!.lpm/\n"));
    assert!(gitignore_covers_lpm_dir(".lpm/\n!.lpm/\n.lpm/\n"));
}

#[test]
fn ensure_gitignore_creates_file_and_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        ensure_gitignore_ignores_lpm(dir.path()).unwrap(),
        GitignoreUpdateStatus::Created
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join(".gitignore")).unwrap(),
        ".lpm/\n"
    );
    assert_eq!(
        ensure_gitignore_ignores_lpm(dir.path()).unwrap(),
        GitignoreUpdateStatus::Unchanged
    );
}

#[test]
fn ensure_gitignore_preserves_crlf_and_non_utf8_bytes() {
    let crlf_dir = tempfile::tempdir().unwrap();
    std::fs::write(crlf_dir.path().join(".gitignore"), "dist/\r\nnode_modules/").unwrap();
    assert_eq!(
        ensure_gitignore_ignores_lpm(crlf_dir.path()).unwrap(),
        GitignoreUpdateStatus::Updated
    );
    assert_eq!(
        std::fs::read_to_string(crlf_dir.path().join(".gitignore")).unwrap(),
        "dist/\r\nnode_modules/\r\n.lpm/\r\n"
    );

    // Non-UTF-8 bytes in existing `.gitignore` must be preserved verbatim.
    let raw_dir = tempfile::tempdir().unwrap();
    let initial: &[u8] = b"# caf\xE9\nnode_modules/\n";
    std::fs::write(raw_dir.path().join(".gitignore"), initial).unwrap();
    assert_eq!(
        ensure_gitignore_ignores_lpm(raw_dir.path()).unwrap(),
        GitignoreUpdateStatus::Updated
    );
    assert_eq!(
        std::fs::read(raw_dir.path().join(".gitignore")).unwrap(),
        b"# caf\xE9\nnode_modules/\n.lpm/\n"
    );
    assert!(root_gitignore_covers_lpm(raw_dir.path()));
    assert_eq!(
        ensure_gitignore_ignores_lpm(raw_dir.path()).unwrap(),
        GitignoreUpdateStatus::Unchanged
    );
}

#[test]
fn ensure_gitignore_skips_hardlinked_and_symlinked_files() {
    let dir = tempfile::tempdir().unwrap();
    let original = dir.path().join("original-ignore");
    std::fs::write(&original, "node_modules/\n").unwrap();
    std::fs::hard_link(&original, dir.path().join(".gitignore")).unwrap();
    assert_eq!(
        ensure_gitignore_ignores_lpm(dir.path()).unwrap(),
        GitignoreUpdateStatus::SkippedUnsafe
    );
    assert_eq!(
        std::fs::read_to_string(&original).unwrap(),
        "node_modules/\n"
    );

    #[cfg(unix)]
    {
        let sym_dir = tempfile::tempdir().unwrap();
        let outside = sym_dir.path().join("target-ignore");
        std::fs::write(&outside, "dist/\n").unwrap();
        std::os::unix::fs::symlink(&outside, sym_dir.path().join(".gitignore")).unwrap();
        assert_eq!(
            ensure_gitignore_ignores_lpm(sym_dir.path()).unwrap(),
            GitignoreUpdateStatus::SkippedSymlink
        );
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "dist/\n");
    }
}

#[test]
fn anchored_root_pattern_does_not_cover_nested_project_and_leading_space_is_literal() {
    // Leading whitespace is literal in Git ignore rules, while trailing unescaped spaces are trimmed.
    assert!(!gitignore_covers_lpm_dir(" .lpm/\n"));
    assert!(!gitignore_covers_lpm_dir("\t.lpm/\n"));
    assert!(!gitignore_covers_lpm_dir(".lpm/\\ \n"));
    assert!(gitignore_covers_lpm_dir(".lpm/   \n"));

    // Anchored patterns only apply in the same directory as the `.gitignore`.
    assert!(gitignore_covers_lpm_dir_bytes_scoped(b"/.lpm/\n", true));
    assert!(!gitignore_covers_lpm_dir_bytes_scoped(b"/.lpm/\n", false));
    assert!(gitignore_covers_lpm_dir_bytes_scoped(b".lpm/*\n", true));
    assert!(!gitignore_covers_lpm_dir_bytes_scoped(b".lpm/*\n", false));
    assert!(gitignore_covers_lpm_dir_bytes_scoped(b".lpm/\n", false));
    assert!(gitignore_covers_lpm_dir_bytes_scoped(b"**/.lpm/\n", false));

    // In a real repo layout, `/.lpm/` in `repo/.gitignore` covers `repo/.lpm/`
    // but NOT `repo/packages/app/.lpm/`.
    let repo = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(repo.path().join(".git")).unwrap();
    std::fs::write(repo.path().join(".gitignore"), "/.lpm/\n").unwrap();
    let app = repo.path().join("packages/app");
    std::fs::create_dir_all(&app).unwrap();
    assert!(project_lpm_covered_by_gitignore(repo.path()));
    assert!(!project_lpm_covered_by_gitignore(&app));

    // Unanchored `.lpm/` in `repo/.gitignore` DOES cover `repo/packages/app/.lpm/`.
    std::fs::write(repo.path().join(".gitignore"), ".lpm/\n").unwrap();
    assert!(project_lpm_covered_by_gitignore(&app));

    // Local `.gitignore` inside `repo/packages/app` covers `repo/packages/app/.lpm/`
    // even when `repo/.gitignore` only has anchored `/.lpm/`.
    std::fs::write(repo.path().join(".gitignore"), "/.lpm/\n").unwrap();
    assert!(!project_lpm_covered_by_gitignore(&app));
    std::fs::write(app.join(".gitignore"), ".lpm/\n").unwrap();
    assert_eq!(
        inspect_project_gitignore_coverage(&app),
        RootGitignoreCoverage::Covered
    );
}

#[test]
fn ancestor_project_specific_negation_uncovers_matching_subdirectory() {
    let repo = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(repo.path().join(".git")).unwrap();
    let pkg_a = repo.path().join("packages/a");
    let pkg_b = repo.path().join("packages/b");
    std::fs::create_dir_all(&pkg_a).unwrap();
    std::fs::create_dir_all(&pkg_b).unwrap();

    std::fs::write(repo.path().join(".gitignore"), ".lpm/\n!packages/a/.lpm/\n").unwrap();
    assert!(
        !project_lpm_covered_by_gitignore(&pkg_a),
        "!packages/a/.lpm/ must uncover packages/a/.lpm/"
    );
    assert!(
        project_lpm_covered_by_gitignore(&pkg_b),
        "!packages/a/.lpm/ must not affect sibling packages/b/.lpm/"
    );

    // Without trailing slash as well (`!packages/a/.lpm`).
    std::fs::write(repo.path().join(".gitignore"), ".lpm/\n!packages/a/.lpm\n").unwrap();
    assert!(!project_lpm_covered_by_gitignore(&pkg_a));
    assert!(project_lpm_covered_by_gitignore(&pkg_b));

    // Negated wildcards inside an already-excluded directory (`!packages/a/.lpm/*`
    // or `!packages/a/.lpm/**`) cannot re-include files in Git.
    std::fs::write(
        repo.path().join(".gitignore"),
        ".lpm/\n!packages/a/.lpm/*\n!packages/a/.lpm/**\n!.lpm/*\n!.lpm/**\n",
    )
    .unwrap();
    assert!(project_lpm_covered_by_gitignore(&pkg_a));
    assert!(project_lpm_covered_by_gitignore(repo.path()));
}

#[cfg(unix)]
#[test]
fn inspect_root_gitignore_coverage_reports_symlinked_gitignore_as_not_covering() {
    // Git ignores symlinked `.gitignore` files even when the target stays inside the repo.
    let repo = tempfile::tempdir().unwrap();
    let internal_target = repo.path().join("shared.gitignore");
    std::fs::write(&internal_target, "node_modules/\n.lpm/\n").unwrap();
    std::os::unix::fs::symlink(&internal_target, repo.path().join(".gitignore")).unwrap();
    assert_eq!(
        inspect_root_gitignore_coverage(repo.path()),
        RootGitignoreCoverage::Symlink
    );
    assert!(!root_gitignore_covers_lpm(repo.path()));

    // Symlink pointing outside the repo is also reported as Symlink (not Covered).
    let external = tempfile::tempdir().unwrap();
    let external_target = external.path().join("global.gitignore");
    std::fs::write(&external_target, "node_modules/\n.lpm/\n").unwrap();
    std::fs::remove_file(repo.path().join(".gitignore")).unwrap();
    std::os::unix::fs::symlink(&external_target, repo.path().join(".gitignore")).unwrap();
    assert_eq!(
        inspect_root_gitignore_coverage(repo.path()),
        RootGitignoreCoverage::Symlink
    );
    assert!(!root_gitignore_covers_lpm(repo.path()));
}

#[test]
fn migrate_legacy_wrapper_layout_wipes_legacy_state() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let layout = lpm_linker::LayoutPaths::for_project(p);
    // Populate legacy wrapper dir as if from a pre-existing install.
    let legacy = layout.isolated_legacy_wrapper_root().join("express@4.22.1");
    std::fs::create_dir_all(&legacy).unwrap();
    std::fs::write(legacy.join("marker"), b"x").unwrap();
    // New wrapper root is empty → migration is owed.
    assert!(layout.needs_layout_migration());

    migrate_legacy_wrapper_layout(p, true);

    assert!(
        !legacy.exists(),
        "legacy wrapper subtree should be removed by migration"
    );
    // Subsequent migration call is a no-op (idempotent).
    migrate_legacy_wrapper_layout(p, true);
}

#[test]
fn migrate_legacy_wrapper_layout_noop_when_not_owed() {
    // No legacy state → migration is a no-op; the helper must
    // not create directories or otherwise touch the project.
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    migrate_legacy_wrapper_layout(p, true);
    assert!(
        !p.join("node_modules").exists(),
        "no-migration path must not synthesize node_modules/"
    );
    assert!(
        !p.join(".lpm").exists(),
        "no-migration path must not synthesize .lpm/"
    );
}

#[test]
fn migrate_legacy_wrapper_layout_noop_when_both_populated() {
    // Mid-migration mixed state — the gate is "legacy populated
    // AND new empty"; with both populated, the predicate returns
    // false and the helper takes the no-op path. Real
    // convergence of this state happens via a normal `lpm install`
    // re-run.
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let layout = lpm_linker::LayoutPaths::for_project(p);
    let legacy = layout.isolated_legacy_wrapper_root().join("express@4.22.1");
    let new = layout.isolated_wrapper_root().join("express@4.22.1");
    std::fs::create_dir_all(&legacy).unwrap();
    std::fs::create_dir_all(&new).unwrap();

    migrate_legacy_wrapper_layout(p, true);

    // Both states intact — helper didn't fire.
    assert!(legacy.exists());
    assert!(new.exists());
}

// ── Hoisted-symmetry — legacy hoisted-state migration ────────────

#[test]
fn migrate_legacy_wrapper_layout_wipes_legacy_hoisted_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let layout = lpm_linker::LayoutPaths::for_project(p);
    let nm = p.join("node_modules");
    std::fs::create_dir_all(&nm).unwrap();
    // Legacy hoisted state: metadata sidecar in node_modules/.
    let legacy_metadata = layout.hoisted_legacy_metadata_path();
    std::fs::write(&legacy_metadata, b"{}").unwrap();
    // Migration is owed (legacy present, new absent).
    assert!(layout.needs_layout_migration());

    migrate_legacy_wrapper_layout(p, true);

    assert!(
        !legacy_metadata.exists(),
        "legacy metadata sidecar should be removed"
    );
}

#[test]
fn migrate_legacy_wrapper_layout_wipes_legacy_hoisted_nested_root() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let layout = lpm_linker::LayoutPaths::for_project(p);
    let nm = p.join("node_modules");
    std::fs::create_dir_all(&nm).unwrap();
    // Legacy hoisted state: BOTH metadata AND nested fallback
    // populated (the harder migration case).
    std::fs::write(layout.hoisted_legacy_metadata_path(), b"{}").unwrap();
    let legacy_nested = layout.hoisted_legacy_nested_root().join("debug");
    std::fs::create_dir_all(&legacy_nested).unwrap();
    std::fs::write(legacy_nested.join("package.json"), b"{}").unwrap();

    migrate_legacy_wrapper_layout(p, true);

    assert!(
        !layout.hoisted_legacy_metadata_path().exists(),
        "legacy metadata sidecar should be removed"
    );
    assert!(
        !layout.hoisted_legacy_nested_root().exists(),
        "legacy nested root should be removed"
    );
}

#[test]
fn migrate_legacy_wrapper_layout_handles_both_legacy_layouts_simultaneously() {
    // The catastrophic mixed-legacy case: a project that somehow
    // ended up with BOTH legacy isolated wrapper state AND
    // legacy hoisted state. Both must be wiped.
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let layout = lpm_linker::LayoutPaths::for_project(p);
    std::fs::create_dir_all(p.join("node_modules")).unwrap();

    let legacy_iso = layout.isolated_legacy_wrapper_root().join("express@4.22.1");
    std::fs::create_dir_all(&legacy_iso).unwrap();
    std::fs::write(layout.hoisted_legacy_metadata_path(), b"{}").unwrap();

    migrate_legacy_wrapper_layout(p, true);

    assert!(!legacy_iso.exists(), "legacy isolated wrapper wiped");
    assert!(
        !layout.hoisted_legacy_metadata_path().exists(),
        "legacy hoisted metadata wiped",
    );
}

#[test]
fn migrate_legacy_wrapper_layout_hoisted_only_with_nested_does_not_emit_isolated_notice() {
    // invariant: a hoisted-only legacy project with at least
    // one transitive conflict has `node_modules/.lpm/nested/<pkg>/`
    // populated. Previously, the migration helper keyed off
    // `legacy_isolated_root.exists()`, which returned true (the
    // `.lpm/` parent exists) and emitted a spurious "migrating
    // wrapper layout" notice for hoisted-only users.
    //
    // Post-fix, the isolated branch gates on
    // `legacy_isolated_root_has_wrapper_segments()` so the
    // hoisted-only state takes the hoisted branch path
    // exclusively. This test pins the predicate behavior — we
    // can't easily capture stdout in unit tests, but we CAN
    // assert the predicate that drives the notice.
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let layout = lpm_linker::LayoutPaths::for_project(p);
    std::fs::create_dir_all(p.join("node_modules")).unwrap();
    // Legacy hoisted state — metadata sidecar + nested fallback dir.
    std::fs::write(layout.hoisted_legacy_metadata_path(), b"{}").unwrap();
    let nested = layout.hoisted_legacy_nested_root().join("debug");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(nested.join("package.json"), b"{}").unwrap();

    // Public union predicate fires (legacy hoisted is owed migration).
    assert!(layout.needs_layout_migration());
    // BUT the isolated-branch predicate must NOT fire — the only
    // entries under `node_modules/.lpm/` are `nested/`, which is
    // hoisted state.
    assert!(
        !layout.legacy_isolated_root_has_wrapper_segments(),
        "hoisted-only legacy project must not register as isolated"
    );

    migrate_legacy_wrapper_layout(p, true);

    // Hoisted half wiped (metadata + nested gone).
    assert!(!layout.hoisted_legacy_metadata_path().exists());
    assert!(!layout.hoisted_legacy_nested_root().exists());
}

#[test]
fn migrate_legacy_wrapper_layout_noop_when_only_new_hoisted_present() {
    // Already-migrated hoisted user — must not re-fire migration.
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let layout = lpm_linker::LayoutPaths::for_project(p);
    std::fs::create_dir_all(layout.hoisted_root()).unwrap();
    std::fs::write(layout.hoisted_metadata_path(), b"{}").unwrap();
    assert!(!layout.needs_layout_migration());

    migrate_legacy_wrapper_layout(p, true);

    // New metadata still present, no legacy paths created.
    assert!(layout.hoisted_metadata_path().exists());
    assert!(!layout.hoisted_legacy_metadata_path().exists());
}

#[test]
fn gitignore_tracks_directory_and_contents_exclusion_independently() {
    assert!(
        !gitignore_covers_lpm_dir(".lpm/*\n!.lpm/*\n"),
        "negated wildcard after contents-only rule re-includes files in Git"
    );
    assert!(
        !gitignore_covers_lpm_dir("**/.lpm/**\n!**/.lpm/**\n"),
        "negated unanchored recursive wildcard clears contents-only exclusion"
    );
    assert!(
        gitignore_covers_lpm_dir(".lpm/\n!.lpm/*\n"),
        "negated wildcard cannot re-include files inside an excluded directory"
    );
    assert!(
        gitignore_covers_lpm_dir(".lpm/*\n!.lpm/\n"),
        "negated directory rule does not clear a contents-only wildcard"
    );
}
