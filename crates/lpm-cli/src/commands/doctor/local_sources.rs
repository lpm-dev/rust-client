use std::path::Path;

use lpm_resolver::{Specifier, SpecifierParseError};

use crate::commands::install::{LinkFolder, link_target};
use crate::doctor_catalog;

use super::check::Check;

/// Verify every `file:` and `link:`
/// dep in package.json points at a usable local source.
///
/// What's reported:
/// - **Pass** when every local-source dep resolves to a valid target
///   (regular file for file: tarballs, directory containing
///   package.json for file: directory deps, any directory for link:).
/// - **Fail** for paths that don't exist or are unreadable —
///   `lpm install` would error at the manifest boundary; doctor
///   surfaces it pre-install so users can fix the package.json.
/// - **Warn** instead for a missing `link:` folder, which the virtual
///   store links before it exists (a **Fail** under store v1).
/// - **Fail** for a bare `file:` or `link:`, which names no path.
/// - **Fail** for `file:` directory targets without `package.json`.
/// - **Fail** for `link:` targets that resolve to a regular file, or
///   whose path goes through one (link: requires a directory).
/// - **Fail** for exotic file types (devices, sockets) — same as
///   the manifest-boundary error in `pre_resolve_non_registry_deps`.
///
/// Each problem produces a separate Check entry so `--fix` /
/// human output / JSON all surface the per-dep detail. No
/// network or extraction work is done — just stat() per dep.
///
/// Returns an empty Vec when there are NO file:/link: deps (the
/// common case for non-monorepo projects). The doctor output stays
/// uncluttered.
pub(super) fn check_local_source_paths(
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
) -> Vec<Check> {
    check_local_source_paths_for_store(
        project_dir,
        package,
        lpm_store::StoreVersion::from_env().uses_virtual_store(),
    )
}

fn check_local_source_paths_for_store(
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
    virtual_store: bool,
) -> Vec<Check> {
    let mut checks = Vec::new();
    for (deps, optional) in [
        (&package.dependencies, false),
        (&package.dev_dependencies, false),
        (&package.peer_dependencies, false),
        (&package.optional_dependencies, true),
    ] {
        for (name, spec) in deps {
            // Parsed as install parses it: a `file:` names a tarball or a
            // directory, a `link:` a directory.
            let (kind_label, expected_dir, path) = match Specifier::parse(spec) {
                Ok(Specifier::File { path }) => ("file:", false, path),
                Ok(Specifier::Link { path }) => ("link:", true, path),
                Err(
                    error @ (SpecifierParseError::FileEmptyPath
                    | SpecifierParseError::LinkEmptyPath),
                ) => {
                    checks.push(Check::fail(
                        &doctor_catalog::LOCAL_SOURCE_EMPTY_PATH,
                        &format!("`{name}`: `{spec}` names no path ({error}) — install will error"),
                    ));
                    continue;
                }
                _ => continue,
            };
            let path_str = path.as_str();
            let abs = project_dir.join(path_str);
            match std::fs::metadata(&abs) {
                Ok(meta) if meta.is_dir() => {
                    // A copied directory needs its package.json; a linked
                    // one is linked as it is.
                    if !expected_dir && !abs.join("package.json").is_file() {
                        checks.push(Check::fail(
                            &doctor_catalog::LOCAL_SOURCE_DIR_NO_PKG,
                            &format!(
                                "`{name}`: {kind_label}{path_str} resolves to a directory \
                                 without package.json — install will error",
                            ),
                        ));
                    } else {
                        checks.push(Check::pass(
                            &doctor_catalog::LOCAL_SOURCE_DIR_OK,
                            &format!("`{name}`: {kind_label}{path_str} (directory)"),
                        ));
                    }
                }
                Ok(meta) if meta.is_file() => {
                    if expected_dir {
                        // link: requires a directory.
                        checks.push(Check::fail(
                            &doctor_catalog::LOCAL_SOURCE_LINK_TO_FILE,
                            &format!(
                                "`{name}`: {kind_label}{path_str} resolves to a regular file; \
                                 link: requires a directory. Use file:./<name>.tgz \
                                 for tarballs",
                            ),
                        ));
                    } else {
                        checks.push(Check::pass(
                            &doctor_catalog::LOCAL_SOURCE_TARBALL_OK,
                            &format!("`{name}`: {kind_label}{path_str} (tarball)"),
                        ));
                    }
                }
                Ok(_) => {
                    checks.push(Check::fail(
                        &doctor_catalog::LOCAL_SOURCE_INVALID_TYPE,
                        &format!(
                            "`{name}`: {kind_label}{path_str} resolves to neither a regular \
                             file nor a directory (device/socket/etc.) — install \
                             will error",
                        ),
                    ));
                }
                // Judged as install judges a `link:` it can't stat: a folder
                // yet to come, or a path through a file, which Unix reports as
                // not a directory and Windows as not found.
                Err(error)
                    if expected_dir
                        && matches!(
                            error.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                        ) =>
                {
                    checks.push(match link_target(&abs) {
                        Ok(LinkFolder::Folder(_)) => Check::pass(
                            &doctor_catalog::LOCAL_SOURCE_DIR_OK,
                            &format!("`{name}`: {kind_label}{path_str} (directory)"),
                        ),
                        Ok(LinkFolder::Missing(_)) if virtual_store => Check::warn(
                            &doctor_catalog::LOCAL_SOURCE_LINK_MISSING,
                            &format!(
                                "`{name}`: {kind_label}{path_str} does not exist yet; install \
                                 links it anyway and it resolves once the folder is there",
                            ),
                        ),
                        Ok(LinkFolder::Missing(_)) if optional => Check::warn(
                            &doctor_catalog::LOCAL_SOURCE_LINK_MISSING,
                            &format!(
                                "`{name}`: {kind_label}{path_str} does not exist; store v1 \
                                 can't link a missing folder, so install skips this optional \
                                 dependency",
                            ),
                        ),
                        Ok(LinkFolder::Missing(_)) => Check::fail(
                            &doctor_catalog::LOCAL_SOURCE_LINK_MISSING,
                            &format!(
                                "`{name}`: {kind_label}{path_str} does not exist; store v1 \
                                 can't link a missing folder — install will error",
                            ),
                        ),
                        Err(error) if error.kind() == std::io::ErrorKind::NotADirectory => {
                            Check::fail(
                                &doctor_catalog::LOCAL_SOURCE_LINK_TO_FILE,
                                &format!(
                                    "`{name}`: {kind_label}{path_str} goes through a regular \
                                     file, so no folder can be there; link: requires a \
                                     directory — install will error",
                                ),
                            )
                        }
                        Err(error) => unreadable(name, kind_label, path_str, &error),
                    });
                }
                Err(error) => checks.push(unreadable(name, kind_label, path_str, &error)),
            }
        }
    }
    checks
}

fn unreadable(name: &str, kind_label: &str, path_str: &str, error: &std::io::Error) -> Check {
    Check::fail(
        &doctor_catalog::LOCAL_SOURCE_UNREADABLE,
        &format!(
            "`{name}`: {kind_label}{path_str} is unreadable: {error}. Check the path in package.json"
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor_catalog::Severity;

    fn check_local_source_paths(project_dir: &Path) -> Vec<Check> {
        let package = lpm_workspace::read_package_json(&project_dir.join("package.json")).unwrap();
        super::check_local_source_paths(project_dir, &package)
    }

    fn write_pkg_json(dir: &Path, content: &str) {
        std::fs::write(dir.join("package.json"), content).unwrap();
    }

    #[test]
    fn check_local_source_paths_returns_empty_for_no_local_deps() {
        // Project with only registry deps → empty Vec, doctor stays
        // quiet about the file:/link: feature surface.
        let dir = tempfile::tempdir().unwrap();
        write_pkg_json(
            dir.path(),
            r#"{"name":"app","dependencies":{"lodash":"^4.0.0"}}"#,
        );
        let checks = check_local_source_paths(dir.path());
        assert!(checks.is_empty());
    }

    #[test]
    fn check_local_source_paths_passes_valid_directory_dep() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("packages").join("local-thing");
        std::fs::create_dir_all(&local).unwrap();
        std::fs::write(
            local.join("package.json"),
            br#"{"name":"local-thing","version":"1.0.0"}"#,
        )
        .unwrap();
        write_pkg_json(
            dir.path(),
            r#"{"name":"app","dependencies":{"local-thing":"file:./packages/local-thing"}}"#,
        );

        let checks = check_local_source_paths(dir.path());
        assert_eq!(checks.len(), 1);
        assert!(checks[0].passed);
        assert!(matches!(checks[0].severity, Severity::Pass));
        assert!(checks[0].detail.contains("directory"));
    }

    #[test]
    fn check_local_source_paths_passes_valid_tarball_dep() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("foo.tgz"), b"fake tarball").unwrap();
        write_pkg_json(
            dir.path(),
            r#"{"name":"app","dependencies":{"foo":"file:./foo.tgz"}}"#,
        );

        let checks = check_local_source_paths(dir.path());
        assert_eq!(checks.len(), 1);
        assert!(checks[0].passed);
        assert!(checks[0].detail.contains("tarball"));
    }

    #[test]
    fn check_local_source_paths_fails_missing_path() {
        let dir = tempfile::tempdir().unwrap();
        write_pkg_json(
            dir.path(),
            r#"{"name":"app","dependencies":{"missing":"file:./does-not-exist"}}"#,
        );

        let checks = check_local_source_paths(dir.path());
        assert_eq!(checks.len(), 1);
        assert!(matches!(checks[0].severity, Severity::Fail));
        assert!(checks[0].detail.contains("unreadable"));
        assert!(checks[0].detail.contains("file:./does-not-exist"));
    }

    #[test]
    fn check_local_source_paths_fails_directory_without_package_json() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("packages").join("no-manifest");
        std::fs::create_dir_all(&local).unwrap();
        write_pkg_json(
            dir.path(),
            r#"{"name":"app","dependencies":{"broken":"file:./packages/no-manifest"}}"#,
        );

        let checks = check_local_source_paths(dir.path());
        assert_eq!(checks.len(), 1);
        assert!(matches!(checks[0].severity, Severity::Fail));
        assert!(checks[0].detail.contains("without package.json"));
    }

    #[test]
    fn check_local_source_paths_fails_link_pointing_at_regular_file() {
        // link: requires a directory; pointing at a tarball is a
        // user error caught at install time. Doctor surfaces it
        // pre-install with an actionable hint.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("foo.tgz"), b"fake").unwrap();
        write_pkg_json(
            dir.path(),
            r#"{"name":"app","dependencies":{"bad":"link:./foo.tgz"}}"#,
        );

        let checks = check_local_source_paths(dir.path());
        assert_eq!(checks.len(), 1);
        assert!(matches!(checks[0].severity, Severity::Fail));
        assert!(checks[0].detail.contains("link:"));
        assert!(checks[0].detail.contains("regular file"));
    }

    #[test]
    fn a_link_folder_without_package_json_passes_and_a_missing_one_warns_under_the_virtual_store() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("assets")).unwrap();
        write_pkg_json(
            dir.path(),
            r#"{"name":"app","dependencies":{"assets":"link:./assets","later":"link:./later"}}"#,
        );
        let package = lpm_workspace::read_package_json(&dir.path().join("package.json")).unwrap();
        let by_code = |virtual_store: bool| {
            let mut checks =
                super::check_local_source_paths_for_store(dir.path(), &package, virtual_store);
            checks.sort_by_key(|check| check.code());
            checks
                .into_iter()
                .map(|check| (check.code(), check.severity))
                .collect::<Vec<_>>()
        };

        assert_eq!(
            by_code(true),
            [
                ("local_source_dir_ok", Severity::Pass),
                ("local_source_link_missing", Severity::Warn),
            ]
        );
        assert_eq!(
            by_code(false),
            [
                ("local_source_dir_ok", Severity::Pass),
                ("local_source_link_missing", Severity::Fail),
            ],
            "store v1 links a folder's files, so it needs the folder"
        );
    }

    #[test]
    fn a_link_through_a_regular_file_fails_as_a_link_to_a_file_under_every_store() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("plain.txt"), b"a file").unwrap();
        write_pkg_json(
            dir.path(),
            r#"{"name":"app","dependencies":{"bad":"link:./plain.txt/inside"}}"#,
        );
        let package = lpm_workspace::read_package_json(&dir.path().join("package.json")).unwrap();

        for virtual_store in [true, false] {
            let checks =
                super::check_local_source_paths_for_store(dir.path(), &package, virtual_store);
            assert_eq!(checks.len(), 1, "virtual store {virtual_store}");
            let check = &checks[0];
            assert_eq!(
                (check.code(), check.severity),
                ("local_source_link_to_file", Severity::Fail),
                "virtual store {virtual_store}: {}",
                check.detail
            );
            assert!(
                check.detail.contains("through a regular file")
                    && check.detail.contains("link: requires a directory"),
                "{}",
                check.detail
            );
        }
    }

    #[test]
    fn a_local_source_without_a_path_fails_as_install_refuses_it() {
        let dir = tempfile::tempdir().unwrap();
        write_pkg_json(
            dir.path(),
            r#"{"name":"app","dependencies":{"copied":"file:","linked":"link:"}}"#,
        );

        let mut checks = check_local_source_paths(dir.path());
        checks.sort_by_key(|check| check.code());
        assert_eq!(
            checks
                .iter()
                .map(|check| (check.code(), check.severity))
                .collect::<Vec<_>>(),
            [
                ("local_source_empty_path", Severity::Fail),
                ("local_source_empty_path", Severity::Fail),
            ],
            "{:?}",
            checks.iter().map(|check| &check.detail).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_missing_optional_link_folder_only_warns_under_store_v1_as_install_skips_it() {
        let dir = tempfile::tempdir().unwrap();
        write_pkg_json(
            dir.path(),
            r#"{"name":"app","optionalDependencies":{"later":"link:./later"}}"#,
        );
        let package = lpm_workspace::read_package_json(&dir.path().join("package.json")).unwrap();

        for virtual_store in [true, false] {
            let checks =
                super::check_local_source_paths_for_store(dir.path(), &package, virtual_store);
            assert_eq!(checks.len(), 1);
            assert_eq!(
                (checks[0].code(), checks[0].severity),
                ("local_source_link_missing", Severity::Warn),
                "virtual store {virtual_store}: {}",
                checks[0].detail
            );
        }
    }

    #[test]
    fn check_local_source_paths_passes_valid_link_dep() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("shared").join("util");
        std::fs::create_dir_all(&local).unwrap();
        std::fs::write(
            local.join("package.json"),
            br#"{"name":"util","version":"0.1.0"}"#,
        )
        .unwrap();
        write_pkg_json(
            dir.path(),
            r#"{"name":"app","dependencies":{"util":"link:./shared/util"}}"#,
        );

        let checks = check_local_source_paths(dir.path());
        assert_eq!(checks.len(), 1);
        assert!(checks[0].passed);
    }

    #[test]
    fn check_local_source_paths_reports_multiple_deps_separately() {
        // A mix of pass + fail produces one Check entry per dep so
        // each is individually visible/actionable in doctor output.
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("good");
        std::fs::create_dir_all(&good).unwrap();
        std::fs::write(
            good.join("package.json"),
            br#"{"name":"good","version":"1.0.0"}"#,
        )
        .unwrap();
        write_pkg_json(
            dir.path(),
            r#"{
                "name":"app",
                "dependencies":{
                    "good":"file:./good",
                    "missing":"file:./does-not-exist",
                    "lodash":"^4.0.0"
                }
            }"#,
        );

        let checks = check_local_source_paths(dir.path());
        // 2 file: deps → 2 Check entries; lodash registry → ignored.
        assert_eq!(checks.len(), 2);
        let pass_count = checks.iter().filter(|c| c.passed).count();
        let fail_count = checks
            .iter()
            .filter(|c| matches!(c.severity, Severity::Fail))
            .count();
        assert_eq!(pass_count, 1);
        assert_eq!(fail_count, 1);
    }

    #[test]
    fn check_local_source_paths_walks_all_dep_field_kinds() {
        // dependencies, devDependencies, peerDependencies,
        // optionalDependencies all walked. Each surfaces if it has
        // a file:/link: spec.
        let dir = tempfile::tempdir().unwrap();
        for name in ["a", "b", "c", "d"] {
            let pkg = dir.path().join(name);
            std::fs::create_dir_all(&pkg).unwrap();
            std::fs::write(
                pkg.join("package.json"),
                format!(r#"{{"name":"{name}","version":"1.0.0"}}"#),
            )
            .unwrap();
        }
        write_pkg_json(
            dir.path(),
            r#"{
                "name":"app",
                "dependencies":{"a":"file:./a"},
                "devDependencies":{"b":"file:./b"},
                "peerDependencies":{"c":"file:./c"},
                "optionalDependencies":{"d":"file:./d"}
            }"#,
        );

        let checks = check_local_source_paths(dir.path());
        assert_eq!(checks.len(), 4, "all dep field kinds must surface");
    }
}
