use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use lpm_common::LpmError;
use lpm_workspace::PackageJson;

thread_local! {
    static STAGED_DECLARED_DEPS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

struct StagedDeclaredDepsGuard {
    previous: Vec<String>,
}

impl Drop for StagedDeclaredDepsGuard {
    fn drop(&mut self) {
        let previous = std::mem::take(&mut self.previous);
        STAGED_DECLARED_DEPS.with(|cell| {
            *cell.borrow_mut() = previous;
        });
    }
}

/// Scope additional dependency names from an unpublished in-memory staged
/// manifest so `strictDeps: "strict"` treats newly added packages as declared
/// before `package.json` is written to disk.
pub(super) fn with_staged_declared_deps<T>(names: &[String], f: impl FnOnce() -> T) -> T {
    if names.is_empty() {
        return f();
    }
    let previous = STAGED_DECLARED_DEPS.with(|cell| {
        let mut slot = cell.borrow_mut();
        let prev = slot.clone();
        slot.extend(names.iter().cloned());
        prev
    });
    let _guard = StagedDeclaredDepsGuard { previous };
    f()
}

pub(super) fn is_test_source_path(rel_path: &Path) -> bool {
    if rel_path.is_absolute() {
        return false;
    }
    for component in rel_path.components() {
        if let std::path::Component::Normal(segment) = component {
            let lower = segment.to_string_lossy().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "test"
                    | "tests"
                    | "__tests__"
                    | "spec"
                    | "__mocks__"
                    | "__fixtures__"
                    | "e2e"
                    | "cypress"
                    | "playwright"
            ) {
                return true;
            }
        }
    }
    rel_path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .is_some_and(|name| {
            name.contains(".test.")
                || name.contains(".spec.")
                || name.contains(".e2e.")
                || name.contains(".stories.")
                || name.starts_with("setup-tests.")
                || name.starts_with("setuptests.")
                || name.starts_with("vitest.setup.")
                || name.starts_with("jest.setup.")
                || name.starts_with("test-utils.")
                || name.starts_with("testutils.")
        })
}

pub(super) fn is_project_test_source_path(project_dir: &Path, file_path: &Path) -> bool {
    let rel_path = if let Ok(rel) = file_path.strip_prefix(project_dir) {
        rel
    } else if file_path.is_relative() {
        file_path
    } else {
        // Never inspect ancestor path components outside `project_dir`.
        return false;
    };
    is_test_source_path(rel_path)
}

pub(super) fn filter_imports_for_check<'a>(
    project_dir: &Path,
    package: &PackageJson,
    extra_declared: &HashSet<&str>,
    imports: &'a [crate::intelligence::SourceImport],
) -> Cow<'a, [crate::intelligence::SourceImport]> {
    let allow_vscode_host = package.engines.contains_key("vscode");
    if !allow_vscode_host && extra_declared.is_empty() {
        return Cow::Borrowed(imports);
    }
    Cow::Owned(
        imports
            .iter()
            .filter(|import| {
                let Some(name) = import.package_name.as_deref() else {
                    return true;
                };
                if allow_vscode_host && name == "vscode" {
                    return false;
                }
                !(extra_declared.contains(name)
                    && is_project_test_source_path(project_dir, import.file.as_ref()))
            })
            .cloned()
            .collect(),
    )
}

pub(super) fn check(
    project_dir: &Path,
    package: &PackageJson,
    extra_declared_deps: &[String],
) -> Result<Option<Vec<crate::intelligence::SourceImport>>, LpmError> {
    let mode = package
        .lpm
        .as_ref()
        .and_then(|config| config.strict_deps.as_deref())
        .unwrap_or("warn");
    match mode {
        "warn" | "loose" => return Ok(None),
        "strict" => {}
        _ => {
            return Err(LpmError::PackageJson(
                "package.json > lpm > strictDeps: expected one of: strict, warn, loose".into(),
            ));
        }
    }

    // Source edits do not invalidate install-state caches, so this gate must run
    // before any freshness or offline return.
    let imports =
        crate::intelligence::scan_source_imports_checked(project_dir).map_err(|error| {
            LpmError::Io(std::io::Error::new(
                error.kind(),
                format!(
                    "lpm.strictDeps could not finish checking {}: {error}",
                    project_dir.display()
                ),
            ))
        })?;
    let staged_declared: Vec<String> = STAGED_DECLARED_DEPS.with(|cell| cell.borrow().clone());
    let mut declared: HashSet<&str> = package
        .dependencies
        .keys()
        .chain(package.dev_dependencies.keys())
        .chain(package.optional_dependencies.keys())
        .chain(package.peer_dependencies.keys())
        .chain(staged_declared.iter())
        .map(String::as_str)
        .collect();
    if package.engines.contains_key("vscode") {
        declared.insert("vscode");
    }
    let extra_declared: HashSet<&str> = extra_declared_deps.iter().map(String::as_str).collect();
    let excluded: HashSet<&str> = package.name.as_deref().into_iter().collect();
    let empty_installed = HashSet::new();
    let imports_to_check =
        filter_imports_for_check(project_dir, package, &extra_declared, &imports);
    let analysis = crate::intelligence::analyze_phantom_deps_from_imports(
        &imports_to_check,
        &declared,
        &excluded,
        &empty_installed,
    );
    let missing: BTreeMap<&str, &crate::intelligence::PhantomImport> = analysis
        .phantom_imports
        .iter()
        .map(|phantom| (phantom.package_name.as_str(), phantom))
        .collect();
    if missing.is_empty() {
        return Ok(Some(imports));
    }
    let mut message = format!(
        "lpm.strictDeps=strict: {} undeclared package import(s) in {}",
        missing.len(),
        project_dir.display()
    );
    for (name, phantom) in missing.iter().take(10) {
        use std::fmt::Write;
        let file = phantom
            .file
            .strip_prefix(project_dir)
            .unwrap_or(phantom.file.as_path());
        let _ = write!(message, "\n  {name} ({}:{})", file.display(), phantom.line);
    }
    if missing.len() > 10 {
        use std::fmt::Write;
        let _ = write!(message, "\n  ... and {} more", missing.len() - 10);
    }
    message.push_str("\nDeclare these dependencies in package.json or correct the imports.");
    Err(LpmError::InstallPolicy(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_deps_allows_vscode_host_module_and_deploy_test_imports_but_rejects_prod_imports() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/extension.js"),
            "const vscode = require('vscode');\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/extension.test.js"),
            "import { expect } from 'vitest';\n",
        )
        .unwrap();
        let pkg: PackageJson = serde_json::from_str(
            r#"{"name":"ext","engines":{"vscode":"^1.90.0"},"lpm":{"strictDeps":"strict"}}"#,
        )
        .unwrap();

        let ok = check(dir.path(), &pkg, &["vitest".to_string()]);
        assert!(
            ok.is_ok(),
            "vscode host module and deploy-stripped test devDep should pass strictDeps: {ok:?}"
        );

        std::fs::write(
            dir.path().join("src/runtime.js"),
            "import { expect } from 'vitest';\n",
        )
        .unwrap();
        let err = check(dir.path(), &pkg, &["vitest".to_string()]).unwrap_err();
        assert!(
            err.to_string().contains("vitest"),
            "production import of stripped devDep must still fail strictDeps: {err}"
        );
    }

    #[test]
    fn project_test_path_ignores_ancestor_directories_and_matches_setup_and_fixture_files() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("tests").join("my-app");
        let other_root = root.path().join("other-root");
        assert!(!is_project_test_source_path(
            &project,
            &project.join("src/index.ts")
        ));
        // When strip_prefix fails on a mismatched absolute path, never fall back
        // to inspecting ancestor components like `<tempdir>/tests/...`.
        assert!(!is_project_test_source_path(
            &other_root,
            &project.join("src/index.ts")
        ));
        assert!(!is_test_source_path(
            &root.path().join("tests/src/index.ts")
        ));

        for test_file in [
            "src/setup-tests.ts",
            "src/setupTests.js",
            "vitest.setup.ts",
            "jest.setup.js",
            "src/test-utils.tsx",
            "src/Button.stories.tsx",
            "src/__fixtures__/seed.ts",
        ] {
            assert!(
                is_project_test_source_path(&project, &project.join(test_file)),
                "expected {test_file} to be classified as a test/dev-only source path"
            );
        }
    }

    #[test]
    fn relative_project_root_under_tests_directory_ignores_its_own_ancestor_segment() {
        let project = Path::new("tests/my-app");
        assert!(!is_project_test_source_path(
            project,
            Path::new("tests/my-app/src/index.ts")
        ));
        assert!(is_project_test_source_path(
            project,
            Path::new("tests/my-app/src/index.test.ts")
        ));
    }

    #[test]
    fn filter_imports_for_check_prevents_false_runtime_warnings_for_vscode_and_deploy_test_deps() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/extension.js"),
            "const vscode = require('vscode');\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/vitest.setup.ts"),
            "import { expect } from 'vitest';\n",
        )
        .unwrap();
        let pkg: PackageJson = serde_json::from_str(
            r#"{"name":"ext","engines":{"vscode":"^1.90.0"},"lpm":{"strictDeps":"strict"}}"#,
        )
        .unwrap();
        let scanned = crate::intelligence::scan_source_imports(dir.path());
        let extra = HashSet::from(["vitest"]);
        let filtered = filter_imports_for_check(dir.path(), &pkg, &extra, &scanned);

        let verification = crate::intelligence::verify_imports_from_imports(
            &filtered,
            &HashSet::new(),
            &std::collections::HashMap::new(),
        );
        assert!(
            verification.unresolved.is_empty(),
            "vscode host module and deploy test setup devDep must not fail import verification: {:?}",
            verification.unresolved
        );
    }
}
