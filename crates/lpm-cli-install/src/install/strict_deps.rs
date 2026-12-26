use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use lpm_common::LpmError;
use lpm_workspace::PackageJson;

pub(super) fn is_test_source_path(rel_path: &Path) -> bool {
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
            name.contains(".test.") || name.contains(".spec.") || name.contains(".e2e.")
        })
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
    let mut declared: HashSet<&str> = package
        .dependencies
        .keys()
        .chain(package.dev_dependencies.keys())
        .chain(package.optional_dependencies.keys())
        .chain(package.peer_dependencies.keys())
        .map(String::as_str)
        .collect();
    if package.engines.contains_key("vscode") {
        declared.insert("vscode");
    }
    let extra_declared: HashSet<&str> = extra_declared_deps.iter().map(String::as_str).collect();
    let excluded: HashSet<&str> = package.name.as_deref().into_iter().collect();
    let empty_installed = HashSet::new();
    let filtered_imports: Vec<crate::intelligence::SourceImport>;
    let imports_to_check = if extra_declared.is_empty() {
        imports.as_slice()
    } else {
        filtered_imports = imports
            .iter()
            .filter(|import| {
                let file_path: &Path = import.file.as_ref();
                let rel = file_path.strip_prefix(project_dir).unwrap_or(file_path);
                !(import
                    .package_name
                    .as_deref()
                    .is_some_and(|name| extra_declared.contains(name))
                    && is_test_source_path(rel))
            })
            .cloned()
            .collect();
        filtered_imports.as_slice()
    };
    let analysis = crate::intelligence::analyze_phantom_deps_from_imports(
        imports_to_check,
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
}
