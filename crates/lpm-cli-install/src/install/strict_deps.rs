use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use lpm_common::LpmError;
use lpm_workspace::PackageJson;

pub(super) fn check(
    project_dir: &Path,
    package: &PackageJson,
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
    let declared: HashSet<&str> = package
        .dependencies
        .keys()
        .chain(package.dev_dependencies.keys())
        .chain(package.optional_dependencies.keys())
        .chain(package.peer_dependencies.keys())
        .map(String::as_str)
        .collect();
    let excluded: HashSet<&str> = package.name.as_deref().into_iter().collect();
    let empty_installed = HashSet::new();
    let analysis = crate::intelligence::analyze_phantom_deps_from_imports(
        &imports,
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
