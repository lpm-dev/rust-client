//! Unified phantom-dependency analysis and install-time import verification.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::scanner::{SourceImport, scan_source_imports};

/// Result of phantom dependency analysis.
#[derive(Debug)]
pub struct PhantomDepResult {
    /// Imports that reference packages not in declared dependencies.
    pub phantom_imports: Vec<PhantomImport>,
    /// Total number of unique external packages imported.
    pub total_packages_imported: usize,
    /// Number of unique declared dependencies.
    pub declared_dep_count: usize,
}

#[derive(Debug, Clone)]
pub struct PhantomImport {
    /// The package name that was imported but not declared.
    pub package_name: String,
    /// Where it was imported from (first occurrence).
    pub file: PathBuf,
    /// Line number of first occurrence.
    pub line: usize,
    /// How many files import this package.
    pub import_count: usize,
    /// Non-`None` when the phantom is already installed (reachable as a
    /// transitive dependency).
    pub available_via: Option<String>,
}

/// Detect phantom dependencies: packages imported in source code but not declared
/// in package.json dependencies.
pub fn detect_phantom_deps(
    project_dir: &Path,
    declared_deps: &HashMap<String, String>,
    installed_packages: &HashSet<String>,
) -> PhantomDepResult {
    let imports = scan_source_imports(project_dir);
    detect_phantom_deps_from_imports(&imports, declared_deps, installed_packages)
}

/// Detect phantom dependencies from a pre-scanned list of source imports.
pub fn detect_phantom_deps_from_imports(
    imports: &[SourceImport],
    declared_deps: &HashMap<String, String>,
    installed_packages: &HashSet<String>,
) -> PhantomDepResult {
    let declared_names: HashSet<&str> = declared_deps.keys().map(String::as_str).collect();
    let empty_excluded: HashSet<&str> = HashSet::new();
    analyze_phantom_deps_from_imports(
        imports,
        &declared_names,
        &empty_excluded,
        installed_packages,
    )
}

/// Unified phantom-dependency analyzer shared across install diagnostics,
/// `lpm.strictDeps`, and `lpm tidy`.
///
/// Packages listed in `declared_packages` or `excluded_packages` (such as a
/// package's own self-reference or sibling workspace names when appropriate)
/// are not reported as phantoms. Node/runtime built-ins are always excluded.
pub fn analyze_phantom_deps_from_imports(
    imports: &[SourceImport],
    declared_packages: &HashSet<&str>,
    excluded_packages: &HashSet<&str>,
    installed_packages: &HashSet<String>,
) -> PhantomDepResult {
    let mut package_imports: HashMap<&str, (&SourceImport, usize)> = HashMap::new();
    for import in imports {
        if lpm_common::node_builtins::is_runtime_builtin(&import.specifier) {
            continue;
        }
        if let Some(pkg) = import.package_name.as_deref() {
            package_imports
                .entry(pkg)
                .and_modify(|(_, count)| *count += 1)
                .or_insert((import, 1));
        }
    }

    let mut phantoms = Vec::new();

    for (&pkg_name, &(first, count)) in &package_imports {
        if declared_packages.contains(pkg_name) || excluded_packages.contains(pkg_name) {
            continue;
        }

        let is_installed = installed_packages.contains(pkg_name);
        let available_via =
            is_installed.then(|| "available as a transitive dependency".to_string());

        phantoms.push(PhantomImport {
            package_name: pkg_name.to_owned(),
            file: first.file.to_path_buf(),
            line: first.line,
            import_count: count,
            available_via,
        });
    }

    sort_phantom_imports(&mut phantoms);

    PhantomDepResult {
        phantom_imports: phantoms,
        total_packages_imported: package_imports.len(),
        declared_dep_count: declared_packages.len(),
    }
}

/// Classify pre-aggregated package import summaries (such as `lpm tidy`'s
/// type-reference-resolved usage table) into sorted [`PhantomImport`] findings.
pub fn analyze_phantom_summaries<'a>(
    summaries: impl IntoIterator<Item = (&'a str, &'a Path, usize, usize)>,
    declared_packages: &HashSet<&str>,
    excluded_packages: &HashSet<&str>,
    installed_packages: &HashSet<String>,
) -> Vec<PhantomImport> {
    let mut phantoms = Vec::new();
    for (pkg_name, file, line, import_count) in summaries {
        if declared_packages.contains(pkg_name) || excluded_packages.contains(pkg_name) {
            continue;
        }
        let available_via = installed_packages
            .contains(pkg_name)
            .then(|| "available as a transitive dependency".to_string());
        phantoms.push(PhantomImport {
            package_name: pkg_name.to_owned(),
            file: file.to_path_buf(),
            line,
            import_count,
            available_via,
        });
    }
    sort_phantom_imports(&mut phantoms);
    phantoms
}

fn sort_phantom_imports(phantoms: &mut [PhantomImport]) {
    phantoms.sort_by(|a, b| {
        b.import_count
            .cmp(&a.import_count)
            .then_with(|| a.package_name.cmp(&b.package_name))
    });
}

// ─── Import Verification ───────────────────────────────────────────

/// Result of import verification.
#[derive(Debug)]
pub struct ImportVerification {
    /// Imports that won't resolve at runtime.
    pub unresolved: Vec<UnresolvedImport>,
    /// Total imports checked.
    pub total_checked: usize,
}

#[derive(Debug)]
pub struct UnresolvedImport {
    pub specifier: String,
    pub package_name: String,
    pub file: PathBuf,
    pub line: usize,
    pub suggestion: String,
}

/// Verify that all external imports in source code resolve to installed packages.
///
/// This catches missing deps BEFORE the app runs.
pub fn verify_imports(
    project_dir: &Path,
    installed_packages: &HashSet<String>,
    declared_deps: &HashMap<String, String>,
) -> ImportVerification {
    let imports = scan_source_imports(project_dir);
    verify_imports_from_imports(&imports, installed_packages, declared_deps)
}

/// Verify that all external imports in a pre-scanned list resolve to installed packages.
pub fn verify_imports_from_imports(
    imports: &[SourceImport],
    installed_packages: &HashSet<String>,
    declared_deps: &HashMap<String, String>,
) -> ImportVerification {
    let mut unresolved = Vec::new();
    let mut seen_packages: HashSet<&str> = HashSet::new();

    for import in imports {
        let Some(pkg_name) = import.package_name.as_deref() else {
            continue;
        };

        if lpm_common::node_builtins::is_runtime_builtin(&import.specifier) {
            continue;
        }

        if !installed_packages.contains(pkg_name) && seen_packages.insert(pkg_name) {
            let suggestion = if declared_deps.contains_key(pkg_name) {
                "Declared but not installed. Run: lpm install".to_string()
            } else {
                format!("Not installed. Run: lpm install {pkg_name}")
            };

            unresolved.push(UnresolvedImport {
                specifier: import.specifier.clone(),
                package_name: pkg_name.to_owned(),
                file: import.file.to_path_buf(),
                line: import.line,
                suggestion,
            });
        }
    }

    ImportVerification {
        unresolved,
        total_checked: imports.len(),
    }
}
