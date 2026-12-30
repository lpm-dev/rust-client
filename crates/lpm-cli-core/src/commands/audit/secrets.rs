use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};

use lpm_common::LpmError;
use lpm_common::color::Painted;
use lpm_security::behavioral::secrets::{
    SecretScanBudget, SecretScanLimit, SecretScanResult, scan_directory_with_budget,
};

use crate::install_ui;

use super::policy::FailPolicy;

/// Scan installed packages for hardcoded secrets.
///
/// Walks the installed package graph and scans each package for API keys, tokens,
/// and private keys.
pub async fn run_secrets(
    project_dir: &Path,
    json_output: bool,
    fail_on: Option<FailPolicy>,
) -> Result<(), LpmError> {
    let fail_policy = fail_on.unwrap_or(FailPolicy::All);
    if !json_output {
        install_ui::phase("Scanning installed packages for secrets");
    }

    let lpm_root = lpm_common::LpmRoot::from_env()?;
    let (total_packages, packages_with_secrets) =
        lpm_common::with_shared_lock_readonly_fallback(lpm_root.store_lock(), || {
            scan_installed_packages(project_dir, &lpm_root)
        })?;

    if json_output {
        let findings: Vec<serde_json::Value> = packages_with_secrets
            .iter()
            .map(|(pkg, result)| {
                serde_json::json!({
                    "package": pkg,
                    "matches": result.matches.iter().map(|m| {
                        serde_json::json!({
                            "pattern": m.pattern_name,
                            "description": m.description,
                            "line": m.line,
                            "severity": m.severity,
                        })
                    }).collect::<Vec<_>>(),
                })
            })
            .collect();

        let rendered = serde_json::to_string_pretty(&serde_json::json!({
            "success": true,
            "packagesScanned": total_packages,
            "packagesWithSecrets": packages_with_secrets.len(),
            "findings": findings,
        }))
        .map_err(LpmError::Json)?;
        crate::output::write_stdout_line_ignoring_broken_pipe(
            &mut std::io::stdout().lock(),
            &rendered,
        )
        .map_err(LpmError::Io)?;
        if should_fail_secrets(fail_policy, !packages_with_secrets.is_empty()) {
            return Err(LpmError::ExitCode(1));
        }
        return Ok(());
    }

    audit_eprintln!();
    audit_eprintln!(
        "  Scanned {} package(s) for hardcoded secrets",
        total_packages
    );
    audit_eprintln!();

    if packages_with_secrets.is_empty() {
        install_ui::done("no hardcoded secrets found");
        return Ok(());
    }

    for (pkg_name, result) in &packages_with_secrets {
        let critical = result.critical_count();
        let high = result.high_count();
        let total = result.matches.len();

        audit_eprintln!(
            "  {} {}  {} finding(s) ({} critical, {} high)",
            "!".yellow(),
            install_ui::yellow(&lpm_common::sanitize_terminal_inline(pkg_name)),
            total,
            critical.to_string().red(),
            high.to_string().yellow(),
        );

        for m in &result.matches {
            let location = if m.line > 0 {
                format!(":{}", m.line)
            } else {
                String::new()
            };
            audit_eprintln!(
                "    {}{}  {}",
                match m.severity.as_str() {
                    "critical" => "·".red().to_string(),
                    "high" => "·".yellow().to_string(),
                    _ => "·".dimmed().to_string(),
                },
                location.dimmed(),
                lpm_common::sanitize_terminal_inline(&m.description)
            );
        }
        audit_eprintln!();
    }

    audit_eprintln!(
        "  {} package(s) contain potential hardcoded secrets",
        packages_with_secrets.len().to_string().red()
    );
    audit_eprintln!();

    if should_fail_secrets(fail_policy, true) {
        return Err(LpmError::ExitCode(1));
    }

    Ok(())
}

fn should_fail_secrets(fail_policy: FailPolicy, has_secrets: bool) -> bool {
    if !has_secrets {
        return false;
    }

    matches!(fail_policy, FailPolicy::Secrets | FailPolicy::All)
}

const AUDIT_SECRET_SCAN_MAX_PACKAGES: usize = 100_000;

struct InstalledPackage {
    name: String,
    directory: PathBuf,
}

struct PackageRoots {
    project: PathBuf,
    allowed: Vec<PathBuf>,
}

const PARALLEL_SECRET_SCAN_THRESHOLD: usize = 8;
const PARALLEL_SECRET_SCAN_MAX_THREADS: usize = 8;

fn scan_installed_packages(
    project_dir: &Path,
    lpm_root: &lpm_common::LpmRoot,
) -> Result<(usize, Vec<(String, SecretScanResult)>), LpmError> {
    let packages = discover_installed_packages(project_dir, lpm_root)?;
    scan_packages_with_limits(
        packages,
        lpm_security::behavioral::secrets::SECRET_SCAN_MAX_FILES,
        lpm_security::behavioral::secrets::SECRET_SCAN_MAX_BYTES,
        lpm_security::behavioral::secrets::SECRET_SCAN_MAX_FINDINGS,
    )
}

fn scan_packages_with_limits(
    packages: Vec<InstalledPackage>,
    max_files: usize,
    max_bytes: u64,
    max_findings: usize,
) -> Result<(usize, Vec<(String, SecretScanResult)>), LpmError> {
    let total_packages = packages.len();
    if total_packages < PARALLEL_SECRET_SCAN_THRESHOLD {
        let mut budget = SecretScanBudget::for_limits_shared(max_files, max_bytes, max_findings);
        return scan_packages_serial(packages, &mut budget);
    }

    let worker_threads = lpm_common::resources::effective_cpu_count()
        .min(PARALLEL_SECRET_SCAN_MAX_THREADS)
        .min(total_packages)
        .max(1);
    if worker_threads <= 1 {
        let mut budget = SecretScanBudget::for_limits_shared(max_files, max_bytes, max_findings);
        return scan_packages_serial(packages, &mut budget);
    }

    let Ok(pool) = rayon::ThreadPoolBuilder::new()
        .num_threads(worker_threads)
        .build()
    else {
        let mut budget = SecretScanBudget::for_limits_shared(max_files, max_bytes, max_findings);
        return scan_packages_serial(packages, &mut budget);
    };

    use rayon::prelude::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let shared_budget = SecretScanBudget::for_limits_shared(max_files, max_bytes, max_findings);
    let earliest_error_idx = AtomicUsize::new(usize::MAX);

    let outcomes: Vec<Result<Option<(String, SecretScanResult)>, LpmError>> = pool.install(|| {
        packages
            .into_par_iter()
            .enumerate()
            .map(|(idx, package)| {
                if idx > earliest_error_idx.load(Ordering::Acquire) {
                    return Ok(None);
                }
                if let Some(limit) = shared_budget.exceeded() {
                    earliest_error_idx.fetch_min(idx, Ordering::AcqRel);
                    return Err(secret_scan_limit_error(limit));
                }
                let mut worker_budget = shared_budget.clone();
                let result = scan_directory_with_budget(&package.directory, &mut worker_budget);
                if let Some(limit) = result.limit_exceeded.or_else(|| worker_budget.exceeded()) {
                    earliest_error_idx.fetch_min(idx, Ordering::AcqRel);
                    return Err(secret_scan_limit_error(limit));
                }
                if let Some(reason) = &result.incomplete_reason {
                    earliest_error_idx.fetch_min(idx, Ordering::AcqRel);
                    return Err(LpmError::Audit(format!(
                        "secret scan incomplete for {}: {reason}; no clean result was reported",
                        package.name
                    )));
                }
                if result.has_secrets() {
                    return Ok(Some((package.name, result)));
                }
                Ok(None)
            })
            .collect()
    });

    let mut packages_with_secrets = Vec::with_capacity(total_packages.min(128));
    for outcome in outcomes {
        if let Some(found) = outcome? {
            packages_with_secrets.push(found);
        }
    }
    Ok((total_packages, packages_with_secrets))
}

fn scan_packages_serial(
    packages: Vec<InstalledPackage>,
    budget: &mut SecretScanBudget,
) -> Result<(usize, Vec<(String, SecretScanResult)>), LpmError> {
    let total_packages = packages.len();
    let mut packages_with_secrets = Vec::with_capacity(total_packages.min(128));
    for package in packages {
        let result = scan_directory_with_budget(&package.directory, budget);
        if let Some(limit) = result.limit_exceeded.or_else(|| budget.exceeded()) {
            return Err(secret_scan_limit_error(limit));
        }
        if let Some(reason) = &result.incomplete_reason {
            return Err(LpmError::Audit(format!(
                "secret scan incomplete for {}: {reason}; no clean result was reported",
                package.name
            )));
        }
        if result.has_secrets() {
            packages_with_secrets.push((package.name, result));
        }
    }
    Ok((total_packages, packages_with_secrets))
}

fn secret_scan_limit_error(limit: SecretScanLimit) -> LpmError {
    let maximum = match limit {
        SecretScanLimit::Files => {
            lpm_security::behavioral::secrets::SECRET_SCAN_MAX_FILES.to_string()
        }
        SecretScanLimit::Bytes => format!(
            "{} MiB",
            lpm_security::behavioral::secrets::SECRET_SCAN_MAX_BYTES / (1024 * 1024)
        ),
        SecretScanLimit::Findings => {
            lpm_security::behavioral::secrets::SECRET_SCAN_MAX_FINDINGS.to_string()
        }
    };
    LpmError::Audit(format!(
        "secret scan stopped at the {maximum} {limit} limit; no clean result was reported"
    ))
}

fn discover_installed_packages(
    project_dir: &Path,
    lpm_root: &lpm_common::LpmRoot,
) -> Result<Vec<InstalledPackage>, LpmError> {
    let node_modules = project_dir.join("node_modules");
    let metadata = std::fs::symlink_metadata(&node_modules).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            LpmError::NotFound("no node_modules found. Run `lpm install` first.".into())
        } else {
            LpmError::Audit(format!("failed to inspect node_modules: {error}"))
        }
    })?;
    if !metadata.is_dir() || lpm_common::is_symlink_or_junction(&metadata) {
        return Err(LpmError::ProjectLayout(
            "project node_modules must be a real directory before secrets can be audited".into(),
        ));
    }

    let project = project_dir.canonicalize().map_err(LpmError::Io)?;
    let canonical_node_modules = node_modules.canonicalize().map_err(LpmError::Io)?;
    let mut roots = PackageRoots {
        project,
        allowed: vec![canonical_node_modules.clone()],
    };
    for root in [
        project_dir.join(".lpm/wrappers"),
        project_dir.join(".lpm/hoisted"),
        lpm_root.store_root(),
    ] {
        if let Ok(canonical) = root.canonicalize()
            && !roots.allowed.contains(&canonical)
        {
            roots.allowed.push(canonical);
        }
    }

    let mut node_modules_queue = VecDeque::from([canonical_node_modules]);
    let mut visited_node_modules = HashSet::new();
    let mut visited_packages = HashSet::new();
    let mut packages = Vec::new();

    while let Some(directory) = node_modules_queue.pop_front() {
        let Some(directory) = canonicalize_scannable_directory(&directory, &roots)? else {
            continue;
        };
        if !visited_node_modules.insert(directory.clone()) {
            continue;
        }
        let entries = std::fs::read_dir(&directory).map_err(|error| {
            LpmError::Audit(format!(
                "failed to read installed package directory {}: {error}",
                directory.display()
            ))
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                LpmError::Audit(format!(
                    "failed to enumerate installed packages in {}: {error}",
                    lpm_common::sanitize_terminal_inline(&directory.display().to_string())
                ))
            })?;
            let entry_name = entry.file_name().to_string_lossy().to_string();
            if entry_name.starts_with('.') {
                continue;
            }
            if entry_name.starts_with('@') {
                collect_scope_packages(
                    &entry.path(),
                    &entry_name,
                    &roots,
                    &mut visited_packages,
                    &mut node_modules_queue,
                    &mut packages,
                )?;
            } else {
                collect_package(
                    &entry.path(),
                    &entry_name,
                    &roots,
                    &mut visited_packages,
                    &mut node_modules_queue,
                    &mut packages,
                )?;
            }
        }
    }

    Ok(packages)
}

fn collect_scope_packages(
    scope: &Path,
    scope_name: &str,
    roots: &PackageRoots,
    visited_packages: &mut HashSet<PathBuf>,
    node_modules_queue: &mut VecDeque<PathBuf>,
    packages: &mut Vec<InstalledPackage>,
) -> Result<(), LpmError> {
    let Some(scope) = canonicalize_scannable_directory(scope, roots)? else {
        return Ok(());
    };
    let entries = std::fs::read_dir(&scope).map_err(|error| {
        LpmError::Audit(format!(
            "failed to read installed package scope {}: {error}",
            scope.display()
        ))
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            LpmError::Audit(format!(
                "failed to enumerate installed package scope {}: {error}",
                lpm_common::sanitize_terminal_inline(&scope.display().to_string())
            ))
        })?;
        let package_name = format!("{scope_name}/{}", entry.file_name().to_string_lossy());
        collect_package(
            &entry.path(),
            &package_name,
            roots,
            visited_packages,
            node_modules_queue,
            packages,
        )?;
    }
    Ok(())
}

fn collect_package(
    package: &Path,
    fallback_name: &str,
    roots: &PackageRoots,
    visited_packages: &mut HashSet<PathBuf>,
    node_modules_queue: &mut VecDeque<PathBuf>,
    packages: &mut Vec<InstalledPackage>,
) -> Result<(), LpmError> {
    let Some(package) = canonicalize_scannable_directory(package, roots)? else {
        return Ok(());
    };
    if !visited_packages.insert(package.clone()) {
        return Ok(());
    }
    if packages.len() == AUDIT_SECRET_SCAN_MAX_PACKAGES {
        return Err(LpmError::Audit(format!(
            "secret scan stopped at the {AUDIT_SECRET_SCAN_MAX_PACKAGES} package limit; no clean result was reported"
        )));
    }

    let name = package_display_name(&package).unwrap_or_else(|| fallback_name.to_string());
    packages.push(InstalledPackage {
        name,
        directory: package.clone(),
    });
    node_modules_queue.push_back(package.join("node_modules"));
    if let Some(containing_node_modules) = package.ancestors().skip(1).find(|ancestor| {
        ancestor
            .file_name()
            .is_some_and(|name| name == "node_modules")
    }) {
        node_modules_queue.push_back(containing_node_modules.to_path_buf());
    }
    Ok(())
}

fn canonicalize_scannable_directory(
    directory: &Path,
    roots: &PackageRoots,
) -> Result<Option<PathBuf>, LpmError> {
    let canonical = match directory.canonicalize() {
        Ok(canonical) => canonical,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::symlink_metadata(directory) {
                Err(missing) if missing.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                _ => {
                    return Err(LpmError::Audit(format!(
                        "failed to resolve installed package path {}: {error}",
                        lpm_common::sanitize_terminal_inline(&directory.display().to_string())
                    )));
                }
            }
        }
        Err(error) => {
            return Err(LpmError::Audit(format!(
                "failed to resolve installed package path {}: {error}",
                lpm_common::sanitize_terminal_inline(&directory.display().to_string())
            )));
        }
    };
    if !canonical.is_dir() {
        return Ok(None);
    }
    if roots.allowed.iter().any(|root| canonical.starts_with(root)) {
        return Ok(Some(canonical));
    }
    if canonical.starts_with(&roots.project) {
        return Ok(None);
    }
    Err(LpmError::Audit(format!(
        "refusing to scan an installed package link outside approved package roots: {}",
        lpm_common::sanitize_terminal_inline(&directory.display().to_string())
    )))
}

fn package_display_name(package: &Path) -> Option<String> {
    let manifest = lpm_common::read_text_file_capped(
        &package.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .ok()?;
    serde_json::from_str::<serde_json::Value>(&manifest)
        .ok()?
        .get("name")?
        .as_str()
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_stripe_key(seed: usize) -> String {
        format!("sk_live_{seed:024}")
    }

    fn build_packages(
        root: &Path,
        count: usize,
        secret_indices: &[usize],
    ) -> Vec<InstalledPackage> {
        let mut packages = Vec::with_capacity(count);
        for idx in 0..count {
            let dir = root.join(format!("pkg-{idx:02}"));
            std::fs::create_dir_all(&dir).unwrap();
            let content = if secret_indices.contains(&idx) {
                format!("export const KEY = \"{}\";\n", fake_stripe_key(idx))
            } else {
                format!("export const ok = {idx};\n")
            };
            std::fs::write(dir.join("index.js"), content).unwrap();
            packages.push(InstalledPackage {
                name: format!("pkg-{idx:02}"),
                directory: dir,
            });
        }
        packages
    }

    #[test]
    fn parallel_secret_scan_preserves_discovery_order_matching_serial() {
        let dir = tempfile::tempdir().unwrap();
        let packages = build_packages(dir.path(), 12, &[1, 4, 7, 11]);
        let serial_packages: Vec<InstalledPackage> = packages
            .iter()
            .map(|p| InstalledPackage {
                name: p.name.clone(),
                directory: p.directory.clone(),
            })
            .collect();

        let (par_total, par_found) = scan_packages_with_limits(
            packages,
            lpm_security::behavioral::secrets::SECRET_SCAN_MAX_FILES,
            lpm_security::behavioral::secrets::SECRET_SCAN_MAX_BYTES,
            lpm_security::behavioral::secrets::SECRET_SCAN_MAX_FINDINGS,
        )
        .unwrap();
        let mut serial_budget = SecretScanBudget::for_operation();
        let (ser_total, ser_found) =
            scan_packages_serial(serial_packages, &mut serial_budget).unwrap();

        assert_eq!(par_total, ser_total);
        let par_names: Vec<_> = par_found.iter().map(|(name, _)| name.as_str()).collect();
        let ser_names: Vec<_> = ser_found.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(par_names, vec!["pkg-01", "pkg-04", "pkg-07", "pkg-11"]);
        assert_eq!(par_names, ser_names);
    }

    #[test]
    fn parallel_secret_scan_enforces_shared_file_and_finding_budgets() {
        let dir = tempfile::tempdir().unwrap();
        let packages = build_packages(dir.path(), 12, &(0..12).collect::<Vec<_>>());
        let err = scan_packages_with_limits(packages, 250_000, 512 * 1024 * 1024, 5).unwrap_err();
        assert!(
            err.to_string().contains("finding limit"),
            "expected finding limit error, got: {err}"
        );

        let dir_files = tempfile::tempdir().unwrap();
        let file_packages = build_packages(dir_files.path(), 12, &[]);
        let err =
            scan_packages_with_limits(file_packages, 6, 512 * 1024 * 1024, 10_000).unwrap_err();
        assert!(
            err.to_string().contains("file limit"),
            "expected file limit error, got: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn parallel_secret_scan_reports_earliest_incomplete_package_deterministically() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let packages = build_packages(dir.path(), 12, &[]);
        for idx in [2usize, 8, 10] {
            let locked = packages[idx].directory.join("unreadable.js");
            std::fs::write(&locked, "secret").unwrap();
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        // Skip assertion if running as root where mode 000 is still readable.
        if std::fs::read(packages[2].directory.join("unreadable.js")).is_ok() {
            return;
        }

        for _ in 0..10 {
            let cloned: Vec<InstalledPackage> = packages
                .iter()
                .map(|p| InstalledPackage {
                    name: p.name.clone(),
                    directory: p.directory.clone(),
                })
                .collect();
            let err = scan_packages_with_limits(
                cloned,
                lpm_security::behavioral::secrets::SECRET_SCAN_MAX_FILES,
                lpm_security::behavioral::secrets::SECRET_SCAN_MAX_BYTES,
                lpm_security::behavioral::secrets::SECRET_SCAN_MAX_FINDINGS,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("pkg-02"),
                "earliest incomplete package in discovery order must be reported, got: {err}"
            );
        }

        for idx in [2usize, 8, 10] {
            let locked = packages[idx].directory.join("unreadable.js");
            let _ = std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o600));
        }
    }
}
