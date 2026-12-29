use crate::install_ui;
use lpm_common::LpmError;
use std::io::Write;
use std::path::Path;

/// The `lpm add --dry-run --json` document: the root package's preview,
/// with the warnings the add gave in `warnings`, as `lpm add --json` has
/// them.
#[derive(serde::Serialize)]
struct DryRunDocument<'a> {
    #[serde(flatten)]
    root: &'a super::preview::PackagePreview,
    warnings: Vec<String>,
}

/// Prints the dry run of the packages in `packages`. `warnings` are the
/// warnings the add gave, which the terminal already showed, for the JSON
/// document.
pub(super) fn print_dry_run(
    packages: &mut Vec<super::preview::PackagePreview>,
    json_output: bool,
    firewall: Option<serde_json::Value>,
    socket_firewall: Option<serde_json::Value>,
    security: Option<serde_json::Value>,
    mut warnings: Vec<String>,
) -> Result<(), LpmError> {
    let mut previews = std::mem::take(packages).into_iter();
    let Some(mut root) = previews.next() else {
        return Ok(());
    };
    root.source_dependencies.extend(previews);
    root.firewall = firewall;
    root.socket_firewall = socket_firewall;
    root.security = security;
    if json_output {
        let failed = |error| {
            crate::output::stdout_json_error(error, "failed to serialize add dry-run output")
        };
        warnings.extend(crate::oidc::take_spent_by_the_firewall_warning_for_document());
        warnings.extend(
            crate::security_approval::take_security_warnings()
                .into_iter()
                .map(|warning| warning.message),
        );
        let document = DryRunDocument {
            root: &root,
            warnings,
        };
        let stdout = std::io::stdout();
        let mut stdout = stdout.lock();
        serde_json::to_writer_pretty(&mut stdout, &document).map_err(failed)?;
        stdout
            .write_all(b"\n")
            .and_then(|()| stdout.flush())
            .map_err(crate::output::stdout_io_error)?;
    } else {
        let _ = crate::security_approval::take_security_warnings();
        eprintln!("\n  Dry run -- no project files will be modified.\n");
        for package in std::iter::once(&root).chain(root.source_dependencies.iter()) {
            eprintln!(
                "  {}@{} -> {}",
                lpm_common::sanitize_terminal_inline(&package.package),
                lpm_common::sanitize_terminal_inline(&package.version),
                lpm_common::sanitize_terminal_inline(&package.target)
            );
            for file in &package.files {
                eprintln!(
                    "    {} ({})",
                    lpm_common::sanitize_terminal_inline(&file.path),
                    file.action
                );
            }
            for file in &package.stale_files {
                eprintln!(
                    "    {} ({}, project-relative)",
                    lpm_common::sanitize_terminal_inline(&file.path),
                    file.action
                );
            }
            for dependency in &package.dependencies_removed {
                eprintln!(
                    "    Remove dependency {} from {}",
                    lpm_common::sanitize_terminal_inline(&dependency.name),
                    lpm_common::sanitize_terminal_inline(&dependency.section)
                );
            }
            if package.dependencies_count > 0 {
                eprintln!("  Dependencies to install: {}", package.dependencies_count);
            }
        }
        eprintln!();
    }
    Ok(())
}

/// The `lpm add --dry-run --json` document for multiple targets.
#[derive(serde::Serialize)]
struct MultiDryRunDocument<'a> {
    success: bool,
    dry_run: bool,
    items: &'a [super::preview::PackagePreview],
    warnings: Vec<String>,
}

/// Prints the dry run of multiple independent targets in `packages`.
pub(super) fn print_multi_dry_run(
    packages: &mut Vec<super::preview::PackagePreview>,
    json_output: bool,
    mut warnings: Vec<String>,
) -> Result<(), LpmError> {
    if json_output {
        let failed = |error| {
            crate::output::json_output_error(error, "failed to serialize add dry-run output")
        };
        warnings.extend(crate::oidc::take_spent_by_the_firewall_warning_for_document());
        warnings.extend(
            crate::security_approval::take_security_warnings()
                .into_iter()
                .map(|warning| warning.message),
        );
        let document = MultiDryRunDocument {
            success: true,
            dry_run: true,
            items: packages,
            warnings,
        };
        let stdout = std::io::stdout();
        let mut stdout = stdout.lock();
        serde_json::to_writer_pretty(&mut stdout, &document).map_err(failed)?;
        stdout.write_all(b"\n")?;
    } else if !packages.is_empty() {
        let _ = crate::security_approval::take_security_warnings();
        eprintln!("\n  Dry run -- no project files will be modified.\n");
        for root in packages.iter() {
            for package in std::iter::once(root).chain(root.source_dependencies.iter()) {
                eprintln!(
                    "  {}@{} -> {}",
                    lpm_common::sanitize_terminal_inline(&package.package),
                    lpm_common::sanitize_terminal_inline(&package.version),
                    lpm_common::sanitize_terminal_inline(&package.target)
                );
                for file in &package.files {
                    eprintln!(
                        "    {} ({})",
                        lpm_common::sanitize_terminal_inline(&file.path),
                        file.action
                    );
                }
                for file in &package.stale_files {
                    eprintln!(
                        "    {} ({}, project-relative)",
                        lpm_common::sanitize_terminal_inline(&file.path),
                        file.action
                    );
                }
                for dependency in &package.dependencies_removed {
                    eprintln!(
                        "    Remove dependency {} from {}",
                        lpm_common::sanitize_terminal_inline(&dependency.name),
                        lpm_common::sanitize_terminal_inline(&dependency.section)
                    );
                }
                if package.dependencies_count > 0 {
                    eprintln!("  Dependencies to install: {}", package.dependencies_count);
                }
            }
        }
        eprintln!();
    }
    packages.clear();
    Ok(())
}

pub(super) fn print_add_project_structure(
    project_dir: &Path,
    target_dir: &Path,
    buyer_alias: &Option<String>,
    ecosystem: &str,
    framework: &str,
) {
    install_ui::phase("Detecting project structure");
    add_detail("Framework:", &framework_label(ecosystem, framework));
    let install_path = super::display_install_path(project_dir, target_dir);
    add_detail("Install path:", &install_ui::dim(&install_path));
    let alias = buyer_alias.as_ref().map_or_else(
        || install_ui::dim("relative imports"),
        |value| install_ui::cyan(value),
    );
    add_detail("Import alias:", &alias);
}

fn add_detail(label: &str, value: &str) {
    let label = format!("{label:<13}");
    install_ui::detail_line(crate::install_ui::terminal_line!(
        "    {} {}",
        install_ui::dim(&label),
        value
    ));
}

fn framework_label(ecosystem: &str, framework: &str) -> String {
    if ecosystem == "swift" {
        return "Swift".to_string();
    }

    match framework {
        "next-app" => "Next.js app router",
        "next-pages" => "Next.js pages router",
        "vite" => "Vite",
        "remix" => "Remix",
        "react-router" => "React Router",
        "tanstack-start" => "TanStack Start",
        "astro" => "Astro",
        _ => "unknown",
    }
    .to_string()
}

pub(super) fn print_add_file(path: &str) {
    install_ui::detail_line(crate::install_ui::terminal_line!(
        "{} {}",
        install_ui::green("+"),
        install_ui::dim(path)
    ));
}

/// A file the add replaced: an earlier delivery, another variant, or the
/// project's original it restored.
pub(super) fn print_replaced_file(path: &str, note: Option<&str>) {
    let path = match note {
        Some(note) => format!("{path} ({note})"),
        None => path.to_string(),
    };
    install_ui::detail_line(crate::install_ui::terminal_line!(
        "{} {}",
        install_ui::yellow("~"),
        install_ui::dim(&path)
    ));
}

pub(super) fn print_removed_file(path: &str) {
    install_ui::detail_line(crate::install_ui::terminal_line!(
        "{} {}",
        install_ui::red("-"),
        install_ui::dim(path)
    ));
}

/// What one `lpm add` changed in the project, counted for its last line.
#[derive(Default)]
pub(super) struct ChangeCounts {
    pub files_added: usize,
    pub files_updated: usize,
    pub files_removed: usize,
    pub dependencies_added: usize,
    pub dependencies_updated: usize,
    pub dependencies_removed: usize,
}

impl ChangeCounts {
    /// What changed, such as "added 1 file and 2 dependencies, removed 1
    /// file", leaving out what didn't.
    pub(super) fn describe(&self) -> String {
        let counted = |files: usize, dependencies: usize| {
            let mut parts = Vec::with_capacity(2);
            if files > 0 {
                parts.push(format!("{files} {}", files_word(files)));
            }
            if dependencies > 0 {
                parts.push(format!(
                    "{dependencies} {}",
                    dependencies_word(dependencies)
                ));
            }
            parts.join(" and ")
        };
        let groups = [
            ("added", counted(self.files_added, self.dependencies_added)),
            (
                "updated",
                counted(self.files_updated, self.dependencies_updated),
            ),
            (
                "removed",
                counted(self.files_removed, self.dependencies_removed),
            ),
        ];
        let described: Vec<String> = groups
            .into_iter()
            .filter(|(_, counted)| !counted.is_empty())
            .map(|(verb, counted)| format!("{verb} {counted}"))
            .collect();
        if described.is_empty() {
            "nothing changed".to_string()
        } else {
            described.join(", ")
        }
    }
}

pub(super) fn files_word(count: usize) -> &'static str {
    if count == 1 { "file" } else { "files" }
}

pub(super) fn dependencies_word(count: usize) -> &'static str {
    if count == 1 {
        "dependency"
    } else {
        "dependencies"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_summary_names_only_what_changed() {
        let counts = |files: [usize; 3], dependencies: [usize; 3]| {
            ChangeCounts {
                files_added: files[0],
                files_updated: files[1],
                files_removed: files[2],
                dependencies_added: dependencies[0],
                dependencies_updated: dependencies[1],
                dependencies_removed: dependencies[2],
            }
            .describe()
        };

        assert_eq!(
            counts([1, 0, 0], [2, 0, 0]),
            "added 1 file and 2 dependencies"
        );
        assert_eq!(counts([2, 0, 0], [0, 0, 0]), "added 2 files");
        assert_eq!(
            counts([0, 1, 2], [0, 0, 1]),
            "updated 1 file, removed 2 files and 1 dependency"
        );
        assert_eq!(counts([0, 0, 0], [0, 2, 0]), "updated 2 dependencies");
        assert_eq!(counts([0, 0, 0], [0, 0, 0]), "nothing changed");
    }
}
