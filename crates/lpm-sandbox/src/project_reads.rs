use crate::SandboxSpec;
use std::path::PathBuf;

pub(crate) fn allowed_project_reads(spec: &SandboxSpec) -> Vec<PathBuf> {
    if spec.read_project_full {
        return vec![spec.project_dir.clone()];
    }
    let mut paths = Vec::with_capacity(12 + spec.secret_read_allow.len());
    paths.push(spec.project_dir.join("node_modules"));
    paths.extend(lpm_common::project_package_dirs(&spec.project_dir));
    if let Ok(entries) = std::fs::read_dir(&spec.project_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let metadata = matches!(
                name,
                "package.json"
                    | "package-lock.json"
                    | "npm-shrinkwrap.json"
                    | "yarn.lock"
                    | "pnpm-lock.yaml"
                    | "lpm.lock"
            ) || (name.starts_with("tsconfig") && name.ends_with(".json"));
            if metadata && entry.file_type().is_ok_and(|kind| kind.is_file()) {
                paths.push(entry.path());
            }
        }
    }
    paths.extend_from_slice(&spec.secret_read_allow);
    paths.sort_unstable();
    paths.dedup();
    paths
}

/// The `node_modules` directory a package named `package_name` sits in, so
/// it can read its sibling dependencies, or `package_dir` itself when it
/// isn't in one, as when a project's own scripts run for `lpm publish`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn package_dependency_root(
    package_dir: &std::path::Path,
    package_name: &str,
) -> PathBuf {
    let name_depth = package_name.bytes().filter(|byte| *byte == b'/').count();
    package_dir
        .ancestors()
        .nth(name_depth + 1)
        .filter(|root| root.file_name().is_some_and(|name| name == "node_modules"))
        .unwrap_or(package_dir)
        .to_path_buf()
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use super::package_dependency_root;
    use std::path::Path;

    #[test]
    fn a_package_in_node_modules_reads_its_sibling_dependencies() {
        let links = Path::new("/store/v3/links/key/node_modules");
        assert_eq!(package_dependency_root(&links.join("pkg"), "pkg"), links);
        assert_eq!(
            package_dependency_root(&links.join("@scope/pkg"), "@scope/pkg"),
            links
        );
    }

    #[test]
    fn a_package_outside_node_modules_reads_nothing_above_itself() {
        let project = Path::new("/Users/someone/project");
        assert_eq!(package_dependency_root(project, "pkg"), project);
        assert_eq!(package_dependency_root(project, "@scope/pkg"), project);
    }
}
