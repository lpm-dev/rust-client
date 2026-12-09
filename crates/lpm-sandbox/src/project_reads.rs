use crate::SandboxSpec;
use std::path::{Path, PathBuf};

pub(crate) fn allowed_project_reads(spec: &SandboxSpec) -> Vec<PathBuf> {
    if spec.read_project_full {
        return vec![spec.project_dir.clone()];
    }
    let mut paths = project_reads_with_capacity(&spec.project_dir, spec.secret_read_allow.len());
    paths.extend_from_slice(&spec.secret_read_allow);
    paths.sort_unstable();
    paths.dedup();
    paths
}

/// What a sandboxed script may read of the project at `project_dir` without
/// reading all of it: its `node_modules`, the folders in `.lpm` that hold
/// installed packages, and the manifest, lockfiles and `tsconfig*.json`
/// files at its top, sorted. The files that hold a project's secrets, such
/// as `.env`, are never among them.
pub fn project_reads(project_dir: &Path) -> Vec<PathBuf> {
    let mut paths = project_reads_with_capacity(project_dir, 0);
    paths.sort_unstable();
    paths
}

fn project_reads_with_capacity(project_dir: &Path, additional: usize) -> Vec<PathBuf> {
    let mut paths = Vec::with_capacity(12 + additional);
    paths.push(project_dir.join("node_modules"));
    paths.extend(lpm_common::project_package_dirs(project_dir));
    if let Ok(entries) = std::fs::read_dir(project_dir) {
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
    paths
}

#[cfg(test)]
mod tests {
    use super::project_reads;

    #[test]
    fn a_projects_reads_are_its_dependencies_manifests_and_configuration_alone() {
        let project = tempfile::tempdir().unwrap();
        let root = project.path();
        for file in [
            "package.json",
            "lpm.lock",
            "pnpm-lock.yaml",
            "tsconfig.json",
            "tsconfig.base.json",
            ".env",
            "notes.txt",
            "src/index.ts",
        ] {
            std::fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
            std::fs::write(root.join(file), "").unwrap();
        }
        std::fs::create_dir(root.join("tsconfig.dir.json")).unwrap();

        let [wrappers, nested] = lpm_common::project_package_dirs(root);
        let mut expected = vec![
            root.join("node_modules"),
            wrappers,
            nested,
            root.join("package.json"),
            root.join("lpm.lock"),
            root.join("pnpm-lock.yaml"),
            root.join("tsconfig.json"),
            root.join("tsconfig.base.json"),
        ];
        expected.sort_unstable();
        assert_eq!(project_reads(root), expected);
    }
}
