use crate::SandboxSpec;
use std::path::{Path, PathBuf};

pub(crate) fn allowed_project_reads(spec: &SandboxSpec) -> Vec<PathBuf> {
    if spec.read_project_full {
        return vec![spec.project_dir.clone()];
    }
    let own_link_nm = own_project_local_link_node_modules(&spec.project_dir, &spec.package_dir);
    let mut paths = project_reads_with_capacity(
        &spec.project_dir,
        spec.secret_read_allow.len() + 2,
        own_link_nm.is_some(),
    );
    if let Some(link_nm) = own_link_nm {
        paths.push(link_nm);
    }
    paths.extend_from_slice(&spec.secret_read_allow);
    paths.sort_unstable();
    paths.dedup();
    paths
}

fn has_project_local_virtual_store(project_dir: &Path) -> bool {
    // Fail closed if `node_modules/.lpm` exists in any form (real dir, symlink,
    // or Windows junction) so a planted symlink can never widen `node_modules/`
    // reads recursively.
    project_dir
        .join("node_modules")
        .join(".lpm")
        .symlink_metadata()
        .is_ok()
}

/// If `package_dir` lives inside `<root>/node_modules/.lpm/<key>/node_modules/<pkg>`
/// (either the project's own or an owning workspace root's `.lpm/`), return
/// `<root>/node_modules/.lpm/<key>/node_modules` so the script can traverse
/// its own declared dependency symlinks without exposing sibling `<other-key>` entries.
fn own_project_local_link_node_modules(project_dir: &Path, package_dir: &Path) -> Option<PathBuf> {
    let extract = |base: &Path, target: &Path| -> Option<PathBuf> {
        let rest = target.strip_prefix(base).ok()?;
        let mut comps = rest.components();
        let std::path::Component::Normal(key) = comps.next()? else {
            return None;
        };
        let std::path::Component::Normal(nm) = comps.next()? else {
            return None;
        };
        (nm == "node_modules").then(|| base.join(key).join("node_modules"))
    };
    let canon_pkg = std::fs::canonicalize(package_dir).ok();
    for ancestor in project_dir.ancestors() {
        let store_root = ancestor.join("node_modules").join(".lpm");
        if let Some(found) = extract(&store_root, package_dir) {
            return Some(found);
        }
        if let (Some(canon_root), Some(canon_pkg)) = (
            std::fs::canonicalize(&store_root).ok(),
            canon_pkg.as_deref(),
        ) && let Some(found) = extract(&canon_root, canon_pkg)
        {
            return Some(found);
        }
    }
    None
}

/// What a sandboxed script may read of the project at `project_dir` without
/// reading all of it: its `node_modules`, the folders in `.lpm` that hold
/// installed packages, and the manifest, lockfiles and `tsconfig*.json`
/// files at its top, sorted. The files that hold a project's secrets, such
/// as `.env`, are never among them.
pub fn project_reads(project_dir: &Path) -> Vec<PathBuf> {
    let mut paths = project_reads_with_capacity(project_dir, 0, false);
    paths.sort_unstable();
    paths
}

fn project_reads_with_capacity(
    project_dir: &Path,
    additional: usize,
    package_in_local_virtual_store: bool,
) -> Vec<PathBuf> {
    let mut paths = Vec::with_capacity(12 + additional);
    if package_in_local_virtual_store || has_project_local_virtual_store(project_dir) {
        // Under the project-local virtual store (`node_modules/.lpm/`), never
        // grant recursive read access to `node_modules/`, which would expose
        // sibling packages in `node_modules/.lpm/<other-key>/`. Declared
        // dependencies come from `SandboxSpec::dependency_read_dirs`.
        let bin_dir = project_dir.join("node_modules").join(".bin");
        if bin_dir
            .symlink_metadata()
            .is_ok_and(|meta| meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta))
        {
            paths.push(bin_dir);
        }
    } else {
        paths.push(project_dir.join("node_modules"));
    }
    paths.extend(lpm_common::project_package_dirs(project_dir));
    if let Ok(entries) = std::fs::read_dir(project_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let lower = name.to_ascii_lowercase();
            let is_root_doc = lower.starts_with("readme")
                || lower.starts_with("license")
                || lower.starts_with("licence")
                || lower.starts_with("copying")
                || lower.starts_with("changelog");
            let metadata = matches!(
                name,
                "package.json"
                    | "package-lock.json"
                    | "npm-shrinkwrap.json"
                    | "yarn.lock"
                    | "pnpm-lock.yaml"
                    | "lpm.lock"
                    | "lpm.json"
                    | "pnpm-workspace.yaml"
                    | "turbo.json"
                    | "nx.json"
            ) || (name.starts_with("tsconfig") && name.ends_with(".json"))
                || (name.starts_with("jsconfig") && name.ends_with(".json"))
                || is_root_doc;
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

    #[test]
    fn project_local_virtual_store_withholds_whole_node_modules_and_sibling_packages() {
        let project = tempfile::tempdir().unwrap();
        let root = project.path();
        let store_root = root.join("node_modules/.lpm");
        let own_nm = store_root.join("evil@1.0.0+aaaaaaaaaaaaaaaa/node_modules");
        let own_pkg = own_nm.join("evil");
        let sibling_pkg = store_root.join("sibling@1.0.0+bbbbbbbbbbbbbbbb/node_modules/sibling");
        let bin_dir = root.join("node_modules/.bin");
        for dir in [&own_pkg, &sibling_pkg, &bin_dir] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(store_root.join(".manifest.json"), r#"{"schema_version":1}"#).unwrap();
        std::fs::write(root.join("package.json"), "{}").unwrap();
        std::fs::write(root.join(".env"), "SECRET=1").unwrap();

        let spec = crate::SandboxSpec {
            package_dir: own_pkg,
            project_dir: root.to_path_buf(),
            package_name: "evil".into(),
            package_version: "1.0.0".into(),
            store_root: root.join("store"),
            home_dir: root.join("home"),
            tmpdir: root.join("tmp"),
            read_project_full: false,
            secret_read_allow: Vec::new(),
            dependency_read_dirs: Vec::new(),
            dependency_links: Vec::new(),
            dependency_package_roots: Vec::new(),
            workspace_read_dirs: Vec::new(),
            source_read_dirs: Vec::new(),
            unix_socket_connect_allow: Vec::new(),
            extra_write_dirs: Vec::new(),
        };

        let allowed = super::allowed_project_reads(&spec);
        assert!(
            !allowed.contains(&root.join("node_modules")),
            "project-local virtual store must never grant recursive read on node_modules"
        );
        assert!(
            !allowed.contains(&store_root),
            "project-local virtual store must never grant recursive read on node_modules/.lpm"
        );
        assert!(
            !allowed.contains(&sibling_pkg),
            "sibling packages under node_modules/.lpm must not be in allowed_project_reads"
        );
        assert!(
            !allowed.contains(&root.join(".env")),
            ".env must never be in allowed_project_reads"
        );
        assert!(
            allowed.contains(&own_nm),
            "the script's own link-entry node_modules must stay readable for declared dep symlinks"
        );
        assert!(allowed.contains(&bin_dir));
        assert!(allowed.contains(&root.join("package.json")));
    }

    #[test]
    fn project_local_virtual_store_without_manifest_still_withholds_node_modules() {
        let project = tempfile::tempdir().unwrap();
        let root = project.path();
        let store_root = root.join("node_modules/.lpm");
        let own_nm = store_root.join("evil@1.0.0+aaaaaaaaaaaaaaaa/node_modules");
        let own_pkg = own_nm.join("evil");
        let sibling_pkg = store_root.join("sibling@1.0.0+bbbbbbbbbbbbbbbb/node_modules/sibling");
        for dir in [&own_pkg, &sibling_pkg] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(root.join("package.json"), "{}").unwrap();
        // Deliberately omit `.manifest.json` so we prove absence of the
        // manifest never fails open to granting recursive read on `node_modules/`.
        let allowed = project_reads(root);
        assert!(
            !allowed.contains(&root.join("node_modules")),
            "missing .manifest.json must not expose node_modules/.lpm sibling packages"
        );
    }

    #[test]
    fn project_reads_includes_root_docs_and_workspace_configs_while_withholding_secrets() {
        let project = tempfile::tempdir().unwrap();
        let root = project.path();
        for file in [
            "package.json",
            "README.md",
            "LICENSE",
            "LICENCE.txt",
            "COPYING",
            "CHANGELOG.md",
            "lpm.json",
            "pnpm-workspace.yaml",
            "turbo.json",
            "nx.json",
            "jsconfig.json",
            "jsconfig.base.json",
            ".env",
            ".env.local",
            ".npmrc",
            "notes.txt",
            "src/index.ts",
        ] {
            std::fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
            std::fs::write(root.join(file), "x").unwrap();
        }
        let allowed = project_reads(root);
        for expected in [
            "README.md",
            "LICENSE",
            "LICENCE.txt",
            "COPYING",
            "CHANGELOG.md",
            "lpm.json",
            "pnpm-workspace.yaml",
            "turbo.json",
            "nx.json",
            "jsconfig.json",
            "jsconfig.base.json",
        ] {
            assert!(
                allowed.contains(&root.join(expected)),
                "{expected} should be readable by workspace publish scripts: {allowed:?}"
            );
        }
        for excluded in [".env", ".env.local", ".npmrc", "notes.txt", "src/index.ts"] {
            assert!(
                !allowed.contains(&root.join(excluded)),
                "{excluded} must never be readable in project_reads: {allowed:?}"
            );
        }
    }
}
