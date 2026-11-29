use super::StoreVerifyEntry;
use crate::commands::manifest_metadata::graph::{PackageIndexes, unique_package_targets_for_kind};
use crate::npm_public_source::LockfileRootIndex;
use lpm_common::sanitize_terminal_inline;
use lpm_lockfile::{LockedPackage, Lockfile};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Component, Path, PathBuf};

#[derive(Default)]
pub(super) struct LockfileVerification {
    pub expected: HashMap<usize, String>,
    pub issues: Vec<String>,
    status: &'static str,
    packages: usize,
    bindings: HashMap<usize, Vec<usize>>,
    compared: HashSet<usize>,
}

impl LockfileVerification {
    pub fn attach(&self, output: &mut serde_json::Value, deep: bool) {
        if deep {
            output["lockfile_comparison"] = serde_json::json!({
                "status": self.status(),
                "packages": self.packages,
                "compared_packages": self.compared.len(),
                "uncompared_packages": self.packages.saturating_sub(self.compared.len()),
            });
        }
    }

    pub fn record_comparison(&mut self, entry_index: usize) {
        if let Some(packages) = self.bindings.get(&entry_index) {
            self.compared.extend(packages.iter().copied());
        }
    }

    fn status(&self) -> &str {
        if self.status == "loaded" {
            if self.compared.len() == self.packages {
                "complete"
            } else {
                "partial"
            }
        } else {
            self.status
        }
    }

    pub fn print_scope(&self) {
        if self.status() == "partial" {
            crate::install_ui::warn_untrusted(&format!(
                "Lockfile comparison covered {} of {} package records with integrity; {} had no comparable installed store entry",
                self.compared.len(),
                self.packages,
                self.packages - self.compared.len()
            ));
        }
    }
}

struct FastCanonicalResolver<'a> {
    store_root: &'a Path,
    canonical_store_root: Option<PathBuf>,
    verified_real_dirs: HashMap<PathBuf, bool>,
    canonical_parents: HashMap<PathBuf, Option<PathBuf>>,
}

impl<'a> FastCanonicalResolver<'a> {
    fn new(store_root: &'a Path) -> Self {
        let canonical_store_root = store_root.canonicalize().ok();
        let mut verified_real_dirs = HashMap::new();
        let root_is_real = std::fs::symlink_metadata(store_root)
            .is_ok_and(|meta| meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta));
        verified_real_dirs.insert(store_root.to_path_buf(), root_is_real);
        Self {
            store_root,
            canonical_store_root,
            verified_real_dirs,
            canonical_parents: HashMap::new(),
        }
    }

    fn is_verified_real_dir_under_store(&mut self, path: &Path) -> bool {
        if let Some(&cached) = self.verified_real_dirs.get(path) {
            return cached;
        }
        let Ok(relative) = path.strip_prefix(self.store_root) else {
            return false;
        };
        if !*self
            .verified_real_dirs
            .get(self.store_root)
            .unwrap_or(&false)
        {
            return false;
        }
        let mut current = self.store_root.to_path_buf();
        for component in relative.components() {
            let Component::Normal(name) = component else {
                return false;
            };
            current.push(name);
            let is_real = if let Some(&cached) = self.verified_real_dirs.get(&current) {
                cached
            } else {
                let real = std::fs::symlink_metadata(&current)
                    .is_ok_and(|meta| meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta));
                self.verified_real_dirs.insert(current.clone(), real);
                real
            };
            if !is_real {
                return false;
            }
        }
        true
    }

    fn canonical_store_entry_path(&mut self, dir: &Path) -> Option<PathBuf> {
        if self.canonical_store_root.is_some()
            && let Ok(relative) = dir.strip_prefix(self.store_root)
            && self.is_verified_real_dir_under_store(dir)
            && let Some(canon_root) = self.canonical_store_root.as_deref()
        {
            return Some(canon_root.join(relative));
        }
        dir.canonicalize().ok()
    }

    fn canonical_parent_dir(&mut self, parent: &Path) -> Option<PathBuf> {
        if let Some(cached) = self.canonical_parents.get(parent) {
            return cached.clone();
        }
        let resolved = if self.canonical_store_root.is_some()
            && let Ok(relative) = parent.strip_prefix(self.store_root)
            && self.is_verified_real_dir_under_store(parent)
            && let Some(canon_root) = self.canonical_store_root.as_deref()
        {
            Some(canon_root.join(relative))
        } else {
            parent.canonicalize().ok()
        };
        self.canonical_parents
            .insert(parent.to_path_buf(), resolved.clone());
        resolved
    }

    fn resolve_entry_index(
        &mut self,
        path: &Path,
        by_path: &HashMap<PathBuf, usize>,
    ) -> Option<usize> {
        match std::fs::read_link(path) {
            Ok(target) => {
                if let Some(normalized) = self.try_normalize_link_target(path, &target)
                    && let Some(&index) = by_path.get(&normalized)
                {
                    return Some(index);
                }
                path.canonicalize()
                    .ok()
                    .and_then(|canonical| by_path.get(&canonical).copied())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => {
                // Non-symlink directory (or Windows junction): try canonical parent + file name first.
                if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
                    && std::fs::symlink_metadata(path).is_ok_and(|meta| {
                        meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta)
                    })
                    && let Some(canon_parent) = self.canonical_parent_dir(parent)
                {
                    let candidate = canon_parent.join(name);
                    if let Some(&index) = by_path.get(&candidate) {
                        return Some(index);
                    }
                }
                path.canonicalize()
                    .ok()
                    .and_then(|canonical| by_path.get(&canonical).copied())
            }
        }
    }

    fn try_normalize_link_target(&mut self, link_path: &Path, target: &Path) -> Option<PathBuf> {
        if target.is_absolute() {
            if let Some(canon_root) = self.canonical_store_root.as_deref()
                && let Ok(relative) = target.strip_prefix(self.store_root)
            {
                return normalize_leading_parent_only(canon_root, relative);
            }
            let mut normalized = PathBuf::new();
            let mut seen_normal = false;
            for component in target.components() {
                match component {
                    Component::CurDir => {}
                    Component::ParentDir => {
                        if seen_normal || !normalized.pop() {
                            return None;
                        }
                    }
                    Component::Normal(part) => {
                        seen_normal = true;
                        normalized.push(part);
                    }
                    Component::RootDir | Component::Prefix(_) => {
                        normalized.push(component);
                    }
                }
            }
            return Some(normalized);
        }

        let parent = link_path.parent()?;
        let canon_parent = self.canonical_parent_dir(parent)?;
        normalize_leading_parent_only(&canon_parent, target)
    }
}

/// Apply a relative path onto an already-canonical base directory when `..`
/// segments appear only before normal components. Any `dir/..` sequence falls
/// back to `fs::canonicalize()` because `dir` could itself be a symlink.
fn normalize_leading_parent_only(canon_base: &Path, relative: &Path) -> Option<PathBuf> {
    let mut result = canon_base.to_path_buf();
    let mut seen_normal = false;
    for component in relative.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if seen_normal || !result.pop() {
                    return None;
                }
            }
            Component::Normal(part) => {
                seen_normal = true;
                result.push(part);
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(result)
}

pub(super) fn load(
    deep: bool,
    store_root: &Path,
    entries: &[StoreVerifyEntry],
) -> LockfileVerification {
    let mut result = LockfileVerification::default();
    if !deep {
        return result;
    }
    let project = std::env::current_dir()
        .map_err(|error| error.to_string())
        .and_then(|cwd| match Lockfile::read_for_project(&cwd) {
            Ok(project) => Ok(Some(project)),
            Err(lpm_lockfile::LockfileError::NotFound(_)) => Ok(None),
            Err(error) => Err(error.to_string()),
        });
    let project = match project {
        Ok(Some(project)) => project,
        Ok(None) => {
            result.status = "not_found";
            return result;
        }
        Err(error) => {
            result.status = "unreadable";
            result.issues.push(format!(
                "lpm.lock — unreadable: {}",
                sanitize_terminal_inline(&error)
            ));
            return result;
        }
    };
    let lockfile = &project.lockfile;
    result.packages = lockfile
        .packages
        .iter()
        .filter(|package| package.integrity.is_some())
        .count();
    let project_dir = project
        .path
        .parent()
        .unwrap_or(Path::new("."))
        .join(&project.importer);
    let mut resolver = FastCanonicalResolver::new(store_root);
    let mut by_path = HashMap::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        if let Some(canonical) = resolver.canonical_store_entry_path(&entry.dir) {
            by_path.insert(canonical, index);
        }
    }
    let package_indices: HashMap<_, _> = lockfile
        .packages
        .iter()
        .enumerate()
        .map(|(index, package)| (package as *const LockedPackage, index))
        .collect();
    let roots = LockfileRootIndex::new(Some(lockfile));
    let indexes = PackageIndexes::new(&lockfile.packages);
    let mut queue = VecDeque::new();
    let root_node_modules = project_dir.join("node_modules");
    for (local, resolution) in &lockfile.root_resolutions {
        let Some(package) = roots.root_package(local, &resolution.package) else {
            continue;
        };
        let Some(&package_index) = package_indices.get(&(package as *const LockedPackage)) else {
            continue;
        };
        let path = root_node_modules.join(local);
        if let Some(entry_index) = resolver.resolve_entry_index(&path, &by_path) {
            queue.push_back((package_index, entry_index));
        }
    }
    let mut visited = HashSet::new();
    let mut path_buf = PathBuf::with_capacity(256);
    while let Some((package_index, entry_index)) = queue.pop_front() {
        if !visited.insert((package_index, entry_index)) {
            continue;
        }
        let package = &lockfile.packages[package_index];
        let entry = &entries[entry_index];
        if let Some(integrity) = &package.integrity {
            if let Some(prior) = result.expected.get(&entry_index) {
                if prior != integrity {
                    result.issues.push(format!(
                        "{}@{} — one store entry is bound to conflicting lockfile integrity records",
                        sanitize_terminal_inline(&entry.name),
                        sanitize_terminal_inline(&entry.version)
                    ));
                    continue;
                }
            } else {
                result.expected.insert(entry_index, integrity.clone());
            }
            result
                .bindings
                .entry(entry_index)
                .or_default()
                .push(package_index);
        }
        if package.name != entry.name || package.version != entry.version {
            result.issues.push(format!(
                "{}@{} — installed link selects {}@{} instead of the locked package",
                sanitize_terminal_inline(&package.name),
                sanitize_terminal_inline(&package.version),
                sanitize_terminal_inline(&entry.name),
                sanitize_terminal_inline(&entry.version)
            ));
            continue;
        }
        if entry.store_version.is_none() {
            continue;
        }
        for (local, target) in unique_targets(package, &indexes) {
            path_buf.clear();
            path_buf.push(&entry.dir);
            if local == package.name {
                path_buf.push("node_modules");
            } else {
                path_buf.pop();
                if package.name.starts_with('@') {
                    path_buf.pop();
                }
            }
            path_buf.push(local);
            if let Some(next_entry) = resolver.resolve_entry_index(&path_buf, &by_path) {
                queue.push_back((target, next_entry));
            }
        }
    }
    result.status = "loaded";
    result
}

fn unique_targets<'a>(
    package: &'a LockedPackage,
    indexes: &PackageIndexes<'_>,
) -> HashMap<&'a str, usize> {
    let mut targets = HashMap::new();
    let mut claimed = HashSet::new();
    for peers in [false, true] {
        let Ok(candidates) = unique_package_targets_for_kind(package, indexes, peers) else {
            // An unresolved ordinary slot still shadows a peer at the same path.
            // Do not guess peer bindings after ordinary target resolution fails.
            return targets;
        };
        for (local, target) in candidates {
            if claimed.insert(local) {
                targets.insert(local, target);
            }
        }
    }
    targets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_canonical_resolver_matches_canonicalize_for_store_entries_and_links() {
        let temp = tempfile::tempdir().expect("tempdir");
        let store_root = temp.path().join("store");
        let entry_a = store_root.join("v2/links/hash-a/node_modules/pkg-a");
        let entry_b = store_root.join("v2/links/hash-b/node_modules/@scope/pkg-b");
        std::fs::create_dir_all(&entry_a).unwrap();
        std::fs::create_dir_all(&entry_b).unwrap();

        let mut resolver = FastCanonicalResolver::new(&store_root);
        let canon_a = resolver
            .canonical_store_entry_path(&entry_a)
            .expect("entry a canonical path");
        let canon_b = resolver
            .canonical_store_entry_path(&entry_b)
            .expect("entry b canonical path");
        assert_eq!(canon_a, entry_a.canonicalize().unwrap());
        assert_eq!(canon_b, entry_b.canonicalize().unwrap());

        let by_path = HashMap::from([(canon_a, 0usize), (canon_b, 1usize)]);
        assert_eq!(resolver.resolve_entry_index(&entry_a, &by_path), Some(0));
        assert_eq!(resolver.resolve_entry_index(&entry_b, &by_path), Some(1));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            // Relative sibling dependency link inside virtual store (leading .. only).
            let scoped_parent = store_root.join("v2/links/hash-a/node_modules/@scope");
            std::fs::create_dir_all(&scoped_parent).unwrap();
            let rel_link = scoped_parent.join("pkg-b");
            symlink("../../../hash-b/node_modules/@scope/pkg-b", &rel_link).unwrap();
            assert_eq!(
                rel_link.canonicalize().unwrap(),
                entry_b.canonicalize().unwrap()
            );
            assert_eq!(resolver.resolve_entry_index(&rel_link, &by_path), Some(1));

            // Absolute symlink under store_root (even before macOS /var -> /private/var canonicalization).
            let project_nm = temp.path().join("project/node_modules");
            std::fs::create_dir_all(&project_nm).unwrap();
            let abs_link = project_nm.join("pkg-a");
            symlink(&entry_a, &abs_link).unwrap();
            assert_eq!(resolver.resolve_entry_index(&abs_link, &by_path), Some(0));

            // Non-leading `dir/..` symlink must still resolve accurately via canonicalize fallback.
            let alias_dir = temp.path().join("alias-to-hash-b");
            symlink(store_root.join("v2/links/hash-b"), &alias_dir).unwrap();
            let tricky_link = project_nm.join("tricky");
            symlink(
                "../../alias-to-hash-b/node_modules/../node_modules/@scope/pkg-b",
                &tricky_link,
            )
            .unwrap();
            assert_eq!(
                resolver.resolve_entry_index(&tricky_link, &by_path),
                Some(1)
            );

            // Missing link returns None cleanly.
            assert_eq!(
                resolver.resolve_entry_index(&project_nm.join("missing"), &by_path),
                None
            );
        }
    }
}
