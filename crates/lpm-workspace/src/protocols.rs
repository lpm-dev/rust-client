use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};

use crate::discovery::Workspace;

/// Resolved local workspace target for a dependency declaration `(dep_key, spec)`
/// evaluated relative to a manifest directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceDependencyTarget {
    /// The specifier does not reference a local workspace member or root.
    NotLocal,
    /// Resolved to `workspace.members[index]`.
    Member(usize),
    /// Resolved to `workspace.root` (when not matched by a member entry).
    Root,
    /// An explicit `workspace:` specifier whose target path or name does not
    /// exist in the workspace.
    Missing,
    /// A name-based `workspace:` specifier matched multiple workspace members
    /// declaring the same package name.
    Ambiguous { name: String, paths: Vec<PathBuf> },
}

enum NameTargetSlot {
    Single(usize),
    Ambiguous(Vec<PathBuf>),
}

struct CanonicalPathIndex {
    by_path: HashMap<PathBuf, usize>,
    lex_to_canon: HashMap<PathBuf, PathBuf>,
    root_path: Option<PathBuf>,
}

/// Pre-indexed workspace lookup table for resolving dependency declarations
/// without O(E × N) canonicalization syscalls.
///
/// Build once per workspace when resolving multiple dependency edges (e.g.
/// graph construction, publish dependency rewriting), or use the convenience
/// wrapper [`workspace_dependency_target`] for one-off lookups.
pub struct WorkspaceTargetIndex<'a> {
    workspace: &'a Workspace,
    by_name: HashMap<&'a str, NameTargetSlot>,
    by_lex_path: HashMap<PathBuf, usize>,
    root_lex_path: PathBuf,
    canonical: OnceCell<CanonicalPathIndex>,
}

impl<'a> WorkspaceTargetIndex<'a> {
    /// Precompute name and lexical path indices in O(N) over `workspace.members`.
    /// Canonical filesystem paths are computed lazily on the first path lookup
    /// that exists on disk.
    pub fn new(workspace: &'a Workspace) -> Self {
        let member_count = workspace.members.len();
        let mut by_name: HashMap<&'a str, NameTargetSlot> = HashMap::with_capacity(member_count);
        let mut by_lex_path: HashMap<PathBuf, usize> = HashMap::with_capacity(member_count * 2);

        for (idx, member) in workspace.members.iter().enumerate() {
            if let Some(name) = member.package.name.as_deref() {
                match by_name.get_mut(name) {
                    None => {
                        by_name.insert(name, NameTargetSlot::Single(idx));
                    }
                    Some(slot) => match slot {
                        NameTargetSlot::Single(first_idx) => {
                            let first_path = workspace.members[*first_idx].path.clone();
                            *slot =
                                NameTargetSlot::Ambiguous(vec![first_path, member.path.clone()]);
                        }
                        NameTargetSlot::Ambiguous(paths) => {
                            paths.push(member.path.clone());
                        }
                    },
                }
            }
            let anchored_member = anchor_path(&workspace.root, &member.path);
            let lex = normalize_lexical_path(&anchored_member);
            by_lex_path.entry(lex).or_insert(idx);
            if member.path.is_relative() {
                let raw_lex = normalize_lexical_path(&member.path);
                by_lex_path.entry(raw_lex).or_insert(idx);
            }
        }

        for slot in by_name.values_mut() {
            if let NameTargetSlot::Ambiguous(paths) = slot {
                paths.sort_unstable();
            }
        }

        let root_lex_path = normalize_lexical_path(&workspace.root);

        Self {
            workspace,
            by_name,
            by_lex_path,
            root_lex_path,
            canonical: OnceCell::new(),
        }
    }

    fn anchor_workspace_path(&self, path: &Path) -> PathBuf {
        anchor_path(&self.workspace.root, path)
    }

    fn canonical_index(&self) -> &CanonicalPathIndex {
        self.canonical.get_or_init(|| {
            let root_path = std::fs::canonicalize(&self.workspace.root).ok();
            let mut by_path = HashMap::with_capacity(self.workspace.members.len());
            let mut lex_to_canon = HashMap::with_capacity(self.workspace.members.len());
            if root_path.is_some() {
                for (idx, member) in self.workspace.members.iter().enumerate() {
                    let member_path = self.anchor_workspace_path(&member.path);
                    if let Some(canon) = canonicalize_existing_ancestor(&member_path) {
                        lex_to_canon
                            .entry(normalize_lexical_path(&member_path))
                            .or_insert_with(|| canon.clone());
                        by_path.entry(canon).or_insert(idx);
                    }
                }
            }
            CanonicalPathIndex {
                by_path,
                lex_to_canon,
                root_path,
            }
        })
    }

    /// Resolve `(dep_key, spec)` declared in `from_dir` against this workspace.
    pub fn resolve(&self, from_dir: &Path, dep_key: &str, spec: &str) -> WorkspaceDependencyTarget {
        let trimmed = spec.trim();

        if trimmed.starts_with("workspace:") {
            if let Some(rel) = workspace_relative_path(trimmed) {
                return self.resolve_path_target(from_dir, Path::new(rel), true, false);
            }
            let Some((target_name, _)) = parse_workspace_protocol(dep_key, trimmed) else {
                return WorkspaceDependencyTarget::Missing;
            };
            return self.resolve_name_target(target_name);
        }

        if let Some(rel) = trimmed
            .strip_prefix("link:")
            .or_else(|| trimmed.strip_prefix("file:"))
        {
            if rel.is_empty() {
                return WorkspaceDependencyTarget::NotLocal;
            }
            return self.resolve_path_target(from_dir, Path::new(rel), false, false);
        }

        WorkspaceDependencyTarget::NotLocal
    }

    /// Stricter variant of [`Self::resolve`] for publish-time rewriting of
    /// relative `workspace:` paths.
    ///
    /// Accepts a relative `workspace:` target only when:
    /// - it matches a workspace member's root directory (or workspace root), OR
    /// - it is an existing directory under a different workspace member (never
    ///   a self-subdirectory), with no `node_modules` path segment and no
    ///   intermediate or leaf `package.json` declaring a foreign `"name"`
    ///   (manifests without `"name"`, such as `{"type":"module"}`, are allowed).
    ///
    /// Arbitrary subdirectories with nested third-party `package.json` files,
    /// non-existent paths, files/tarballs, and self-subdirectories return
    /// [`WorkspaceDependencyTarget::Missing`] so publish refuses them cleanly.
    pub fn resolve_for_publish(
        &self,
        from_dir: &Path,
        dep_key: &str,
        spec: &str,
    ) -> WorkspaceDependencyTarget {
        let trimmed = spec.trim();
        if let Some(rel) = workspace_relative_path(trimmed) {
            return self.resolve_path_target(from_dir, Path::new(rel), true, true);
        }
        self.resolve(from_dir, dep_key, trimmed)
    }

    fn resolve_path_target(
        &self,
        from_dir: &Path,
        rel_path: &Path,
        missing_when_absent: bool,
        strict_publish: bool,
    ) -> WorkspaceDependencyTarget {
        let anchored_from = self.anchor_workspace_path(from_dir);
        let joined = if rel_path.is_absolute() {
            rel_path.to_path_buf()
        } else {
            anchored_from.join(rel_path)
        };

        let canon_index = self.canonical_index();
        if canon_index.root_path.is_some() {
            let anchored_lex = normalize_lexical_path(&anchored_from);
            let canon_from = canon_index
                .lex_to_canon
                .get(&anchored_lex)
                .cloned()
                .filter(|p| p.exists())
                .or_else(|| std::fs::canonicalize(&anchored_from).ok());
            if let Some(canon_from) = canon_from {
                // Real workspace on disk where the declaring directory exists:
                // resolve from `canon_from` so symlinks are preserved and `..`
                // across non-existent or non-directory segments is rejected
                // identically on Unix and Windows verbatim (`\\?\`) paths.
                let Some(canon_target) = resolve_from_canonical_base(&canon_from, rel_path) else {
                    return if missing_when_absent {
                        WorkspaceDependencyTarget::Missing
                    } else {
                        WorkspaceDependencyTarget::NotLocal
                    };
                };
                return self.match_resolved_path(
                    &anchored_from,
                    &canon_target,
                    &canon_target,
                    &canon_index.by_path,
                    canon_index.root_path.as_deref(),
                    true,
                    missing_when_absent,
                    strict_publish,
                );
            }
            // If the workspace root exists on disk and has at least one real
            // member on disk, a non-existent `from_dir` must not fall back to
            // pure lexical resolution.
            if canon_index.by_path.keys().any(|p| p.exists()) {
                return if missing_when_absent {
                    WorkspaceDependencyTarget::Missing
                } else {
                    WorkspaceDependencyTarget::NotLocal
                };
            }
        }

        // Pure lexical fallback for synthetic in-memory workspaces whose root
        // or declaring member directory does not exist on disk.
        let lex_target = normalize_lexical_path(&joined);
        self.match_resolved_path(
            &anchored_from,
            &joined,
            &lex_target,
            &self.by_lex_path,
            Some(&self.root_lex_path),
            false,
            missing_when_absent,
            strict_publish,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn match_resolved_path(
        &self,
        from_dir: &Path,
        joined: &Path,
        resolved_target: &Path,
        by_path: &HashMap<PathBuf, usize>,
        root_path: Option<&Path>,
        use_canonical: bool,
        missing_when_absent: bool,
        strict_publish: bool,
    ) -> WorkspaceDependencyTarget {
        if let Some(&idx) = by_path.get(resolved_target) {
            return WorkspaceDependencyTarget::Member(idx);
        }
        if let Some((idx, member_root)) =
            nearest_containing_member_with_root(by_path, resolved_target)
        {
            if !strict_publish
                || self.is_valid_publish_member_subdir(
                    from_dir,
                    joined,
                    resolved_target,
                    idx,
                    member_root,
                    by_path,
                    use_canonical,
                )
            {
                return WorkspaceDependencyTarget::Member(idx);
            }
            return if missing_when_absent {
                WorkspaceDependencyTarget::Missing
            } else {
                WorkspaceDependencyTarget::NotLocal
            };
        }
        if root_path == Some(resolved_target) {
            return WorkspaceDependencyTarget::Root;
        }
        if missing_when_absent {
            WorkspaceDependencyTarget::Missing
        } else {
            WorkspaceDependencyTarget::NotLocal
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn is_valid_publish_member_subdir(
        &self,
        from_dir: &Path,
        joined: &Path,
        resolved_target: &Path,
        member_idx: usize,
        member_root: &Path,
        by_path: &HashMap<PathBuf, usize>,
        use_canonical: bool,
    ) -> bool {
        let member = &self.workspace.members[member_idx];

        // Never rewrite a subdirectory of the declaring package itself (even if
        // it matches `publishConfig.directory`), and require the target to be
        // an existing directory (not a regular file/tarball or missing path).
        let from_member = self.resolve_containing_member_for_dir(from_dir, by_path, use_canonical);
        if from_member == Some(member_idx) {
            return false;
        }
        let Ok(meta) = std::fs::metadata(joined) else {
            return false;
        };
        if !meta.is_dir() {
            return false;
        }

        // Reject any `node_modules` segment inside the member path.
        if let Ok(rel_inside) = resolved_target.strip_prefix(member_root)
            && rel_inside
                .components()
                .any(|c| matches!(c, Component::Normal(seg) if seg == "node_modules"))
        {
            return false;
        }

        // Walk every directory from `resolved_target` (inclusive) up to
        // `member_root` (exclusive) and reject any intermediate or leaf
        // directory declaring a foreign `package.json` `"name"`. A manifest
        // without `"name"` (e.g. `dist/package.json` with `{"type":"module"}`)
        // is not a foreign package.
        let mut cursor = resolved_target.to_path_buf();
        while cursor != member_root {
            let sub_manifest = cursor.join("package.json");
            match std::fs::metadata(&sub_manifest) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Ok(sub_meta) if sub_meta.is_file() => {
                    let Ok(sub_pkg) = crate::read_package_json(&sub_manifest) else {
                        return false;
                    };
                    if let Some(sub_name) = sub_pkg.name.as_deref()
                        && member.package.name.as_deref() != Some(sub_name)
                    {
                        return false;
                    }
                }
                _ => return false,
            }
            let Some(parent) = cursor.parent() else {
                break;
            };
            cursor = parent.to_path_buf();
        }

        true
    }

    fn resolve_containing_member_for_dir(
        &self,
        dir: &Path,
        by_path: &HashMap<PathBuf, usize>,
        use_canonical: bool,
    ) -> Option<usize> {
        let anchored = self.anchor_workspace_path(dir);
        let resolved = if use_canonical {
            canonicalize_existing_ancestor(&anchored)
                .unwrap_or_else(|| normalize_lexical_path(&anchored))
        } else {
            normalize_lexical_path(&anchored)
        };
        by_path
            .get(&resolved)
            .copied()
            .or_else(|| nearest_containing_member(by_path, &resolved))
    }

    fn resolve_name_target(&self, target_name: &str) -> WorkspaceDependencyTarget {
        match self.by_name.get(target_name) {
            Some(NameTargetSlot::Single(idx)) => WorkspaceDependencyTarget::Member(*idx),
            Some(NameTargetSlot::Ambiguous(paths)) => WorkspaceDependencyTarget::Ambiguous {
                name: target_name.to_string(),
                paths: paths.clone(),
            },
            None => {
                if self.workspace.root_package.name.as_deref() == Some(target_name) {
                    WorkspaceDependencyTarget::Root
                } else {
                    WorkspaceDependencyTarget::Missing
                }
            }
        }
    }
}

/// Find the nearest containing workspace member for a subdirectory path (e.g.
/// `packages/core/dist` -> `packages/core`), walking ancestors in O(depth).
fn nearest_containing_member(by_path: &HashMap<PathBuf, usize>, target: &Path) -> Option<usize> {
    nearest_containing_member_with_root(by_path, target).map(|(idx, _)| idx)
}

fn nearest_containing_member_with_root<'a>(
    by_path: &HashMap<PathBuf, usize>,
    target: &'a Path,
) -> Option<(usize, &'a Path)> {
    for ancestor in target.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        if let Some(&idx) = by_path.get(ancestor) {
            return Some((idx, ancestor));
        }
    }
    None
}

/// Resolve which workspace member (or root) a dependency declaration
/// `(dep_key, spec)` inside `from_dir` points to.
///
/// Handles:
/// - Relative `workspace:` paths (`workspace:../core`, `workspace:../core/dist`, etc.)
/// - Local `link:` and `file:` paths that point to a workspace member, a
///   subdirectory inside a workspace member, or the workspace root
/// - Name and alias `workspace:` forms (`workspace:*`, `workspace:other@*`,
///   `workspace:@scope/pkg@^`), detecting duplicate member names as
///   [`WorkspaceDependencyTarget::Ambiguous`].
///
/// Non-local specifiers (registry ranges, URLs, `catalog:`, or `link:`/`file:`
/// paths pointing outside the workspace) return
/// [`WorkspaceDependencyTarget::NotLocal`].
pub fn workspace_dependency_target(
    workspace: &Workspace,
    from_dir: &Path,
    dep_key: &str,
    spec: &str,
) -> WorkspaceDependencyTarget {
    let trimmed = spec.trim();
    if !trimmed.starts_with("workspace:")
        && !trimmed.starts_with("link:")
        && !trimmed.starts_with("file:")
    {
        return WorkspaceDependencyTarget::NotLocal;
    }
    WorkspaceTargetIndex::new(workspace).resolve(from_dir, dep_key, trimmed)
}

/// Anchor `path` against `workspace_root` without double-prefixing when both
/// `workspace_root` and `path` are relative and `path` already starts with
/// `workspace_root` (e.g. `discover_workspace("repo")` producing member path
/// `"repo/packages/core"`).
fn anchor_path(workspace_root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    if workspace_root.is_relative() && path.starts_with(workspace_root) {
        return path.to_path_buf();
    }
    workspace_root.join(path)
}

/// Resolve `rel_path` step-by-step starting from an already-canonicalized
/// existing directory `canon_base`.
///
/// Stepping component-by-component guarantees identical behavior on Unix and
/// Windows verbatim (`\\?\`) paths:
/// - Symlinks in existing components are resolved as soon as encountered.
/// - `..` on an existing canonical path uses `Path::parent()` (avoiding Windows
///   verbatim `Path::join("..")` quirks).
/// - Once a non-existent segment is entered, any subsequent `..` returns `None`
///   instead of silently collapsing across a missing directory.
fn resolve_from_canonical_base(canon_base: &Path, rel_path: &Path) -> Option<PathBuf> {
    if rel_path.is_absolute() {
        return canonicalize_existing_ancestor(rel_path);
    }

    // Fast path: when `rel_path` has only leading `..`/`.` followed by normal
    // segments (no `..` after a normal segment), apply leading `..` with
    // `parent()` and issue a single `canonicalize` syscall.
    let mut fast_base = canon_base;
    let mut saw_normal = false;
    let mut has_late_parent = false;
    let mut has_root_or_prefix = false;
    let mut trailing_normals: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if saw_normal {
                    has_late_parent = true;
                    break;
                }
                if !fast_base.is_dir() {
                    return None;
                }
                fast_base = fast_base.parent()?;
            }
            Component::Normal(seg) => {
                saw_normal = true;
                trailing_normals.push(seg);
            }
            Component::RootDir | Component::Prefix(_) => {
                has_root_or_prefix = true;
                break;
            }
        }
    }
    if has_root_or_prefix {
        return canonicalize_existing_ancestor(rel_path);
    }
    if !has_late_parent {
        if trailing_normals.is_empty() {
            return Some(fast_base.to_path_buf());
        }
        let mut candidate = fast_base.to_path_buf();
        for seg in &trailing_normals {
            candidate.push(seg);
        }
        if let Ok(canon) = std::fs::canonicalize(&candidate) {
            return Some(canon);
        }
        // Single-syscall fast path missed (e.g. missing leaf `dist`): fall
        // through to step component-by-component from `fast_base`.
        let mut current = fast_base.to_path_buf();
        let mut in_nonexistent_suffix = false;
        for seg in trailing_normals {
            if in_nonexistent_suffix {
                current.push(seg);
            } else {
                if !current.is_dir() {
                    return None;
                }
                let next = current.join(seg);
                match std::fs::canonicalize(&next) {
                    Ok(canon) => current = canon,
                    Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => return None,
                    Err(_) => {
                        current = next;
                        in_nonexistent_suffix = true;
                    }
                }
            }
        }
        return Some(current);
    }

    let mut current = canon_base.to_path_buf();
    let mut in_nonexistent_suffix = false;
    for comp in rel_path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                if in_nonexistent_suffix {
                    current.push(seg);
                } else {
                    if !current.is_dir() {
                        return None;
                    }
                    let candidate = current.join(seg);
                    match std::fs::canonicalize(&candidate) {
                        Ok(canon) => current = canon,
                        Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => {
                            return None;
                        }
                        Err(_) => {
                            current = candidate;
                            in_nonexistent_suffix = true;
                        }
                    }
                }
            }
            Component::ParentDir => {
                if in_nonexistent_suffix || !current.is_dir() {
                    return None;
                }
                let parent = current.parent()?;
                current = parent.to_path_buf();
            }
            Component::RootDir | Component::Prefix(_) => {
                return canonicalize_existing_ancestor(rel_path);
            }
        }
    }
    Some(current)
}

/// Canonicalize `path` if it exists, or walk upward in O(depth) to canonicalize
/// the longest existing ancestor prefix and apply the non-existent suffix
/// components on top of it (preserving symlinks in existing ancestors even
/// before leaf subdirectories such as `dist` are created).
///
/// Rejects `..` (`Component::ParentDir`) appearing within the non-existent
/// suffix so traversing out of a non-existent directory on a real filesystem
/// never silently collapses to a sibling path.
fn canonicalize_existing_ancestor(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    let mut comps = path.components();
    let mut suffix: Vec<Component<'_>> = Vec::new();
    while let Some(last) = comps.next_back() {
        suffix.push(last);
        let prefix = comps.as_path();
        if prefix.as_os_str().is_empty() {
            break;
        }
        if let Ok(mut canon_prefix) = std::fs::canonicalize(prefix) {
            if suffix
                .iter()
                .any(|comp| matches!(comp, Component::ParentDir))
            {
                return None;
            }
            for comp in suffix.into_iter().rev() {
                if !matches!(comp, Component::CurDir) {
                    canon_prefix.push(comp.as_os_str());
                }
            }
            return Some(canon_prefix);
        }
    }
    None
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.push(component.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Returns the relative path portion of a `workspace:<relative-path>` specifier
/// (e.g. `workspace:./pkg/dist`, `workspace:../core`, `workspace:.`, `workspace:..`).
pub fn workspace_relative_path(raw_specifier: &str) -> Option<&str> {
    let protocol = raw_specifier.strip_prefix("workspace:")?;
    if matches!(protocol, "." | "..") || protocol.starts_with("./") || protocol.starts_with("../") {
        Some(protocol)
    } else {
        None
    }
}

/// Returns `true` when `member_version` is valid semver and satisfies `range`,
/// matching the workspace installer's npm range and prerelease wildcard rules.
pub fn version_satisfies_range(member_version: &str, range: &str) -> bool {
    let trimmed = range.trim();
    let Ok(ver) = lpm_semver::Version::parse(member_version.trim()) else {
        return false;
    };
    if trimmed.is_empty() || trimmed == "*" || trimmed == "latest" {
        return true;
    }
    let Ok(parsed) = lpm_semver::CompactRange::parse(trimmed) else {
        return false;
    };
    parsed.matches(&ver) || (parsed.is_any() && ver.is_prerelease())
}

/// Parse a non-path `workspace:` specifier into `(target_package_name, version_part)`.
///
/// Supports both standard `workspace:*` / `workspace:^` / `workspace:~` /
/// `workspace:^1.0.0` (where target is `dep_key`) and pnpm workspace aliases
/// such as `workspace:@scope/name@^` or `workspace:other@*` (where target is
/// the explicit package name before the last `@`). Returns `None` for
/// non-`workspace:` specifiers or `workspace:<relative-path>` specifiers.
pub fn parse_workspace_protocol<'a>(
    dep_key: &'a str,
    raw_specifier: &'a str,
) -> Option<(&'a str, &'a str)> {
    let protocol = raw_specifier.strip_prefix("workspace:")?;
    if workspace_relative_path(raw_specifier).is_some() {
        return None;
    }
    if let Some(rest) = protocol.strip_prefix('@') {
        if let Some((scope_and_name, version_part)) = rest.rsplit_once('@')
            && let Some((scope, pkg)) = scope_and_name.split_once('/')
            && !scope.is_empty()
            && !pkg.is_empty()
            && !pkg.contains('/')
            && !version_part.is_empty()
            && is_valid_workspace_alias_segment(scope)
            && is_valid_workspace_alias_segment(pkg)
        {
            let target = &protocol[..1 + scope_and_name.len()];
            return Some((target, version_part));
        }
        return Some((dep_key, protocol));
    }
    if let Some((pkg, version_part)) = protocol.rsplit_once('@')
        && !pkg.is_empty()
        && !pkg.contains('/')
        && !version_part.is_empty()
        && is_valid_workspace_alias_segment(pkg)
    {
        return Some((pkg, version_part));
    }
    Some((dep_key, protocol))
}

fn is_valid_workspace_alias_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && !segment.starts_with('.')
        && !segment.starts_with('_')
        && !segment.contains("..")
        && !segment.contains(['\\', ':', '?', '#', '%', '@'])
        && !segment
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
}

pub fn validate_workspace_protocol_version(
    package_name: &str,
    raw_specifier: &str,
    member_version: &str,
) -> Result<(), String> {
    let Some((target_name, protocol)) = parse_workspace_protocol(package_name, raw_specifier)
    else {
        return Err(format!(
            "dependency {package_name:?} has non-workspace specifier {raw_specifier:?}"
        ));
    };
    if matches!(protocol, "" | "*" | "^" | "~") {
        return Ok(());
    }
    let requirement = lpm_semver::VersionReq::parse(protocol).map_err(|error| {
        format!(
            "{raw_specifier} for package {target_name:?} has invalid workspace version range {protocol:?}: {error}"
        )
    })?;
    let version = lpm_semver::Version::parse(member_version).map_err(|error| {
        format!("workspace package {target_name:?} has invalid version {member_version:?}: {error}")
    })?;
    if requirement.matches(&version) {
        return Ok(());
    }
    Err(format!(
        "{raw_specifier} requires package {target_name:?} to match {protocol:?}, but the workspace member version is {member_version}"
    ))
}

pub fn resolve_workspace_protocol(
    deps: &mut HashMap<String, String>,
    workspace: &Workspace,
) -> Result<Vec<(String, String, String)>, String> {
    let mut resolved = Vec::new();

    // Build member name -> version mapping. Non-root workspace members take
    // precedence over a same-named workspace root, while duplicate names among
    // non-root members remain ambiguous.
    let mut member_versions: HashMap<&str, &str> = HashMap::new();
    let mut duplicate_names: HashSet<&str> = HashSet::new();
    for member in &workspace.members {
        let Some(name) = member.package.name.as_deref() else {
            continue;
        };
        let version = member.package.workspace_version();
        if member_versions.insert(name, version).is_some() {
            duplicate_names.insert(name);
        }
    }
    if let Some(root_name) = workspace.root_package.name.as_deref()
        && !member_versions.contains_key(root_name)
    {
        let root_version = workspace.root_package.workspace_version();
        member_versions.insert(root_name, root_version);
    }

    for (name, range) in deps.iter_mut() {
        let Some((target_name, protocol)) = parse_workspace_protocol(name, range) else {
            continue;
        };
        let target_name = target_name.to_string();
        let protocol = protocol.to_string();

        if duplicate_names.contains(target_name.as_str()) {
            let mut paths: Vec<String> = workspace
                .members
                .iter()
                .filter(|m| m.package.name.as_deref() == Some(target_name.as_str()))
                .map(|m| m.path.display().to_string())
                .collect();
            paths.sort_unstable();
            return Err(format!(
                "{range} references ambiguous package '{target_name}' declared by multiple workspace members: {}",
                paths.join(", ")
            ));
        }

        if let Some(&member_version) = member_versions.get(target_name.as_str()) {
            let original = range.clone();
            validate_workspace_protocol_version(&target_name, &original, member_version)?;
            let rewritten = match protocol.as_str() {
                "*" | "" => member_version.to_string(),
                "^" => format!("^{member_version}"),
                "~" => format!("~{member_version}"),
                // workspace:>=1.0.0 → passthrough as-is
                exact => exact.to_string(),
            };
            *range = if target_name != *name {
                format!("npm:{target_name}@{rewritten}")
            } else {
                rewritten
            };
            resolved.push((name.clone(), original, range.clone()));
        } else {
            let mut available: Vec<&str> = member_versions.keys().copied().collect();
            available.sort();
            let available_str = if available.is_empty() {
                "(none)".to_string()
            } else {
                available.join(", ")
            };
            return Err(format!(
                "{range} references package '{target_name}' which is not a workspace member. \
				 Available members: {available_str}"
            ));
        }
    }

    Ok(resolved)
}

/// One dependency rewritten from a catalog protocol reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogProtocolResolution {
    /// Catalog name used for lookup. Bare `catalog:` resolves through `default`.
    pub catalog_name: String,
    /// Dependency package name from the consumer manifest.
    pub package_name: String,
    /// Consumer-side protocol reference, e.g. `catalog:` or `catalog:testing`.
    pub reference: String,
    /// Range/specifier stored in the catalog entry.
    pub specifier: String,
}

/// Error raised while resolving a dependency's catalog protocol reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogProtocolError {
    CatalogNotFound {
        dependency: String,
        catalog: String,
        available: String,
    },
    EntryNotFound {
        dependency: String,
        catalog: String,
        available: String,
    },
    RecursiveDefinition {
        dependency: String,
        catalog: String,
        specifier: String,
    },
}

impl fmt::Display for CatalogProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CatalogProtocolError::CatalogNotFound {
                dependency,
                catalog,
                available,
            } => write!(
                f,
                "catalog '{catalog}' not found for dependency '{dependency}'. Available catalogs: {available}"
            ),
            CatalogProtocolError::EntryNotFound {
                dependency,
                catalog,
                available,
            } => write!(
                f,
                "dependency '{dependency}' not found in catalog '{catalog}'. Available: {available}"
            ),
            CatalogProtocolError::RecursiveDefinition {
                dependency,
                catalog,
                specifier,
            } => write!(
                f,
                "invalid recursive catalog entry for dependency '{dependency}' in catalog '{catalog}': catalog entry value '{specifier}' cannot use the catalog protocol recursively"
            ),
        }
    }
}

impl std::error::Error for CatalogProtocolError {}

/// Resolve `catalog:` and `catalog:{name}` protocol references in dependencies.
///
/// - `"catalog:"` resolves from `catalogs["default"]`
/// - `"catalog:testing"` resolves from `catalogs["testing"]`
///
/// Must be called before passing dependencies to the resolver.
///
/// Returns a list of catalog resolution records for logging and lockfile provenance.
pub fn resolve_catalog_protocol(
    deps: &mut HashMap<String, String>,
    catalogs: &HashMap<String, HashMap<String, String>>,
) -> Result<Vec<CatalogProtocolResolution>, CatalogProtocolError> {
    let mut resolved = Vec::new();

    for (name, range) in deps.iter_mut() {
        let Some(catalog_ref) = range.strip_prefix("catalog:") else {
            continue;
        };
        let catalog_name = catalog_name(catalog_ref).to_string();
        let version = catalog_entry(name, &catalog_name, catalogs)?;
        let original = std::mem::replace(range, version.clone());
        resolved.push(CatalogProtocolResolution {
            catalog_name,
            package_name: name.clone(),
            reference: original,
            specifier: version.clone(),
        });
    }

    Ok(resolved)
}

/// The specifier `reference`, a `catalog:` or `catalog:{name}` reference for
/// `dependency`, stands for, or `None` when `reference` is no catalog
/// reference. Resolves exactly as [`resolve_catalog_protocol`] does.
pub fn resolve_catalog_reference<'a>(
    dependency: &str,
    reference: &str,
    catalogs: &'a HashMap<String, HashMap<String, String>>,
) -> Result<Option<&'a str>, CatalogProtocolError> {
    let Some(catalog_ref) = reference.strip_prefix("catalog:") else {
        return Ok(None);
    };
    catalog_entry(dependency, catalog_name(catalog_ref), catalogs).map(|entry| Some(entry.as_str()))
}

fn catalog_name(catalog_ref: &str) -> &str {
    if catalog_ref.is_empty() {
        "default"
    } else {
        catalog_ref
    }
}

fn catalog_entry<'a>(
    dependency: &str,
    catalog_name: &str,
    catalogs: &'a HashMap<String, HashMap<String, String>>,
) -> Result<&'a String, CatalogProtocolError> {
    let catalog =
        catalogs
            .get(catalog_name)
            .ok_or_else(|| CatalogProtocolError::CatalogNotFound {
                dependency: dependency.to_string(),
                catalog: catalog_name.to_string(),
                available: format_catalog_keys(catalogs.keys()),
            })?;
    let version = catalog
        .get(dependency)
        .ok_or_else(|| CatalogProtocolError::EntryNotFound {
            dependency: dependency.to_string(),
            catalog: catalog_name.to_string(),
            available: format_catalog_keys(catalog.keys()),
        })?;
    if version.starts_with("catalog:") {
        return Err(CatalogProtocolError::RecursiveDefinition {
            dependency: dependency.to_string(),
            catalog: catalog_name.to_string(),
            specifier: version.clone(),
        });
    }
    Ok(version)
}

fn format_catalog_keys<'a>(keys: impl Iterator<Item = &'a String>) -> String {
    let mut keys: Vec<&str> = keys.map(String::as_str).collect();
    if keys.is_empty() {
        "(none)".to_string()
    } else {
        keys.sort_unstable();
        keys.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::WorkspaceMember;
    use crate::package_json::PackageJson;
    use std::collections::HashMap;

    fn make_workspace(members: Vec<(&str, &str)>) -> Workspace {
        let root = std::path::PathBuf::from("/test");
        let root_package = PackageJson {
            name: Some("root".to_string()),
            version: Some("1.0.0".to_string()),
            ..Default::default()
        };
        let members = members
            .into_iter()
            .map(|(name, version)| WorkspaceMember {
                path: root.join(format!("packages/{name}")),
                package: PackageJson {
                    name: Some(name.to_string()),
                    version: Some(version.to_string()),
                    ..Default::default()
                },
            })
            .collect();
        Workspace {
            root,
            root_package,
            members,
            skipped_member_symlinks: Vec::new(),
        }
    }

    #[test]
    fn workspace_star_resolves_to_exact() {
        let ws = make_workspace(vec![("@scope/ui", "2.3.1")]);
        let mut deps = HashMap::from([("@scope/ui".to_string(), "workspace:*".to_string())]);
        let resolved = resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["@scope/ui"], "2.3.1");
        assert_eq!(resolved.len(), 1);
    }

    #[test]
    fn workspace_caret() {
        let ws = make_workspace(vec![("utils", "1.0.0")]);
        let mut deps = HashMap::from([("utils".to_string(), "workspace:^".to_string())]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["utils"], "^1.0.0");
    }

    #[test]
    fn workspace_tilde() {
        let ws = make_workspace(vec![("utils", "1.0.0")]);
        let mut deps = HashMap::from([("utils".to_string(), "workspace:~".to_string())]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["utils"], "~1.0.0");
    }

    #[test]
    fn workspace_missing_member_errors() {
        let ws = make_workspace(vec![("utils", "1.0.0")]);
        let mut deps = HashMap::from([("missing".to_string(), "workspace:*".to_string())]);
        let err = resolve_workspace_protocol(&mut deps, &ws).unwrap_err();
        assert!(
            err.contains("not a workspace member"),
            "expected 'not a workspace member' in error, got: {err}"
        );
        assert!(
            err.contains("utils"),
            "expected available member 'utils' in error, got: {err}"
        );
    }

    #[test]
    fn non_workspace_deps_unchanged() {
        let ws = make_workspace(vec![("utils", "1.0.0")]);
        let mut deps = HashMap::from([
            ("react".to_string(), "^18.2.0".to_string()),
            ("utils".to_string(), "workspace:*".to_string()),
        ]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["react"], "^18.2.0"); // unchanged
        assert_eq!(deps["utils"], "1.0.0"); // resolved
    }

    #[test]
    fn multiple_members() {
        let ws = make_workspace(vec![("@scope/ui", "2.0.0"), ("@scope/utils", "1.5.0")]);
        let mut deps = HashMap::from([
            ("@scope/ui".to_string(), "workspace:^".to_string()),
            ("@scope/utils".to_string(), "workspace:~".to_string()),
        ]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["@scope/ui"], "^2.0.0");
        assert_eq!(deps["@scope/utils"], "~1.5.0");
    }

    #[test]
    fn workspace_empty_protocol_resolves_to_exact() {
        let ws = make_workspace(vec![("utils", "3.0.0")]);
        let mut deps = HashMap::from([("utils".to_string(), "workspace:".to_string())]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["utils"], "3.0.0");
    }

    #[test]
    fn workspace_explicit_version() {
        let ws = make_workspace(vec![("utils", "1.2.3")]);
        let mut deps = HashMap::from([("utils".to_string(), "workspace:1.2.3".to_string())]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["utils"], "1.2.3"); // exact passthrough
    }

    /// `workspace:` with arbitrary semver range is a passthrough.
    /// e.g., "workspace:>=1.0.0" for a member with version "2.0.0" → resolves to ">=1.0.0".
    #[test]
    fn workspace_semver_range_passthrough() {
        let ws = make_workspace(vec![("utils", "2.0.0")]);
        let mut deps = HashMap::from([("utils".to_string(), "workspace:>=1.0.0".to_string())]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        // The range after "workspace:" is kept as-is — the member's actual version is irrelevant
        assert_eq!(deps["utils"], ">=1.0.0");
    }

    #[test]
    fn workspace_explicit_range_rejects_a_nonmatching_member_version() {
        let ws = make_workspace(vec![("utils", "2.0.0")]);
        let mut deps = HashMap::from([("utils".to_string(), "workspace:^1.0.0".to_string())]);

        let error = resolve_workspace_protocol(&mut deps, &ws)
            .expect_err("an explicit workspace range must constrain the local member");

        assert!(error.contains("workspace:^1.0.0"), "{error}");
        assert!(error.contains("2.0.0"), "{error}");
    }

    #[test]
    fn member_without_version_defaults_to_0_0_0() {
        let root = std::path::PathBuf::from("/test");
        let ws = Workspace {
            root: root.clone(),
            root_package: PackageJson {
                name: Some("root".to_string()),
                ..Default::default()
            },
            members: vec![WorkspaceMember {
                path: root.join("packages/no-ver"),
                package: PackageJson {
                    name: Some("no-ver".to_string()),
                    version: None,
                    ..Default::default()
                },
            }],
            skipped_member_symlinks: Vec::new(),
        };
        let mut deps = HashMap::from([("no-ver".to_string(), "workspace:*".to_string())]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["no-ver"], "0.0.0");
    }

    /// Lockfile assertion: after resolve_workspace_protocol, no values contain
    /// "workspace:" prefix. This guarantees the lockfile (and published tarball)
    /// will contain concrete semver, not protocol references.
    #[test]
    fn no_workspace_protocol_survives_resolution() {
        let ws = make_workspace(vec![
            ("@scope/ui", "2.3.1"),
            ("@scope/core", "1.0.0"),
            ("utils", "3.5.0"),
        ]);
        let mut deps = HashMap::from([
            ("@scope/ui".to_string(), "workspace:*".to_string()),
            ("@scope/core".to_string(), "workspace:^".to_string()),
            ("utils".to_string(), "workspace:~".to_string()),
            ("lodash".to_string(), "^4.17.0".to_string()),
            ("react".to_string(), "^18.0.0".to_string()),
        ]);

        resolve_workspace_protocol(&mut deps, &ws).unwrap();

        for (name, range) in &deps {
            assert!(
                !range.starts_with("workspace:"),
                "{name} still has workspace: protocol after resolution: {range}"
            );
        }

        // Verify concrete values
        assert_eq!(deps["@scope/ui"], "2.3.1");
        assert_eq!(deps["@scope/core"], "^1.0.0");
        assert_eq!(deps["utils"], "~3.5.0");
        // Non-workspace deps unchanged
        assert_eq!(deps["lodash"], "^4.17.0");
        assert_eq!(deps["react"], "^18.0.0");
    }

    #[test]
    fn catalog_default_resolves() {
        let mut deps = HashMap::from([("react".to_string(), "catalog:".to_string())]);
        let catalogs = HashMap::from([(
            "default".to_string(),
            HashMap::from([("react".to_string(), "^18.2.0".to_string())]),
        )]);
        resolve_catalog_protocol(&mut deps, &catalogs).unwrap();
        assert_eq!(deps["react"], "^18.2.0");
    }

    #[test]
    fn catalog_named_resolves() {
        let mut deps = HashMap::from([("jest".to_string(), "catalog:testing".to_string())]);
        let catalogs = HashMap::from([(
            "testing".to_string(),
            HashMap::from([("jest".to_string(), "^29.0.0".to_string())]),
        )]);
        resolve_catalog_protocol(&mut deps, &catalogs).unwrap();
        assert_eq!(deps["jest"], "^29.0.0");
    }

    #[test]
    fn catalog_missing_catalog_errors() {
        let mut deps = HashMap::from([("react".to_string(), "catalog:nonexistent".to_string())]);
        let catalogs = HashMap::new();
        let result = resolve_catalog_protocol(&mut deps, &catalogs);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("catalog 'nonexistent' not found"));
    }

    #[test]
    fn catalog_missing_entry_errors() {
        let mut deps = HashMap::from([("vue".to_string(), "catalog:".to_string())]);
        let catalogs = HashMap::from([(
            "default".to_string(),
            HashMap::from([("react".to_string(), "^18.2.0".to_string())]),
        )]);
        let result = resolve_catalog_protocol(&mut deps, &catalogs);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("dependency 'vue' not found in catalog"));
    }

    #[test]
    fn a_single_catalog_reference_resolves_as_the_dependency_map_does() {
        let catalogs = HashMap::from([
            (
                "default".to_string(),
                HashMap::from([("react".to_string(), "^18.2.0".to_string())]),
            ),
            (
                "testing".to_string(),
                HashMap::from([
                    ("vitest".to_string(), "^3.0.0".to_string()),
                    ("loop".to_string(), "catalog:".to_string()),
                ]),
            ),
        ]);

        assert_eq!(
            resolve_catalog_reference("react", "catalog:", &catalogs).unwrap(),
            Some("^18.2.0")
        );
        assert_eq!(
            resolve_catalog_reference("vitest", "catalog:testing", &catalogs).unwrap(),
            Some("^3.0.0")
        );
        assert_eq!(
            resolve_catalog_reference("react", "^18.0.0", &catalogs).unwrap(),
            None
        );
        for (dependency, reference) in [
            ("vue", "catalog:"),
            ("react", "catalog:missing"),
            ("loop", "catalog:testing"),
        ] {
            let mut deps = HashMap::from([(dependency.to_string(), reference.to_string())]);
            assert_eq!(
                resolve_catalog_reference(dependency, reference, &catalogs)
                    .unwrap_err()
                    .to_string(),
                resolve_catalog_protocol(&mut deps, &catalogs)
                    .unwrap_err()
                    .to_string(),
            );
        }
    }

    #[test]
    fn catalog_recursive_entry_errors_before_resolution() {
        let mut deps = HashMap::from([("react".to_string(), "catalog:".to_string())]);
        let catalogs = HashMap::from([(
            "default".to_string(),
            HashMap::from([("react".to_string(), "catalog:shared".to_string())]),
        )]);

        let result = resolve_catalog_protocol(&mut deps, &catalogs);
        let err = result.expect_err("recursive catalog value must error");
        let message = err.to_string();

        assert!(
            matches!(
                err,
                CatalogProtocolError::RecursiveDefinition {
                    dependency,
                    catalog,
                    specifier,
                } if dependency == "react" && catalog == "default" && specifier == "catalog:shared"
            ),
            "error should preserve typed recursive catalog context, got: {message}"
        );
        assert!(
            message.contains("recursive")
                && message.contains("react")
                && message.contains("catalog 'default'")
                && message.contains("catalog:shared"),
            "error should identify recursive catalog entry, got: {message}"
        );
        assert_eq!(
            deps["react"], "catalog:",
            "failed catalog resolution must leave dependency spec unchanged"
        );
    }

    #[test]
    fn non_catalog_deps_unchanged() {
        let mut deps = HashMap::from([
            ("react".to_string(), "^18.2.0".to_string()),
            ("jest".to_string(), "catalog:testing".to_string()),
        ]);
        let catalogs = HashMap::from([(
            "testing".to_string(),
            HashMap::from([("jest".to_string(), "^29.0.0".to_string())]),
        )]);
        resolve_catalog_protocol(&mut deps, &catalogs).unwrap();
        assert_eq!(deps["react"], "^18.2.0"); // unchanged
        assert_eq!(deps["jest"], "^29.0.0"); // resolved
    }

    #[test]
    fn catalog_returns_resolved_log() {
        let mut deps = HashMap::from([
            ("react".to_string(), "catalog:".to_string()),
            ("jest".to_string(), "catalog:testing".to_string()),
        ]);
        let catalogs = HashMap::from([
            (
                "default".to_string(),
                HashMap::from([("react".to_string(), "^18.2.0".to_string())]),
            ),
            (
                "testing".to_string(),
                HashMap::from([("jest".to_string(), "^29.0.0".to_string())]),
            ),
        ]);
        let resolved = resolve_catalog_protocol(&mut deps, &catalogs).unwrap();
        assert_eq!(resolved.len(), 2);
    }

    #[test]
    fn catalog_multiple_entries_in_default() {
        let mut deps = HashMap::from([
            ("react".to_string(), "catalog:".to_string()),
            ("react-dom".to_string(), "catalog:".to_string()),
        ]);
        let catalogs = HashMap::from([(
            "default".to_string(),
            HashMap::from([
                ("react".to_string(), "^18.2.0".to_string()),
                ("react-dom".to_string(), "^18.2.0".to_string()),
            ]),
        )]);
        resolve_catalog_protocol(&mut deps, &catalogs).unwrap();
        assert_eq!(deps["react"], "^18.2.0");
        assert_eq!(deps["react-dom"], "^18.2.0");
    }

    #[test]
    fn workspace_alias_protocol_parses_and_resolves_scoped_and_unscoped_targets() {
        assert_eq!(
            parse_workspace_protocol("my-alias", "workspace:@acme/ui@*"),
            Some(("@acme/ui", "*"))
        );
        assert_eq!(
            parse_workspace_protocol("my-alias", "workspace:utils@^1.0.0"),
            Some(("utils", "^1.0.0"))
        );
        assert_eq!(
            parse_workspace_protocol("utils", "workspace:*"),
            Some(("utils", "*"))
        );

        let ws = make_workspace(vec![("@acme/ui", "2.3.0"), ("utils", "1.4.0")]);
        let mut deps = HashMap::from([
            ("ui-alias".to_string(), "workspace:@acme/ui@*".to_string()),
            ("utils-alias".to_string(), "workspace:utils@^".to_string()),
            ("@acme/ui".to_string(), "workspace:@acme/ui@~".to_string()),
        ]);
        resolve_workspace_protocol(&mut deps, &ws).unwrap();
        assert_eq!(deps["ui-alias"], "npm:@acme/ui@2.3.0");
        assert_eq!(deps["utils-alias"], "npm:utils@^1.4.0");
        assert_eq!(deps["@acme/ui"], "~2.3.0");
    }

    #[test]
    fn workspace_alias_protocol_rejects_mismatched_explicit_range() {
        let ws = make_workspace(vec![("@acme/ui", "2.0.0")]);
        let mut deps = HashMap::from([(
            "ui-alias".to_string(),
            "workspace:@acme/ui@^1.0.0".to_string(),
        )]);
        let err = resolve_workspace_protocol(&mut deps, &ws)
            .expect_err("mismatched alias range must fail");
        assert!(err.contains("@acme/ui"), "{err}");
        assert!(err.contains("2.0.0"), "{err}");
    }

    #[test]
    fn workspace_dependency_target_resolves_relative_paths_links_aliases_and_ambiguity() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let core_dir = root.join("packages/core");
        let web_dir = root.join("packages/web");
        let dup_a = root.join("packages/dup-a");
        let dup_b = root.join("packages/dup-b");
        for p in [&core_dir, &web_dir, &dup_a, &dup_b] {
            std::fs::create_dir_all(p).unwrap();
        }
        let ws = Workspace {
            root,
            root_package: PackageJson {
                name: Some("ws-root".to_string()),
                version: Some("1.0.0".to_string()),
                ..Default::default()
            },
            members: vec![
                WorkspaceMember {
                    path: core_dir,
                    package: PackageJson {
                        name: Some("@acme/core".to_string()),
                        version: Some("1.2.3".to_string()),
                        ..Default::default()
                    },
                },
                WorkspaceMember {
                    path: web_dir.clone(),
                    package: PackageJson {
                        name: Some("web".to_string()),
                        version: Some("1.0.0".to_string()),
                        ..Default::default()
                    },
                },
                WorkspaceMember {
                    path: dup_a.clone(),
                    package: PackageJson {
                        name: Some("dup".to_string()),
                        version: Some("1.0.0".to_string()),
                        ..Default::default()
                    },
                },
                WorkspaceMember {
                    path: dup_b.clone(),
                    package: PackageJson {
                        name: Some("dup".to_string()),
                        version: Some("2.0.0".to_string()),
                        ..Default::default()
                    },
                },
            ],
            skipped_member_symlinks: Vec::new(),
        };

        assert_eq!(
            workspace_dependency_target(&ws, &web_dir, "lib", "workspace:../core"),
            WorkspaceDependencyTarget::Member(0)
        );
        assert_eq!(
            workspace_dependency_target(&ws, &web_dir, "lib", "link:../core"),
            WorkspaceDependencyTarget::Member(0)
        );
        assert_eq!(
            workspace_dependency_target(&ws, &web_dir, "lib", "file:../core"),
            WorkspaceDependencyTarget::Member(0)
        );
        assert_eq!(
            workspace_dependency_target(&ws, &web_dir, "ext", "file:../external-pkg"),
            WorkspaceDependencyTarget::NotLocal
        );
        assert_eq!(
            workspace_dependency_target(&ws, &web_dir, "react", "^18.0.0"),
            WorkspaceDependencyTarget::NotLocal
        );
        assert_eq!(
            workspace_dependency_target(&ws, &web_dir, "alias", "workspace:@acme/core@*"),
            WorkspaceDependencyTarget::Member(0)
        );
        assert_eq!(
            workspace_dependency_target(&ws, &web_dir, "ws-root", "workspace:*"),
            WorkspaceDependencyTarget::Root
        );
        assert_eq!(
            workspace_dependency_target(&ws, &web_dir, "root-dir", "workspace:../.."),
            WorkspaceDependencyTarget::Root
        );
        assert_eq!(
            workspace_dependency_target(&ws, &web_dir, "missing", "workspace:../nope"),
            WorkspaceDependencyTarget::Missing
        );
        assert_eq!(
            workspace_dependency_target(&ws, &web_dir, "dup", "workspace:*"),
            WorkspaceDependencyTarget::Ambiguous {
                name: "dup".to_string(),
                paths: vec![dup_a, dup_b],
            }
        );
    }

    #[test]
    fn workspace_target_index_resolves_member_output_subdirectories() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let core_dir = root.join("packages/core");
        let core_dist = core_dir.join("dist");
        let web_dir = root.join("packages/web");
        let outside_dir = root.join("vendor/ext");
        for p in [&core_dist, &web_dir, &outside_dir] {
            std::fs::create_dir_all(p).unwrap();
        }
        let ws = Workspace {
            root,
            root_package: PackageJson {
                name: Some("ws-root".to_string()),
                version: Some("1.0.0".to_string()),
                ..Default::default()
            },
            members: vec![
                WorkspaceMember {
                    path: core_dir,
                    package: PackageJson {
                        name: Some("@acme/core".to_string()),
                        version: Some("1.2.3".to_string()),
                        ..Default::default()
                    },
                },
                WorkspaceMember {
                    path: web_dir.clone(),
                    package: PackageJson {
                        name: Some("web".to_string()),
                        version: Some("1.0.0".to_string()),
                        ..Default::default()
                    },
                },
            ],
            skipped_member_symlinks: Vec::new(),
        };

        let index = WorkspaceTargetIndex::new(&ws);
        assert_eq!(
            index.resolve(&web_dir, "@acme/core", "workspace:../core/dist"),
            WorkspaceDependencyTarget::Member(0)
        );
        assert_eq!(
            index.resolve(&web_dir, "@acme/core", "link:../core/dist"),
            WorkspaceDependencyTarget::Member(0)
        );
        assert_eq!(
            index.resolve(&web_dir, "@acme/core", "file:../core/dist"),
            WorkspaceDependencyTarget::Member(0)
        );
        // Non-member folder inside the workspace root must NOT resolve to Root.
        assert_eq!(
            index.resolve(&web_dir, "ext", "file:../../vendor/ext"),
            WorkspaceDependencyTarget::NotLocal
        );
        assert_eq!(
            index.resolve(&web_dir, "ext", "workspace:../../vendor/ext"),
            WorkspaceDependencyTarget::Missing
        );
    }

    #[cfg(unix)]
    #[test]
    fn workspace_target_index_prefers_canonical_symlink_over_lexical_collapse() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let lex_core = root.join("packages/core");
        let real_core = root.join("z-other/core");
        let hop_target = root.join("z-other/sub");
        let web_dir = root.join("packages/web");
        for p in [&lex_core, &real_core, &hop_target, &web_dir] {
            std::fs::create_dir_all(p).unwrap();
        }
        // `packages/web/hop` -> `../../z-other/sub`, so `packages/web/hop/../../core`
        // lexically collapses to `packages/core` (index 0), while canonically resolving
        // through `z-other/sub/../../` -> `<root>/core` or `hop/../core` -> `z-other/core` (index 1).
        std::os::unix::fs::symlink(&hop_target, web_dir.join("hop")).unwrap();
        // Also create `z-other/sub/deep` so `packages/web/hop/deep/../../core`
        // lexically collapses to `packages/web/core`? Even cleaner: put `hop` at
        // `packages/web/sub/hop -> ../../../z-other/nested/leaf` and use `sub/hop/../../core`
        // vs `packages/web/hop/../../core`:
        // Put `real_core` at `z-other/core` and `web/hop -> ../../z-other/sub`:
        // - Lexical collapse of `packages/web/hop/../core` = `packages/web/core` (not a member!)
        // - Canonical target of `packages/web/hop/../core` = `z-other/core` (member 1!)
        // And put `packages/web/core` as a member (index 0) so lexical collapse would
        // pick index 0 while canonical resolution picks index 1!
        let web_nested_core = web_dir.join("core");
        std::fs::create_dir_all(&web_nested_core).unwrap();

        let ws = Workspace {
            root,
            root_package: PackageJson {
                name: Some("ws-root".to_string()),
                ..Default::default()
            },
            members: vec![
                WorkspaceMember {
                    path: web_nested_core,
                    package: PackageJson {
                        name: Some("lexical-core".to_string()),
                        version: Some("1.0.0".to_string()),
                        ..Default::default()
                    },
                },
                WorkspaceMember {
                    path: real_core,
                    package: PackageJson {
                        name: Some("canonical-core".to_string()),
                        version: Some("2.0.0".to_string()),
                        ..Default::default()
                    },
                },
                WorkspaceMember {
                    path: web_dir.clone(),
                    package: PackageJson {
                        name: Some("web".to_string()),
                        version: Some("1.0.0".to_string()),
                        ..Default::default()
                    },
                },
            ],
            skipped_member_symlinks: Vec::new(),
        };

        let index = WorkspaceTargetIndex::new(&ws);
        assert_eq!(
            index.resolve(&web_dir, "core", "workspace:./hop/../core"),
            WorkspaceDependencyTarget::Member(1),
            "canonical symlink target z-other/core must take precedence over lexical collapse packages/web/core"
        );
    }

    #[cfg(unix)]
    #[test]
    fn workspace_target_index_preserves_symlink_ancestor_before_dist_exists() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let core_dir = root.join("packages/core");
        let web_dir = root.join("packages/web");
        std::fs::create_dir_all(&core_dir).unwrap();
        std::fs::create_dir_all(&web_dir).unwrap();
        std::os::unix::fs::symlink(&core_dir, web_dir.join("core-link")).unwrap();

        let ws = Workspace {
            root,
            root_package: PackageJson {
                name: Some("ws-root".to_string()),
                ..Default::default()
            },
            members: vec![
                WorkspaceMember {
                    path: core_dir.clone(),
                    package: PackageJson {
                        name: Some("@acme/core".to_string()),
                        version: Some("1.2.3".to_string()),
                        publish_config: crate::package_json::PublishConfig {
                            directory: Some("dist".to_string()),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                },
                WorkspaceMember {
                    path: web_dir.clone(),
                    package: PackageJson {
                        name: Some("web".to_string()),
                        version: Some("1.0.0".to_string()),
                        ..Default::default()
                    },
                },
            ],
            skipped_member_symlinks: Vec::new(),
        };

        let index = WorkspaceTargetIndex::new(&ws);
        // Before `packages/core/dist` exists, resolving through `web/core-link/dist`
        // must still resolve to `@acme/core` (0) for graph edges, not `web` (1),
        // while `resolve_for_publish` refuses non-existent target directories.
        assert_eq!(
            index.resolve(&web_dir, "@acme/core", "workspace:./core-link/dist"),
            WorkspaceDependencyTarget::Member(0)
        );
        assert_eq!(
            index.resolve_for_publish(&web_dir, "@acme/core", "workspace:./core-link/dist"),
            WorkspaceDependencyTarget::Missing
        );

        // Creating `packages/core/dist` resolves consistently to `@acme/core` (0)
        // for both graph and publish resolution.
        std::fs::create_dir_all(core_dir.join("dist")).unwrap();
        assert_eq!(
            index.resolve(&web_dir, "@acme/core", "workspace:./core-link/dist"),
            WorkspaceDependencyTarget::Member(0)
        );
        assert_eq!(
            index.resolve_for_publish(&web_dir, "@acme/core", "workspace:./core-link/dist"),
            WorkspaceDependencyTarget::Member(0)
        );
    }

    #[test]
    fn workspace_target_index_publish_rejects_nested_packages_typos_and_self_subdirectories() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let core_dir = root.join("packages/core");
        let core_dist = core_dir.join("dist");
        let core_plugin_dist = core_dir.join("plugin/dist");
        let core_same_name = core_dir.join("out");
        let core_node_modules = core_dir.join("node_modules/nested");
        let web_dir = root.join("packages/web");
        let web_dist = web_dir.join("dist");
        for p in [
            &core_dist,
            &core_plugin_dist,
            &core_same_name,
            &core_node_modules,
            &web_dist,
        ] {
            std::fs::create_dir_all(p).unwrap();
        }
        // `dist/package.json` with only `{"type":"module"}` (no `"name"`) is NOT a foreign package.
        std::fs::write(core_dist.join("package.json"), r#"{"type":"module"}"#).unwrap();
        // Intermediate `plugin/package.json` with a foreign name must block `../core/plugin/dist`.
        std::fs::write(
            core_dir.join("plugin/package.json"),
            r#"{"name":"@acme/plugin","version":"9.9.9"}"#,
        )
        .unwrap();
        std::fs::write(
            core_same_name.join("package.json"),
            r#"{"name":"@acme/core","version":"1.2.3"}"#,
        )
        .unwrap();
        // Regular file at declared `publishConfig.directory` ("build") must be rejected.
        std::fs::write(core_dir.join("build"), b"not-a-dir").unwrap();
        std::fs::write(core_dir.join("bundle.tgz"), b"tar").unwrap();

        let ws = Workspace {
            root,
            root_package: PackageJson {
                name: Some("ws-root".to_string()),
                ..Default::default()
            },
            members: vec![
                WorkspaceMember {
                    path: core_dir.clone(),
                    package: PackageJson {
                        name: Some("@acme/core".to_string()),
                        version: Some("1.2.3".to_string()),
                        publish_config: crate::package_json::PublishConfig {
                            directory: Some("build".to_string()),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                },
                WorkspaceMember {
                    path: web_dir.clone(),
                    package: PackageJson {
                        name: Some("web".to_string()),
                        version: Some("1.0.0".to_string()),
                        publish_config: crate::package_json::PublishConfig {
                            directory: Some("dist".to_string()),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                },
            ],
            skipped_member_symlinks: Vec::new(),
        };

        let index = WorkspaceTargetIndex::new(&ws);
        // Valid: exact member root, existing output dir with nameless `{"type":"module"}`
        // package.json, and existing output dir with same package name.
        assert_eq!(
            index.resolve_for_publish(&web_dir, "@acme/core", "workspace:../core"),
            WorkspaceDependencyTarget::Member(0)
        );
        assert_eq!(
            index.resolve_for_publish(&web_dir, "@acme/core", "workspace:../core/dist"),
            WorkspaceDependencyTarget::Member(0)
        );
        assert_eq!(
            index.resolve_for_publish(&web_dir, "@acme/core", "workspace:../core/out"),
            WorkspaceDependencyTarget::Member(0)
        );

        // Refused: regular file even at declared `publishConfig.directory`,
        // self-subdirectory even at declared `publishConfig.directory`,
        // nested foreign package AND its subdirs (`../core/plugin/dist`),
        // `node_modules` subdirs, `..` across non-existent segment, and typos/tarballs.
        assert_eq!(
            index.resolve_for_publish(&web_dir, "@acme/core", "workspace:../core/build"),
            WorkspaceDependencyTarget::Missing
        );
        assert_eq!(
            index.resolve_for_publish(&web_dir, "web", "workspace:./dist"),
            WorkspaceDependencyTarget::Missing
        );
        assert_eq!(
            index.resolve_for_publish(&web_dir, "@acme/plugin", "workspace:../core/plugin"),
            WorkspaceDependencyTarget::Missing
        );
        assert_eq!(
            index.resolve_for_publish(&web_dir, "@acme/plugin", "workspace:../core/plugin/dist"),
            WorkspaceDependencyTarget::Missing
        );
        assert_eq!(
            index.resolve_for_publish(&web_dir, "nested", "workspace:../core/node_modules/nested"),
            WorkspaceDependencyTarget::Missing
        );
        assert_eq!(
            index.resolve_for_publish(
                &web_dir,
                "@acme/core",
                "workspace:../does-not-exist/../core"
            ),
            WorkspaceDependencyTarget::Missing
        );
        assert_eq!(
            index.resolve(
                &web_dir,
                "@acme/core",
                "workspace:../does-not-exist/../core"
            ),
            WorkspaceDependencyTarget::Missing
        );
        assert_eq!(
            index.resolve_for_publish(&web_dir, "typo", "workspace:./does-not-exist"),
            WorkspaceDependencyTarget::Missing
        );
        assert_eq!(
            index.resolve_for_publish(&web_dir, "typo", "workspace:../core/does-not-exist"),
            WorkspaceDependencyTarget::Missing
        );
        assert_eq!(
            index.resolve_for_publish(&web_dir, "bundle", "workspace:../core/bundle.tgz"),
            WorkspaceDependencyTarget::Missing
        );

        // Relative `member.path` values must resolve against `workspace.root`, never process CWD.
        let ws_rel = Workspace {
            root: ws.root.clone(),
            root_package: ws.root_package.clone(),
            members: vec![
                WorkspaceMember {
                    path: PathBuf::from("packages/core"),
                    package: ws.members[0].package.clone(),
                },
                WorkspaceMember {
                    path: PathBuf::from("packages/web"),
                    package: ws.members[1].package.clone(),
                },
            ],
            skipped_member_symlinks: Vec::new(),
        };
        let rel_index = WorkspaceTargetIndex::new(&ws_rel);
        assert_eq!(
            rel_index.resolve(&web_dir, "@acme/core", "workspace:../core"),
            WorkspaceDependencyTarget::Member(0)
        );
        assert_eq!(
            rel_index.resolve_for_publish(&web_dir, "@acme/core", "workspace:../core/dist"),
            WorkspaceDependencyTarget::Member(0)
        );
        assert_eq!(
            rel_index.resolve_for_publish(&core_dir, "web", "workspace:../web"),
            WorkspaceDependencyTarget::Member(1)
        );
        // Relative `from_dir` anchored against absolute `workspace.root`.
        assert_eq!(
            rel_index.resolve(Path::new("packages/web"), "@acme/core", "workspace:../core"),
            WorkspaceDependencyTarget::Member(0)
        );
        assert_eq!(
            rel_index.resolve_for_publish(
                Path::new("packages/web"),
                "@acme/core",
                "workspace:../core/dist"
            ),
            WorkspaceDependencyTarget::Member(0)
        );

        // Relative `workspace.root` with member paths already prefixed by `workspace.root`
        // (matching `discover_workspace("repo")`) must NOT double-prefix `repo/repo/...`.
        let relative_ws = Workspace {
            root: PathBuf::from("nonexistent-rel-repo"),
            root_package: ws.root_package.clone(),
            members: vec![
                WorkspaceMember {
                    path: PathBuf::from("nonexistent-rel-repo/packages/core"),
                    package: ws.members[0].package.clone(),
                },
                WorkspaceMember {
                    path: PathBuf::from("nonexistent-rel-repo/packages/web"),
                    package: ws.members[1].package.clone(),
                },
            ],
            skipped_member_symlinks: Vec::new(),
        };
        let relative_index = WorkspaceTargetIndex::new(&relative_ws);
        assert_eq!(
            relative_index.resolve(
                Path::new("nonexistent-rel-repo/packages/web"),
                "@acme/core",
                "workspace:../core"
            ),
            WorkspaceDependencyTarget::Member(0)
        );
        assert_eq!(
            relative_index.resolve(Path::new("packages/web"), "@acme/core", "workspace:../core"),
            WorkspaceDependencyTarget::Member(0)
        );
    }
}
