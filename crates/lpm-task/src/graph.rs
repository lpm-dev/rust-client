//! Workspace dependency graph — DAG construction and topological sort.
//!
//! Builds a directed acyclic graph from workspace member dependencies,
//! enabling correct execution order for `--all` and `dependsOn: ["^task"]`.

use lpm_workspace::Workspace;
use std::collections::{HashMap, HashSet, VecDeque};

/// Dependency declaration section that produced a workspace graph edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DependencyKind {
    Dependency,
    DevDependency,
    OptionalDependency,
    PeerDependency,
}

impl DependencyKind {
    pub(crate) fn is_production_graph_edge(self) -> bool {
        !matches!(self, DependencyKind::DevDependency)
    }
}

/// A typed workspace graph edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DependencyEdge {
    pub target: usize,
    pub kind: DependencyKind,
}

type WorkspaceEdgeLists = (
    Vec<Vec<usize>>,
    Vec<Vec<usize>>,
    Vec<Vec<DependencyEdge>>,
    Vec<Vec<DependencyEdge>>,
);

/// A workspace dependency graph.
#[derive(Debug)]
pub struct WorkspaceGraph {
    /// Workspace member names in order.
    pub members: Vec<GraphNode>,
    /// Adjacency list: edges[i] = indices of packages that package i depends on.
    pub edges: Vec<Vec<usize>>,
    /// Reverse adjacency: reverse_edges[i] = indices of packages that depend on package i.
    pub reverse_edges: Vec<Vec<usize>>,
    /// Typed adjacency list parallel to `edges`.
    pub dependency_edges: Vec<Vec<DependencyEdge>>,
    /// Typed reverse adjacency parallel to `reverse_edges`.
    pub reverse_dependency_edges: Vec<Vec<DependencyEdge>>,
    /// Name → index mapping.
    pub name_to_idx: HashMap<String, usize>,
}

/// A node in the workspace graph.
#[derive(Debug, Clone)]
pub struct GraphNode {
    /// Package name from package.json.
    pub name: String,
    /// Path to the package directory.
    pub path: std::path::PathBuf,
}

impl WorkspaceGraph {
    /// Build a dependency graph from a discovered workspace.
    pub fn from_workspace(workspace: &Workspace) -> Self {
        let mut members = Vec::new();
        let mut name_to_idx = HashMap::new();

        // Collect all member names; track duplicates so name-only edge
        // resolution skips ambiguous names instead of picking arbitrarily.
        let mut duplicate_names = HashSet::new();
        for (idx, member) in workspace.members.iter().enumerate() {
            let name = member
                .package
                .name
                .clone()
                .unwrap_or_else(|| format!("unnamed-{idx}"));
            if name_to_idx.contains_key(&name) {
                duplicate_names.insert(name.clone());
            } else {
                name_to_idx.insert(name.clone(), idx);
            }
            members.push(GraphNode {
                name,
                path: member.path.clone(),
            });
        }

        // Build edges: member i depends on member j if j's path or name is
        // referenced by i's dependency declarations.
        let mut edge_builder =
            WorkspaceEdgeBuilder::new(workspace, members.len(), &name_to_idx, &duplicate_names);

        for (idx, member) in workspace.members.iter().enumerate() {
            edge_builder.push_edges(
                idx,
                &member.path,
                member.package.dependencies.iter(),
                DependencyKind::Dependency,
            );
            edge_builder.push_edges(
                idx,
                &member.path,
                member.package.dev_dependencies.iter(),
                DependencyKind::DevDependency,
            );
            edge_builder.push_edges(
                idx,
                &member.path,
                member.package.optional_dependencies.iter(),
                DependencyKind::OptionalDependency,
            );
            edge_builder.push_edges(
                idx,
                &member.path,
                member.package.peer_dependencies.iter(),
                DependencyKind::PeerDependency,
            );
        }
        let (edges, reverse_edges, dependency_edges, reverse_dependency_edges) =
            edge_builder.finish();

        WorkspaceGraph {
            members,
            edges,
            reverse_edges,
            dependency_edges,
            reverse_dependency_edges,
            name_to_idx,
        }
    }

    /// Topological sort using Kahn's algorithm.
    ///
    /// Returns member indices in dependency order (dependencies first).
    /// Returns `Err` if there's a cycle.
    pub fn topological_sort(&self) -> Result<Vec<usize>, GraphError> {
        let n = self.members.len();

        // unmet_deps[i] = number of dependencies of package i not yet processed.
        // Packages with 0 unmet deps can be emitted immediately.
        let mut unmet_deps: Vec<usize> = self.edges.iter().map(|deps| deps.len()).collect();

        let mut queue: VecDeque<usize> = VecDeque::new();
        for (i, &deps) in unmet_deps.iter().enumerate() {
            if deps == 0 {
                queue.push_back(i);
            }
        }

        let mut sorted = Vec::with_capacity(n);

        while let Some(node) = queue.pop_front() {
            sorted.push(node);

            // For each package that depends on this node, reduce their unmet deps
            for &dependent in &self.reverse_edges[node] {
                unmet_deps[dependent] -= 1;
                if unmet_deps[dependent] == 0 {
                    queue.push_back(dependent);
                }
            }
        }

        if sorted.len() != n {
            // Find packages involved in the cycle for a useful error message
            let in_cycle: Vec<&str> = (0..n)
                .filter(|i| unmet_deps[*i] > 0)
                .map(|i| self.members[i].name.as_str())
                .collect();
            return Err(GraphError::Cycle(in_cycle.join(", ")));
        }

        Ok(sorted)
    }

    /// Get the index of a member by name.
    pub fn index_of(&self, name: &str) -> Option<usize> {
        self.name_to_idx.get(name).copied()
    }

    /// Get every member index whose package name equals `name`.
    pub fn indices_of(&self, name: &str) -> Vec<usize> {
        self.members
            .iter()
            .enumerate()
            .filter_map(|(idx, node)| (node.name == name).then_some(idx))
            .collect()
    }

    /// Get all transitive dependents of a package (packages that depend on it, recursively).
    pub fn transitive_dependents(&self, idx: usize) -> HashSet<usize> {
        let mut result = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(idx);

        while let Some(node) = queue.pop_front() {
            for &dep in &self.reverse_edges[node] {
                if result.insert(dep) {
                    queue.push_back(dep);
                }
            }
        }

        result
    }

    /// Get all transitive production dependents of a package.
    pub fn transitive_prod_dependents(&self, idx: usize) -> HashSet<usize> {
        let mut result = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(idx);

        while let Some(node) = queue.pop_front() {
            for edge in &self.reverse_dependency_edges[node] {
                if edge.kind.is_production_graph_edge() && result.insert(edge.target) {
                    queue.push_back(edge.target);
                }
            }
        }

        result
    }

    /// Get all transitive dependencies of a package (packages it depends on, recursively).
    ///
    /// Mirror of `transitive_dependents` but walking `edges` (forward) instead of
    /// `reverse_edges`. The result does NOT include `idx` itself — it is the set
    /// of packages reachable by following dependency edges starting from `idx`.
    ///
    /// Used by the filter engine's `foo...` (with-deps) closure operator.
    pub fn transitive_dependencies(&self, idx: usize) -> HashSet<usize> {
        let mut result = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(idx);

        while let Some(node) = queue.pop_front() {
            for &dep in &self.edges[node] {
                if result.insert(dep) {
                    queue.push_back(dep);
                }
            }
        }

        result
    }

    /// Get all transitive production dependencies of a package.
    pub fn transitive_prod_dependencies(&self, idx: usize) -> HashSet<usize> {
        let mut result = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(idx);

        while let Some(node) = queue.pop_front() {
            for edge in &self.dependency_edges[node] {
                if edge.kind.is_production_graph_edge() && result.insert(edge.target) {
                    queue.push_back(edge.target);
                }
            }
        }

        result
    }

    /// Topological sort grouped by level — packages in the same level can run in parallel.
    ///
    /// Returns `Vec<Vec<usize>>` where each inner Vec is a group of independent packages.
    /// Level 0 = packages with no workspace dependencies, Level 1 = depends only on level 0, etc.
    pub fn topological_levels(&self) -> Result<Vec<Vec<usize>>, GraphError> {
        let n = self.members.len();
        if n == 0 {
            return Ok(Vec::new());
        }

        let mut unmet_deps: Vec<usize> = self.edges.iter().map(Vec::len).collect();
        let mut levels: Vec<Vec<usize>> = Vec::new();
        let mut current_level: Vec<usize> = (0..n).filter(|&i| unmet_deps[i] == 0).collect();
        let mut processed = 0usize;

        while !current_level.is_empty() {
            processed += current_level.len();
            let mut next_level = Vec::new();

            for &node in &current_level {
                for &dependent in &self.reverse_edges[node] {
                    unmet_deps[dependent] -= 1;
                    if unmet_deps[dependent] == 0 {
                        next_level.push(dependent);
                    }
                }
            }

            levels.push(current_level);
            current_level = next_level;
        }

        if processed != n {
            let in_cycle: Vec<&str> = (0..n)
                .filter(|&i| unmet_deps[i] > 0)
                .map(|i| self.members[i].name.as_str())
                .collect();
            return Err(GraphError::Cycle(in_cycle.join(", ")));
        }

        Ok(levels)
    }

    /// Compute the bridge closure of `seeds`: all members on any directed
    /// dependency path between two members of `seeds` (`ancestors(seeds) ∩
    /// descendants(seeds)` along `edges`, always including `seeds` itself).
    ///
    /// Keeping unselected intermediate bridge nodes preserves transitive
    /// ordering between selected members (e.g. `app -> ui (no script) -> zcore`
    /// or `a -> b -> c` with `--filter a --filter c`) while excluding unrelated
    /// packages and cycles outside the selected paths.
    pub fn bridge_closure(&self, seeds: &HashSet<usize>) -> HashSet<usize> {
        let n = self.members.len();
        let mut ancestors = vec![false; n];
        let mut queue = VecDeque::new();
        for &idx in seeds {
            if idx < n && !ancestors[idx] {
                ancestors[idx] = true;
                queue.push_back(idx);
            }
        }
        while let Some(node) = queue.pop_front() {
            for &dep in &self.edges[node] {
                if dep < n && !ancestors[dep] {
                    ancestors[dep] = true;
                    queue.push_back(dep);
                }
            }
        }

        let mut descendants = vec![false; n];
        for &idx in seeds {
            if idx < n && !descendants[idx] {
                descendants[idx] = true;
                queue.push_back(idx);
            }
        }
        while let Some(node) = queue.pop_front() {
            for &dependent in &self.reverse_edges[node] {
                if dependent < n && !descendants[dependent] {
                    descendants[dependent] = true;
                    queue.push_back(dependent);
                }
            }
        }

        (0..n).filter(|&i| ancestors[i] && descendants[i]).collect()
    }

    /// Topological sort grouped by level restricted to the induced subgraph of
    /// `subset`. Cycles completely outside `subset` do not fail the sort.
    pub fn topological_levels_for_subset(
        &self,
        subset: &HashSet<usize>,
    ) -> Result<Vec<Vec<usize>>, GraphError> {
        let n = self.members.len();
        let mut included = vec![false; n];
        let mut included_count = 0usize;
        for &idx in subset {
            if idx < n && !included[idx] {
                included[idx] = true;
                included_count += 1;
            }
        }
        if included_count == 0 {
            return Ok(Vec::new());
        }

        let mut unmet_deps: Vec<usize> = (0..n)
            .map(|i| {
                if included[i] {
                    self.edges[i].iter().filter(|&&dep| included[dep]).count()
                } else {
                    0
                }
            })
            .collect();
        let mut levels: Vec<Vec<usize>> = Vec::new();

        // Start with selected packages that have no dependencies inside the subset.
        let mut current_level: Vec<usize> = (0..n)
            .filter(|&i| included[i] && unmet_deps[i] == 0)
            .collect();

        let mut processed = 0usize;

        while !current_level.is_empty() {
            processed += current_level.len();
            let mut next_level = Vec::new();

            for &node in &current_level {
                for &dependent in &self.reverse_edges[node] {
                    if !included[dependent] {
                        continue;
                    }
                    unmet_deps[dependent] -= 1;
                    if unmet_deps[dependent] == 0 {
                        next_level.push(dependent);
                    }
                }
            }

            levels.push(current_level);
            current_level = next_level;
        }

        if processed != included_count {
            let in_cycle: Vec<&str> = (0..n)
                .filter(|&i| included[i] && unmet_deps[i] > 0)
                .map(|i| self.members[i].name.as_str())
                .collect();
            return Err(GraphError::Cycle(in_cycle.join(", ")));
        }

        Ok(levels)
    }

    /// Topological levels over the strongly connected component condensation
    /// DAG so acyclic dependencies keep strict prerequisite ordering even when
    /// another part of the workspace contains a cycle (e.g. warn-only circular
    /// workspace deps).
    pub fn condensation_topological_levels(&self) -> Vec<Vec<usize>> {
        let n = self.members.len();
        if n == 0 {
            return Vec::new();
        }
        // Iterative Tarjan's strongly connected components over `self.edges`.
        let mut next_index = 0usize;
        let mut indices: Vec<Option<usize>> = vec![None; n];
        let mut lowlink: Vec<usize> = vec![0; n];
        let mut on_stack: Vec<bool> = vec![false; n];
        let mut tarjan_stack: Vec<usize> = Vec::with_capacity(n);
        let mut sccs: Vec<Vec<usize>> = Vec::new();
        let mut node_scc: Vec<usize> = vec![0; n];

        for start in 0..n {
            if indices[start].is_some() {
                continue;
            }
            let mut call_stack: Vec<(usize, usize)> = vec![(start, 0)];
            indices[start] = Some(next_index);
            lowlink[start] = next_index;
            next_index += 1;
            tarjan_stack.push(start);
            on_stack[start] = true;

            while let Some((v, edge_pos)) = call_stack.last_mut() {
                let v = *v;
                if *edge_pos < self.edges[v].len() {
                    let w = self.edges[v][*edge_pos];
                    *edge_pos += 1;
                    if indices[w].is_none() {
                        indices[w] = Some(next_index);
                        lowlink[w] = next_index;
                        next_index += 1;
                        tarjan_stack.push(w);
                        on_stack[w] = true;
                        call_stack.push((w, 0));
                    } else if on_stack[w] {
                        lowlink[v] = lowlink[v].min(indices[w].unwrap());
                    }
                } else {
                    call_stack.pop();
                    if let Some(&(parent, _)) = call_stack.last() {
                        lowlink[parent] = lowlink[parent].min(lowlink[v]);
                    }
                    if lowlink[v] == indices[v].unwrap() {
                        let scc_id = sccs.len();
                        let mut comp = Vec::new();
                        while let Some(w) = tarjan_stack.pop() {
                            on_stack[w] = false;
                            node_scc[w] = scc_id;
                            comp.push(w);
                            if w == v {
                                break;
                            }
                        }
                        comp.sort_unstable();
                        sccs.push(comp);
                    }
                }
            }
        }

        // Build condensed DAG: if member `u` depends on `v` in a different SCC,
        // `scc(u)` depends on `scc(v)` (deduplicated per `(su, sv)` pair across
        // the whole SCC so multi-node SCCs don't over-count `unmet_deps`).
        let scc_count = sccs.len();
        let mut unmet_deps: Vec<usize> = vec![0; scc_count];
        let mut reverse_scc_edges: Vec<Vec<usize>> = vec![Vec::new(); scc_count];
        let mut seen_scc_edges: HashSet<(usize, usize)> = HashSet::new();
        for (u, deps) in self.edges.iter().enumerate() {
            let su = node_scc[u];
            for &v in deps {
                let sv = node_scc[v];
                if su != sv && seen_scc_edges.insert((su, sv)) {
                    unmet_deps[su] += 1;
                    reverse_scc_edges[sv].push(su);
                }
            }
        }

        let mut current: Vec<usize> = (0..scc_count).filter(|&s| unmet_deps[s] == 0).collect();
        let mut levels: Vec<Vec<usize>> = Vec::new();
        while !current.is_empty() {
            let mut next = Vec::new();
            let mut level_members = Vec::new();
            for scc_id in current {
                level_members.extend_from_slice(&sccs[scc_id]);
                for &dependent_scc in &reverse_scc_edges[scc_id] {
                    unmet_deps[dependent_scc] -= 1;
                    if unmet_deps[dependent_scc] == 0 {
                        next.push(dependent_scc);
                    }
                }
            }
            level_members.sort_unstable();
            levels.push(level_members);
            current = next;
        }
        levels
    }

    /// Number of members.
    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

struct WorkspaceEdgeBuilder<'a> {
    target_index: lpm_workspace::WorkspaceTargetIndex<'a>,
    name_to_idx: &'a HashMap<String, usize>,
    duplicate_names: &'a HashSet<String>,
    edges: Vec<Vec<usize>>,
    reverse_edges: Vec<Vec<usize>>,
    dependency_edges: Vec<Vec<DependencyEdge>>,
    reverse_dependency_edges: Vec<Vec<DependencyEdge>>,
}

impl<'a> WorkspaceEdgeBuilder<'a> {
    fn new(
        workspace: &'a Workspace,
        member_count: usize,
        name_to_idx: &'a HashMap<String, usize>,
        duplicate_names: &'a HashSet<String>,
    ) -> Self {
        WorkspaceEdgeBuilder {
            target_index: lpm_workspace::WorkspaceTargetIndex::new(workspace),
            name_to_idx,
            duplicate_names,
            edges: vec![vec![]; member_count],
            reverse_edges: vec![vec![]; member_count],
            dependency_edges: vec![vec![]; member_count],
            reverse_dependency_edges: vec![vec![]; member_count],
        }
    }

    fn push_edges<'dep>(
        &mut self,
        from_idx: usize,
        from_dir: &std::path::Path,
        deps: impl Iterator<Item = (&'dep String, &'dep String)>,
        kind: DependencyKind,
    ) {
        for (dep_name, dep_spec) in deps {
            let target_idx = match self.target_index.resolve(from_dir, dep_name, dep_spec) {
                lpm_workspace::WorkspaceDependencyTarget::Member(dep_idx) => Some(dep_idx),
                lpm_workspace::WorkspaceDependencyTarget::NotLocal => {
                    let trimmed = dep_spec.trim();
                    if trimmed.starts_with("file:")
                        || trimmed.starts_with("link:")
                        || self.duplicate_names.contains(dep_name.as_str())
                    {
                        None
                    } else {
                        self.name_to_idx.get(dep_name.as_str()).copied()
                    }
                }
                lpm_workspace::WorkspaceDependencyTarget::Root
                | lpm_workspace::WorkspaceDependencyTarget::Missing
                | lpm_workspace::WorkspaceDependencyTarget::Ambiguous { .. } => None,
            };

            if let Some(dep_idx) = target_idx
                && dep_idx != from_idx
            {
                if !self.edges[from_idx].contains(&dep_idx) {
                    self.edges[from_idx].push(dep_idx);
                    self.reverse_edges[dep_idx].push(from_idx);
                }
                let forward_edge = DependencyEdge {
                    target: dep_idx,
                    kind,
                };
                if !self.dependency_edges[from_idx].contains(&forward_edge) {
                    self.dependency_edges[from_idx].push(forward_edge);
                    self.reverse_dependency_edges[dep_idx].push(DependencyEdge {
                        target: from_idx,
                        kind,
                    });
                }
            }
        }
    }

    fn finish(self) -> WorkspaceEdgeLists {
        (
            self.edges,
            self.reverse_edges,
            self.dependency_edges,
            self.reverse_dependency_edges,
        )
    }
}

#[derive(Debug, thiserror::Error)]
pub enum GraphError {
    #[error("dependency cycle detected in workspace: {0}")]
    Cycle(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_workspace::{PackageJson, Workspace, WorkspaceMember};
    use std::collections::HashMap;
    use std::path::PathBuf;

    fn dependency_map(deps: &[&str]) -> HashMap<String, String> {
        deps.iter()
            .map(|d| ((*d).to_string(), "*".to_string()))
            .collect()
    }

    fn make_member(name: &str, deps: &[&str]) -> WorkspaceMember {
        make_member_with_sections(name, deps, &[], &[], &[])
    }

    fn make_member_with_sections(
        name: &str,
        deps: &[&str],
        dev_deps: &[&str],
        optional_deps: &[&str],
        peer_deps: &[&str],
    ) -> WorkspaceMember {
        let mut dependencies = HashMap::new();
        dependencies.extend(dependency_map(deps));

        WorkspaceMember {
            path: PathBuf::from(format!("packages/{name}")),
            package: PackageJson {
                name: Some(name.to_string()),
                dependencies,
                dev_dependencies: dependency_map(dev_deps),
                optional_dependencies: dependency_map(optional_deps),
                peer_dependencies: dependency_map(peer_deps),
                ..Default::default()
            },
        }
    }

    fn make_workspace(members: Vec<WorkspaceMember>) -> Workspace {
        Workspace {
            root: PathBuf::from("/"),
            root_package: PackageJson::default(),
            members,
            skipped_member_symlinks: Vec::new(),
        }
    }

    #[test]
    fn empty_workspace() {
        let ws = make_workspace(vec![]);
        let graph = WorkspaceGraph::from_workspace(&ws);
        assert!(graph.is_empty());
        let sorted: Vec<usize> = graph.topological_sort().unwrap();
        assert!(sorted.is_empty());
    }

    #[test]
    fn no_dependencies() {
        let ws = make_workspace(vec![
            make_member("a", &[]),
            make_member("b", &[]),
            make_member("c", &[]),
        ]);
        let graph = WorkspaceGraph::from_workspace(&ws);
        let sorted = graph.topological_sort().unwrap();
        assert_eq!(sorted.len(), 3);
    }

    #[test]
    fn linear_chain() {
        // c depends on b, b depends on a
        let ws = make_workspace(vec![
            make_member("a", &[]),
            make_member("b", &["a"]),
            make_member("c", &["b"]),
        ]);
        let graph = WorkspaceGraph::from_workspace(&ws);
        let sorted = graph.topological_sort().unwrap();

        // a must come before b, b must come before c
        let pos_a = sorted.iter().position(|&x| x == 0).unwrap();
        let pos_b = sorted.iter().position(|&x| x == 1).unwrap();
        let pos_c = sorted.iter().position(|&x| x == 2).unwrap();
        assert!(pos_a < pos_b);
        assert!(pos_b < pos_c);
    }

    #[test]
    fn diamond_dependency() {
        // d depends on b and c, both depend on a
        let ws = make_workspace(vec![
            make_member("a", &[]),
            make_member("b", &["a"]),
            make_member("c", &["a"]),
            make_member("d", &["b", "c"]),
        ]);
        let graph = WorkspaceGraph::from_workspace(&ws);
        let sorted = graph.topological_sort().unwrap();
        assert_eq!(sorted.len(), 4);

        let pos_a = sorted.iter().position(|&x| x == 0).unwrap();
        let pos_d = sorted.iter().position(|&x| x == 3).unwrap();
        assert!(pos_a < pos_d);
    }

    #[test]
    fn transitive_dependents_found() {
        // c → b → a
        let ws = make_workspace(vec![
            make_member("a", &[]),
            make_member("b", &["a"]),
            make_member("c", &["b"]),
        ]);
        let graph = WorkspaceGraph::from_workspace(&ws);

        let deps_of_a = graph.transitive_dependents(0);
        assert!(deps_of_a.contains(&1)); // b depends on a
        assert!(deps_of_a.contains(&2)); // c transitively depends on a
    }

    #[test]
    fn cycle_detected_with_details() {
        // a depends on b, b depends on a
        let ws = make_workspace(vec![make_member("a", &["b"]), make_member("b", &["a"])]);
        let graph = WorkspaceGraph::from_workspace(&ws);
        let result = graph.topological_sort();
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("a"), "error should mention package 'a'");
        assert!(err.contains("b"), "error should mention package 'b'");
    }

    #[test]
    fn external_deps_ignored() {
        // "react" is an external dep, not a workspace member
        let ws = make_workspace(vec![
            make_member("ui", &["react"]),
            make_member("app", &["ui"]),
        ]);
        let graph = WorkspaceGraph::from_workspace(&ws);
        let sorted = graph.topological_sort().unwrap();
        assert_eq!(sorted.len(), 2);

        // ui has no workspace deps (react is external), app depends on ui
        let pos_ui = sorted.iter().position(|&x| x == 0).unwrap();
        let pos_app = sorted.iter().position(|&x| x == 1).unwrap();
        assert!(pos_ui < pos_app);
    }

    // ── transitive_dependencies (forward closure) ─────────────────────────

    #[test]
    fn transitive_dependencies_in_linear_chain() {
        // c → b → a — c depends on b which depends on a
        let ws = make_workspace(vec![
            make_member("a", &[]),
            make_member("b", &["a"]),
            make_member("c", &["b"]),
        ]);
        let graph = WorkspaceGraph::from_workspace(&ws);

        let deps_of_c = graph.transitive_dependencies(2);
        assert!(deps_of_c.contains(&1), "c directly depends on b");
        assert!(deps_of_c.contains(&0), "c transitively depends on a");
        assert!(
            !deps_of_c.contains(&2),
            "result must NOT include the seed node itself"
        );
        assert_eq!(deps_of_c.len(), 2);
    }

    #[test]
    fn transitive_dependencies_in_diamond() {
        // d → b → a, d → c → a
        let ws = make_workspace(vec![
            make_member("a", &[]),
            make_member("b", &["a"]),
            make_member("c", &["a"]),
            make_member("d", &["b", "c"]),
        ]);
        let graph = WorkspaceGraph::from_workspace(&ws);

        let deps_of_d = graph.transitive_dependencies(3);
        assert!(deps_of_d.contains(&0), "d transitively depends on a");
        assert!(deps_of_d.contains(&1), "d directly depends on b");
        assert!(deps_of_d.contains(&2), "d directly depends on c");
        assert!(!deps_of_d.contains(&3));
        assert_eq!(
            deps_of_d.len(),
            3,
            "diamond produces three deps, no double-counting of a"
        );
    }

    #[test]
    fn transitive_dependencies_of_leaf_is_empty() {
        // a is a leaf — no workspace deps
        let ws = make_workspace(vec![make_member("a", &[]), make_member("b", &["a"])]);
        let graph = WorkspaceGraph::from_workspace(&ws);

        let deps_of_a = graph.transitive_dependencies(0);
        assert!(
            deps_of_a.is_empty(),
            "a leaf has no transitive deps inside the workspace"
        );
    }

    #[test]
    fn transitive_dependencies_ignores_external_deps() {
        // ui depends on the external "react", which is not a workspace member.
        // Forward closure must only return workspace member indices.
        let ws = make_workspace(vec![
            make_member("ui", &["react"]),
            make_member("app", &["ui"]),
        ]);
        let graph = WorkspaceGraph::from_workspace(&ws);

        let deps_of_app = graph.transitive_dependencies(1);
        assert!(deps_of_app.contains(&0), "app depends on ui");
        assert_eq!(deps_of_app.len(), 1, "external react is not a member");
    }

    #[test]
    fn transitive_prod_dependencies_skip_dev_dependency_edges() {
        let ws = make_workspace(vec![
            make_member("core", &[]),
            make_member("test-utils", &[]),
            make_member_with_sections("app", &["core"], &["test-utils"], &[], &[]),
        ]);
        let graph = WorkspaceGraph::from_workspace(&ws);

        let all_deps = graph.transitive_dependencies(2);
        let prod_deps = graph.transitive_prod_dependencies(2);

        assert_eq!(all_deps, HashSet::from([0usize, 1]));
        assert_eq!(prod_deps, HashSet::from([0usize]));
    }

    #[test]
    fn transitive_prod_dependents_skip_dev_dependency_edges() {
        let ws = make_workspace(vec![
            make_member("shared", &[]),
            make_member("app", &["shared"]),
            make_member_with_sections("test-runner", &[], &["shared"], &[], &[]),
        ]);
        let graph = WorkspaceGraph::from_workspace(&ws);

        let all_dependents = graph.transitive_dependents(0);
        let prod_dependents = graph.transitive_prod_dependents(0);

        assert_eq!(all_dependents, HashSet::from([1usize, 2]));
        assert_eq!(prod_dependents, HashSet::from([1usize]));
    }

    #[test]
    fn transitive_prod_dependencies_include_optional_and_peer_edges() {
        let ws = make_workspace(vec![
            make_member("optional-helper", &[]),
            make_member("peer-runtime", &[]),
            make_member_with_sections("app", &[], &[], &["optional-helper"], &["peer-runtime"]),
        ]);
        let graph = WorkspaceGraph::from_workspace(&ws);

        let prod_deps = graph.transitive_prod_dependencies(2);

        assert_eq!(prod_deps, HashSet::from([0usize, 1]));
    }

    #[test]
    fn transitive_dependencies_is_inverse_of_transitive_dependents() {
        // For every package P in dependents(X), X must be in dependencies(P).
        // This is the formal inverse property between the two methods.
        let ws = make_workspace(vec![
            make_member("a", &[]),
            make_member("b", &["a"]),
            make_member("c", &["a"]),
            make_member("d", &["b", "c"]),
        ]);
        let graph = WorkspaceGraph::from_workspace(&ws);

        for seed in 0..graph.len() {
            let dependents = graph.transitive_dependents(seed);
            for &dep in &dependents {
                let dep_deps = graph.transitive_dependencies(dep);
                assert!(
                    dep_deps.contains(&seed),
                    "if {dep} depends on {seed} (transitively), then {seed} must be in transitive_dependencies({dep})"
                );
            }
        }
    }

    #[test]
    fn condensation_topological_levels_preserves_acyclic_order_alongside_unrelated_cycle() {
        let ws = make_workspace(vec![
            make_member("cyc-a", &["cyc-b"]),
            make_member("cyc-b", &["cyc-a"]),
            make_member("lib", &[]),
            make_member("app", &["lib"]),
        ]);
        let graph = WorkspaceGraph::from_workspace(&ws);
        assert!(graph.topological_levels().is_err());

        let levels = graph.condensation_topological_levels();
        let level_of = |name: &str| {
            let idx = graph.index_of(name).unwrap();
            levels
                .iter()
                .position(|lvl| lvl.contains(&idx))
                .expect("member must appear in a level")
        };
        assert!(
            level_of("lib") < level_of("app"),
            "acyclic prerequisite `lib` must precede `app` even when cyc-a <-> cyc-b cycles: {levels:?}"
        );
        assert_eq!(
            level_of("cyc-a"),
            level_of("cyc-b"),
            "cycle members share one SCC level"
        );
    }

    #[test]
    fn aliased_workspace_protocol_dependency_adds_graph_edge() {
        let mut app = make_member("app", &[]);
        app.package.dependencies.insert(
            "ui-alias".to_string(),
            "workspace:@acme/ui@^1.0.0".to_string(),
        );
        let ws = make_workspace(vec![make_member("@acme/ui", &[]), app]);
        let graph = WorkspaceGraph::from_workspace(&ws);
        let sorted = graph.topological_sort().unwrap();
        let pos_ui = sorted
            .iter()
            .position(|&idx| idx == graph.index_of("@acme/ui").unwrap())
            .unwrap();
        let pos_app = sorted
            .iter()
            .position(|&idx| idx == graph.index_of("app").unwrap())
            .unwrap();
        assert!(pos_ui < pos_app);
    }

    #[test]
    fn topological_levels_for_subset_ignores_cycle_outside_selection_and_rejects_cycle_inside() {
        let ws = make_workspace(vec![
            make_member("cyc-a", &["cyc-b"]),
            make_member("cyc-b", &["cyc-a"]),
            make_member("solo", &[]),
            make_member("leaf", &["solo"]),
        ]);
        let graph = WorkspaceGraph::from_workspace(&ws);

        // Full graph still reports the cycle.
        assert!(graph.topological_levels().is_err());

        // Selected acyclic subgraph ignores the unrelated cycle.
        let solo_idx = graph.index_of("solo").unwrap();
        let leaf_idx = graph.index_of("leaf").unwrap();
        let acyclic_subset: HashSet<usize> = [solo_idx, leaf_idx].into_iter().collect();
        let levels = graph
            .topological_levels_for_subset(&acyclic_subset)
            .expect("unrelated cycle must not fail filtered subset");
        assert_eq!(levels, vec![vec![solo_idx], vec![leaf_idx]]);

        // Cycle inside the selected subset still fails and names only cyclic members.
        let cyc_a = graph.index_of("cyc-a").unwrap();
        let cyc_b = graph.index_of("cyc-b").unwrap();
        let cyclic_subset: HashSet<usize> = [cyc_a, cyc_b, solo_idx].into_iter().collect();
        let err = graph
            .topological_levels_for_subset(&cyclic_subset)
            .unwrap_err()
            .to_string();
        assert!(err.contains("cyc-a") && err.contains("cyc-b"), "{err}");
        assert!(!err.contains("solo"), "{err}");
    }

    #[test]
    fn bridge_closure_preserves_intermediate_ordering_and_excludes_unrelated_cycles() {
        let ws = make_workspace(vec![
            make_member("cyc-a", &["cyc-b"]),
            make_member("cyc-b", &["cyc-a"]),
            make_member("zcore", &[]),
            make_member("ui", &["zcore"]),
            make_member("app", &["ui", "cyc-a"]),
        ]);
        let graph = WorkspaceGraph::from_workspace(&ws);
        let app = graph.index_of("app").unwrap();
        let ui = graph.index_of("ui").unwrap();
        let zcore = graph.index_of("zcore").unwrap();

        let closure = graph.bridge_closure(&[app, zcore].into_iter().collect());
        assert_eq!(closure, [app, ui, zcore].into_iter().collect());

        let levels = graph
            .topological_levels_for_subset(&closure)
            .expect("dangling cycle outside bridge paths must not fail sort");
        assert_eq!(levels, vec![vec![zcore], vec![ui], vec![app]]);
    }

    #[test]
    fn dependency_filter_follows_a_relative_workspace_path_to_its_member() {
        let mut web = make_member("web", &[]);
        web.package
            .dependencies
            .insert("lib".to_string(), "workspace:../core".to_string());
        let ws = make_workspace(vec![
            web,
            make_member("core", &["other"]),
            make_member("lib", &["other"]),
            make_member("other", &[]),
        ]);
        let graph = WorkspaceGraph::from_workspace(&ws);

        let web_idx = graph.index_of("web").unwrap();
        let core_idx = graph.index_of("core").unwrap();
        let lib_idx = graph.index_of("lib").unwrap();
        let other_idx = graph.index_of("other").unwrap();

        let deps = graph.transitive_dependencies(web_idx);
        assert!(deps.contains(&core_idx), "web must follow path to core");
        assert!(
            deps.contains(&other_idx),
            "web must transitively include core's dependency other"
        );
        assert!(
            !deps.contains(&lib_idx),
            "web must not fall back to unrelated member named after the alias key"
        );
    }

    #[test]
    fn graph_follows_member_output_subdirectory_dependencies() {
        let mut web = make_member("web", &[]);
        web.package.dependencies.insert(
            "core-dist".to_string(),
            "workspace:../core/dist".to_string(),
        );
        let mut app = make_member("app", &[]);
        app.package
            .dependencies
            .insert("core-link".to_string(), "link:../core/dist".to_string());
        let ws = make_workspace(vec![web, app, make_member("core", &[])]);
        let graph = WorkspaceGraph::from_workspace(&ws);

        let web_idx = graph.index_of("web").unwrap();
        let app_idx = graph.index_of("app").unwrap();
        let core_idx = graph.index_of("core").unwrap();

        assert!(graph.transitive_dependencies(web_idx).contains(&core_idx));
        assert!(graph.transitive_dependencies(app_idx).contains(&core_idx));
    }
}
