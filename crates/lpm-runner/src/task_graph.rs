//! Build a task dependency graph from lpm.json and package.json.
//!
//! Converts task `dependsOn` config into a DAG for execution ordering.

use crate::dag;
use crate::lpm_json::TaskConfig;
use std::collections::{HashMap, HashSet};

/// Why a run's tasks can't be put in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskScheduleError {
    /// A requested name is no script, task with a command, or meta-task.
    UnknownTask(String),
    /// lpm.json's `dependsOn` can't be followed: a dependency is missing or
    /// malformed, or the tasks depend on each other in a cycle.
    Invalid(String),
}

impl std::fmt::Display for TaskScheduleError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownTask(message) | Self::Invalid(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for TaskScheduleError {}

/// Build a task dependency graph for the requested scripts.
///
/// Resolves transitive local dependencies (same-package tasks).
/// Upstream dependencies (`^build`) are excluded — they're handled at workspace level.
///
/// Returns a map of task_name → dependencies, ready for `dag::topological_levels()`.
pub fn build_task_graph(
    scripts: &HashMap<String, String>,
    tasks: &HashMap<String, TaskConfig>,
    requested: &[String],
) -> Result<HashMap<String, Vec<String>>, String> {
    let graph = build_task_graph_nodes(scripts, tasks, requested).map_err(|e| e.to_string())?;
    dag::topological_levels(&graph)?;
    Ok(graph)
}

fn build_task_graph_nodes(
    scripts: &HashMap<String, String>,
    tasks: &HashMap<String, TaskConfig>,
    requested: &[String],
) -> Result<HashMap<String, Vec<String>>, TaskScheduleError> {
    let mut graph: HashMap<String, Vec<String>> = HashMap::new();
    let mut to_process: Vec<String> = requested.to_vec();
    let mut seen: HashSet<String> = HashSet::new();

    while let Some(task_name) = to_process.pop() {
        if !seen.insert(task_name.clone()) {
            continue;
        }

        let task = tasks.get(&task_name);
        if !scripts.contains_key(&task_name)
            && !task.is_some_and(|task| task.command.is_some() || !task.depends_on.is_empty())
        {
            let mut available: Vec<&str> = scripts
                .keys()
                .map(String::as_str)
                .chain(tasks.iter().filter_map(|(name, task)| {
                    (task.command.is_some() || !task.depends_on.is_empty()).then_some(name.as_str())
                }))
                .filter(|name| !name.starts_with('.'))
                .collect();
            available.sort_unstable();
            available.dedup();
            if available.is_empty() {
                return Err(TaskScheduleError::UnknownTask(format!(
                    "task '{task_name}' is not a script in package.json, a task with a command, or a meta-task with dependsOn in lpm.json. No scripts or tasks are defined (ensure package.json exists or run `lpm init`)."
                )));
            }
            let suggestion = available
                .iter()
                .filter_map(|candidate| {
                    let dist = lpm_common::damerau_levenshtein(
                        &task_name.to_ascii_lowercase(),
                        &candidate.to_ascii_lowercase(),
                    );
                    let max_dist = if task_name.len() <= 4 { 1 } else { 2 };
                    (dist <= max_dist).then_some((dist, *candidate))
                })
                .min_by_key(|(dist, _)| *dist)
                .map(|(_, candidate)| format!(" Did you mean `{candidate}`?"))
                .unwrap_or_default();
            return Err(TaskScheduleError::UnknownTask(format!(
                "task '{task_name}' is not a script in package.json, a task with a command, or a meta-task with dependsOn in lpm.json.{suggestion} Available: {}",
                available.join(", ")
            )));
        }
        if let Some(task) = task {
            for dependency in &task.depends_on {
                if let Some(upstream) = dependency.strip_prefix('^')
                    && (upstream.is_empty() || upstream.starts_with('^'))
                {
                    return Err(TaskScheduleError::Invalid(format!(
                        "task '{task_name}' has invalid upstream dependency '{dependency}'"
                    )));
                }
            }
        }

        // Get local dependencies from lpm.json task config (skip upstream `^` deps)
        let local_deps: Vec<String> = tasks
            .get(&task_name)
            .map(|tc| {
                tc.depends_on
                    .iter()
                    .filter(|d| !d.starts_with('^'))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        // Validate each dep exists as a script, a task with a command, or a
        // meta-task (task with dependsOn but no command — acts as a dependency
        // group that succeeds once its own deps complete).
        for dep in &local_deps {
            let is_script = scripts.contains_key(dep);
            let is_task_with_command = tasks.get(dep).and_then(|t| t.command.as_ref()).is_some();
            let is_meta_task = tasks.get(dep).is_some_and(|t| !t.depends_on.is_empty());

            if !is_script && !is_task_with_command && !is_meta_task {
                return Err(TaskScheduleError::Invalid(format!(
                    "task '{task_name}' depends on '{dep}', but '{dep}' is not a script in package.json, a task with a command, or a meta-task with dependsOn in lpm.json"
                )));
            }
            to_process.push(dep.clone());
        }

        graph.insert(task_name, local_deps);
    }

    Ok(graph)
}

/// Get execution levels for a set of tasks.
///
/// Combines task graph building with topological sort.
pub fn task_levels(
    scripts: &HashMap<String, String>,
    tasks: &HashMap<String, TaskConfig>,
    requested: &[String],
) -> Result<Vec<Vec<String>>, String> {
    task_schedule(scripts, tasks, requested)
        .map(|schedule| schedule.levels)
        .map_err(|error| error.to_string())
}

/// The two ways a run can order its tasks.
pub struct TaskSchedule {
    /// Dependency levels, each sorted by command-line order, for runs that
    /// start a level's tasks together.
    pub levels: Vec<Vec<String>>,
    /// The order of a sequential run: each requested task in command-line
    /// order, right after its prerequisites that haven't run yet. A
    /// prerequisite of a later task doesn't run before an earlier task.
    pub sequential: Vec<String>,
}

pub fn task_schedule(
    scripts: &HashMap<String, String>,
    tasks: &HashMap<String, TaskConfig>,
    requested: &[String],
) -> Result<TaskSchedule, TaskScheduleError> {
    let graph = build_task_graph_nodes(scripts, tasks, requested)?;
    let levels = sorted_levels(&graph, requested).map_err(TaskScheduleError::Invalid)?;
    let mut sequential = Vec::with_capacity(graph.len());
    let mut visited = HashSet::with_capacity(graph.len());
    for task in requested {
        push_after_prerequisites(task, &graph, &mut visited, &mut sequential);
    }
    Ok(TaskSchedule { levels, sequential })
}

fn push_after_prerequisites(
    task: &str,
    graph: &HashMap<String, Vec<String>>,
    visited: &mut HashSet<String>,
    order: &mut Vec<String>,
) {
    if !visited.insert(task.to_owned()) {
        return;
    }
    for prerequisite in graph.get(task).into_iter().flatten() {
        push_after_prerequisites(prerequisite, graph, visited, order);
    }
    order.push(task.to_owned());
}

fn sorted_levels(
    graph: &HashMap<String, Vec<String>>,
    requested: &[String],
) -> Result<Vec<Vec<String>>, String> {
    let mut levels = dag::topological_levels(graph)?;
    let requested_rank: HashMap<&str, usize> = requested
        .iter()
        .enumerate()
        .map(|(rank, name)| (name.as_str(), rank))
        .collect();
    for level in &mut levels {
        level.sort_by(|left, right| {
            requested_rank
                .get(left.as_str())
                .copied()
                .unwrap_or(usize::MAX)
                .cmp(
                    &requested_rank
                        .get(right.as_str())
                        .copied()
                        .unwrap_or(usize::MAX),
                )
                .then_with(|| left.cmp(right))
        });
    }
    Ok(levels)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sequential_run_keeps_command_line_order_and_runs_prerequisites_just_in_time() {
        let scripts = scripts(&[("build", "b"), ("deploy", "d"), ("notify", "n")]);
        let tasks = tasks(&[("deploy", &["build"])]);

        let schedule =
            task_schedule(&scripts, &tasks, &["deploy".into(), "notify".into()]).unwrap();

        assert_eq!(schedule.sequential, vec!["build", "deploy", "notify"]);
    }

    /// Helper: build a scripts map from `(name, command)` pairs.
    fn scripts(entries: &[(&str, &str)]) -> HashMap<String, String> {
        entries
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// Helper: build a tasks map from `(name, depends_on)` pairs.
    fn tasks(entries: &[(&str, &[&str])]) -> HashMap<String, TaskConfig> {
        entries
            .iter()
            .map(|(name, deps)| {
                (
                    name.to_string(),
                    TaskConfig {
                        depends_on: deps.iter().map(|d| d.to_string()).collect(),
                        ..Default::default()
                    },
                )
            })
            .collect()
    }

    #[test]
    fn no_tasks_config_all_independent() {
        let s = scripts(&[
            ("lint", "eslint ."),
            ("test", "vitest"),
            ("build", "vite build"),
        ]);
        let t = HashMap::new();
        let requested = vec!["lint".into(), "test".into(), "build".into()];

        let levels = task_levels(&s, &t, &requested).unwrap();
        assert_eq!(levels.len(), 1);
        assert_eq!(levels[0].len(), 3);
    }

    #[test]
    fn independent_requested_tasks_preserve_request_order() {
        let s = scripts(&[("z-prepare", "prepare"), ("a-consume", "consume")]);
        let requested = vec!["z-prepare".into(), "a-consume".into()];

        let levels = task_levels(&s, &HashMap::new(), &requested).unwrap();

        assert_eq!(levels, vec![requested]);
    }

    #[test]
    fn simple_depends_on() {
        // test depends on check → [check], [test]
        let s = scripts(&[("test", "vitest"), ("check", "tsc --noEmit")]);
        let t = tasks(&[("test", &["check"])]);
        let requested = vec!["test".into()];

        let levels = task_levels(&s, &t, &requested).unwrap();
        assert_eq!(levels.len(), 2);
        assert_eq!(levels[0], vec!["check"]);
        assert_eq!(levels[1], vec!["test"]);
    }

    #[test]
    fn transitive_deps() {
        // ci → [lint, test], test → check → [check], [lint, test], [ci]
        let s = scripts(&[
            ("ci", "echo ci"),
            ("lint", "eslint ."),
            ("test", "vitest"),
            ("check", "tsc --noEmit"),
        ]);
        let t = tasks(&[("ci", &["lint", "test"]), ("test", &["check"])]);
        let requested = vec!["ci".into()];

        let levels = task_levels(&s, &t, &requested).unwrap();
        assert_eq!(levels.len(), 3);
        // check and lint both have no deps → parallel in first level
        assert_eq!(levels[0], vec!["check", "lint"]);
        assert_eq!(levels[1], vec!["test"]);
        assert_eq!(levels[2], vec!["ci"]);
    }

    #[test]
    fn upstream_deps_excluded() {
        // build has ^build (upstream) — should be ignored, only local deps matter
        let s = scripts(&[("build", "vite build"), ("codegen", "graphql-codegen")]);
        let t = tasks(&[("build", &["^build", "codegen"])]);
        let requested = vec!["build".into()];

        let levels = task_levels(&s, &t, &requested).unwrap();
        assert_eq!(levels.len(), 2);
        assert_eq!(levels[0], vec!["codegen"]);
        assert_eq!(levels[1], vec!["build"]);
    }

    #[test]
    fn unknown_dep_error() {
        let s = scripts(&[("test", "vitest")]);
        let t = tasks(&[("test", &["nonexistent"])]);
        let requested = vec!["test".into()];

        let result = task_levels(&s, &t, &requested);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.contains("nonexistent"), "got: {err}");
        assert!(err.contains("not a script"), "got: {err}");
    }

    #[test]
    fn an_unknown_requested_task_is_told_apart_from_a_broken_dependency() {
        let s = scripts(&[("test", "vitest")]);
        let t = tasks(&[("test", &["nonexistent"])]);

        assert!(matches!(
            task_schedule(&s, &t, &["missing".into()]),
            Err(TaskScheduleError::UnknownTask(message)) if message.contains("Available: test")
        ));
        assert!(matches!(
            task_schedule(&s, &t, &["test".into()]),
            Err(TaskScheduleError::Invalid(message)) if message.contains("nonexistent")
        ));
    }

    #[test]
    fn circular_dep_error() {
        let s = scripts(&[("a", "echo a"), ("b", "echo b")]);
        let t = tasks(&[("a", &["b"]), ("b", &["a"])]);
        let requested = vec!["a".into()];

        let result = task_levels(&s, &t, &requested);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("circular dependency"));
    }

    #[test]
    fn task_with_command_but_no_script() {
        // "codegen" is not in package.json scripts but has a command in lpm.json
        let s = scripts(&[("build", "vite build")]);
        let mut t = tasks(&[("build", &["codegen"])]);
        t.insert(
            "codegen".into(),
            TaskConfig {
                command: Some("graphql-codegen".into()),
                ..Default::default()
            },
        );
        let requested = vec!["build".into()];

        let levels = task_levels(&s, &t, &requested).unwrap();
        assert_eq!(levels.len(), 2);
        assert_eq!(levels[0], vec!["codegen"]);
        assert_eq!(levels[1], vec!["build"]);
    }

    #[test]
    fn meta_task_as_dependency_target() {
        // "release" depends on "ci", "ci" is a meta-task (dependsOn only, no command)
        let s = scripts(&[("lint", "eslint ."), ("test", "vitest")]);
        let t = tasks(&[("ci", &["lint", "test"]), ("release", &["ci"])]);
        let requested = vec!["release".into()];

        let levels = task_levels(&s, &t, &requested).unwrap();
        // Should be: [lint, test], [ci], [release]
        assert_eq!(levels.len(), 3, "expected 3 levels, got {levels:?}");
        assert!(levels[0].contains(&"lint".to_string()));
        assert!(levels[0].contains(&"test".to_string()));
        assert_eq!(levels[1], vec!["ci"]);
        assert_eq!(levels[2], vec!["release"]);
    }

    #[test]
    fn single_requested_no_deps() {
        let s = scripts(&[("lint", "eslint .")]);
        let t = HashMap::new();
        let requested = vec!["lint".into()];

        let levels = task_levels(&s, &t, &requested).unwrap();
        assert_eq!(levels, vec![vec!["lint"]]);
    }

    #[test]
    fn diamond_task_deps() {
        // deploy → [build, test], build → codegen, test → codegen
        let s = scripts(&[
            ("deploy", "echo deploy"),
            ("build", "vite build"),
            ("test", "vitest"),
            ("codegen", "graphql-codegen"),
        ]);
        let t = tasks(&[
            ("deploy", &["build", "test"]),
            ("build", &["codegen"]),
            ("test", &["codegen"]),
        ]);
        let requested = vec!["deploy".into()];

        let levels = task_levels(&s, &t, &requested).unwrap();
        assert_eq!(levels.len(), 3);
        assert_eq!(levels[0], vec!["codegen"]);
        assert_eq!(levels[1], vec!["build", "test"]);
        assert_eq!(levels[2], vec!["deploy"]);
    }
}
