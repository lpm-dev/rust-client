//! Debounced file watching for finite task runs.

mod reconcile;

use crate::package_files::{PackageIgnore, is_dotenv_file, is_state_directory, is_tool_residue};
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock, mpsc};
use std::time::{Duration, Instant};

/// Callback invoked initially and after relevant file changes settle.
pub type OnChange = Box<dyn FnMut() + Send>;

/// The files a set of `outputs` patterns names.
pub(crate) struct OutputGlobs {
    files: GlobSet,
    trees: GlobSet,
    empty: bool,
    /// When every output pattern is a literal top-level `<dir>/**` tree,
    /// checking membership avoids `GlobSet` completely: only depth-1 names
    /// matching one of these trees can match.
    only_root_trees: Option<Vec<std::ffi::OsString>>,
}

fn escape_globset_brackets(literal: &str) -> String {
    let mut out = String::with_capacity(literal.len() + 8);
    for ch in literal.chars() {
        match ch {
            '[' => out.push_str("[[]"),
            ']' => out.push_str("[]]"),
            _ => out.push(ch),
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BracketMode {
    RouteLiteralOnly,
    Additive,
}

#[derive(Clone, Copy, Debug)]
struct PatternBuildOptions<'a> {
    expand_bare_dirs: bool,
    project_root: Option<&'a Path>,
    bracket_mode: BracketMode,
    case_insensitive: bool,
    allow_invalid_glob_literal_fallback: bool,
}

fn add_directory_tree_pattern(
    files: &mut GlobSetBuilder,
    trees: &mut GlobSetBuilder,
    root_trees: &mut Option<Vec<std::ffi::OsString>>,
    raw_pattern: &str,
    options: PatternBuildOptions<'_>,
) -> Result<(), String> {
    let PatternBuildOptions {
        expand_bare_dirs,
        project_root,
        bracket_mode,
        case_insensitive,
        allow_invalid_glob_literal_fallback,
    } = options;
    if case_insensitive {
        *root_trees = None;
    }
    let mut added_literal_route = false;
    if let Some((root_prefix, dir_only)) = crate::cache::literal_glob_root_prefix(raw_pattern)
        && root_prefix.contains(['[', ']'])
    {
        let normalized_prefix = normalize_watch_glob(root_prefix);
        let route_style = crate::cache::is_route_style_literal_brackets(&normalized_prefix);
        let existing_meta = project_root
            .and_then(|root| std::fs::symlink_metadata(root.join(&normalized_prefix)).ok());
        if route_style || existing_meta.is_some() {
            let escaped = escape_globset_brackets(&normalized_prefix);
            let is_dir_target = dir_only
                || (expand_bare_dirs
                    && existing_meta
                        .as_ref()
                        .is_some_and(std::fs::Metadata::is_dir))
                || (expand_bare_dirs
                    && existing_meta.is_none()
                    && crate::cache::pattern_targets_directory_tree(raw_pattern));
            if is_dir_target {
                trees.add(compile_watch_glob_with_case(&escaped, case_insensitive)?);
                files.add(compile_watch_glob_with_case(&escaped, case_insensitive)?);
                files.add(compile_watch_glob_with_case(
                    &format!("{escaped}/**"),
                    case_insensitive,
                )?);
            } else {
                files.add(compile_watch_glob_with_case(&escaped, case_insensitive)?);
            }
            *root_trees = None;
            if existing_meta.is_some() || bracket_mode == BracketMode::RouteLiteralOnly {
                return Ok(());
            }
            added_literal_route = true;
        }
    }

    let mut pattern = normalize_watch_glob(raw_pattern);
    let trimmed_no_slash = pattern.trim_end_matches('/');
    let recursive_prefix = trimmed_no_slash
        .strip_suffix("/**/*")
        .or_else(|| trimmed_no_slash.strip_suffix("/**"));

    if let Some(prefix) = recursive_prefix {
        pattern = if prefix.is_empty() {
            "**".to_string()
        } else {
            format!("{prefix}/**")
        };
    } else if expand_bare_dirs
        && crate::cache::pattern_targets_directory_tree(raw_pattern)
        && !trimmed_no_slash.is_empty()
        && trimmed_no_slash != "."
    {
        pattern = format!("{trimmed_no_slash}/**");
    }

    let compiled_pattern = match compile_watch_glob_with_case(&pattern, case_insensitive) {
        Ok(glob) => glob,
        Err(_) if added_literal_route && allow_invalid_glob_literal_fallback => return Ok(()),
        Err(_)
            if allow_invalid_glob_literal_fallback
                && glob::Pattern::new(&pattern).is_ok()
                && pattern.contains('[')
                && pattern.contains(']') =>
        {
            compile_watch_glob_with_case(&escape_globset_brackets(&pattern), case_insensitive)?
        }
        Err(error) => return Err(error),
    };
    files.add(compiled_pattern);
    if !pattern.contains(['*', '?']) && pattern.contains(['[', ']', '{', '}']) {
        files.add(compile_watch_glob_with_case(
            &escape_globset_brackets(&pattern),
            case_insensitive,
        )?);
    }

    if pattern == "**" {
        trees.add(compile_watch_glob_with_case("", case_insensitive)?);
        *root_trees = None;
    } else if let Some(mut prefix) = pattern.strip_suffix("/**") {
        loop {
            let compiled_prefix = match compile_watch_glob_with_case(prefix, case_insensitive) {
                Ok(glob) => glob,
                Err(_)
                    if allow_invalid_glob_literal_fallback
                        && glob::Pattern::new(prefix).is_ok()
                        && prefix.contains('[')
                        && prefix.contains(']') =>
                {
                    compile_watch_glob_with_case(
                        &escape_globset_brackets(prefix),
                        case_insensitive,
                    )?
                }
                Err(error) => return Err(error),
            };
            trees.add(compiled_prefix.clone());
            files.add(compiled_prefix);
            if !prefix.contains(['*', '?']) && prefix.contains(['[', ']', '{', '}']) {
                let escaped = escape_globset_brackets(prefix);
                trees.add(compile_watch_glob_with_case(&escaped, case_insensitive)?);
                files.add(compile_watch_glob_with_case(&escaped, case_insensitive)?);
                files.add(compile_watch_glob_with_case(
                    &format!("{escaped}/**"),
                    case_insensitive,
                )?);
            }
            if let Some(trimmed) = prefix.strip_suffix("/**") {
                prefix = trimmed;
            } else {
                break;
            }
        }
        if let Some(names) = root_trees {
            if !prefix.is_empty() && !prefix.contains(['/', '*', '?', '[', ']', '{', '}']) {
                names.push(std::ffi::OsString::from(prefix));
            } else {
                *root_trees = None;
            }
        }
    } else {
        *root_trees = None;
    }
    Ok(())
}

impl OutputGlobs {
    pub(crate) fn new(patterns: &[String]) -> Result<Self, String> {
        Self::new_with_options(
            patterns,
            false,
            None,
            BracketMode::RouteLiteralOnly,
            false,
            true,
        )
    }

    pub(crate) fn new_expanding_bare_dirs_in(
        project_root: &Path,
        patterns: &[String],
    ) -> Result<Self, String> {
        Self::new_with_options(
            patterns,
            true,
            Some(project_root),
            BracketMode::RouteLiteralOnly,
            false,
            true,
        )
    }

    pub(crate) fn new_expanding_bare_dirs_additive_in(
        project_root: &Path,
        patterns: &[String],
    ) -> Result<Self, String> {
        Self::new_with_options(
            patterns,
            true,
            Some(project_root),
            BracketMode::Additive,
            false,
            true,
        )
    }

    pub(crate) fn new_for_sibling_overlap(
        project_root: &Path,
        patterns: &[String],
    ) -> Result<Self, String> {
        Self::new_with_options(
            patterns,
            true,
            Some(project_root),
            BracketMode::Additive,
            cfg!(any(target_os = "macos", windows)),
            false,
        )
    }

    fn new_with_options(
        patterns: &[String],
        expand_bare_dirs: bool,
        project_root: Option<&Path>,
        bracket_mode: BracketMode,
        case_insensitive: bool,
        allow_invalid_glob_literal_fallback: bool,
    ) -> Result<Self, String> {
        let mut files = GlobSetBuilder::new();
        let mut trees = GlobSetBuilder::new();
        let mut root_trees = if case_insensitive {
            None
        } else {
            Some(Vec::with_capacity(patterns.len()))
        };
        for raw_pattern in patterns {
            add_directory_tree_pattern(
                &mut files,
                &mut trees,
                &mut root_trees,
                raw_pattern,
                PatternBuildOptions {
                    expand_bare_dirs,
                    project_root,
                    bracket_mode,
                    case_insensitive,
                    allow_invalid_glob_literal_fallback,
                },
            )?;
        }
        Ok(Self {
            files: files.build().map_err(|error| error.to_string())?,
            trees: trees.build().map_err(|error| error.to_string())?,
            empty: patterns.is_empty(),
            only_root_trees: if patterns.is_empty() {
                None
            } else {
                root_trees
            },
        })
    }

    pub(crate) fn contains(&self, relative: &Path) -> bool {
        if self.empty {
            return false;
        }
        if let Some(root_trees) = &self.only_root_trees {
            let mut parts = relative.iter();
            let Some(first) = parts.next() else {
                return false;
            };
            return root_trees.iter().any(|tree| tree.as_os_str() == first);
        }
        self.files.is_match(relative)
    }

    /// Whether everything below the directory `relative` is an output.
    pub(crate) fn contains_tree(&self, relative: &Path) -> bool {
        if self.empty {
            return false;
        }
        if let Some(root_trees) = &self.only_root_trees {
            let mut parts = relative.iter();
            let Some(first) = parts.next() else {
                return false;
            };
            return root_trees.iter().any(|tree| tree.as_os_str() == first);
        }
        self.trees.is_match(relative)
    }

    /// Fast-path check during a recursive walk where callers already know
    /// whether `name` sits at depth 1 (package root) and skip matched trees
    /// before descending into them.
    pub(crate) fn contains_at_depth(
        &self,
        name: &std::ffi::OsStr,
        relative: &Path,
        is_directory: bool,
        at_root: bool,
    ) -> bool {
        if self.empty {
            return false;
        }
        if let Some(root_trees) = &self.only_root_trees {
            return at_root && root_trees.iter().any(|tree| tree.as_os_str() == name);
        }
        if is_directory {
            self.trees.is_match(relative)
        } else {
            self.files.is_match(relative)
        }
    }
}

/// Compiled input and output rules for a watched directory.
pub struct WatchFilter {
    root: PathBuf,
    inputs: GlobSet,
    outputs: OutputGlobs,
    input_prefixes: Vec<PathBuf>,
    all_inputs: bool,
    /// Git's ignore rules, when the inputs include every file they don't
    /// cover.
    package_files: Option<PackageIgnore>,
    config_files: bool,
    literal_files: Vec<PathBuf>,
    config_dependencies: HashSet<PathBuf>,
}

impl WatchFilter {
    /// Compile globs once, including output directory roots.
    pub fn new(root: &Path, inputs: &[String], outputs: &[String]) -> Result<Self, String> {
        let mut input_builder = GlobSetBuilder::new();
        let mut input_trees_unused = GlobSetBuilder::new();
        let mut root_trees_unused = None;
        let mut input_prefixes = Vec::with_capacity(inputs.len());
        for raw_pattern in inputs {
            let normalized = normalize_watch_glob(raw_pattern);
            add_directory_tree_pattern(
                &mut input_builder,
                &mut input_trees_unused,
                &mut root_trees_unused,
                raw_pattern,
                PatternBuildOptions {
                    expand_bare_dirs: true,
                    project_root: Some(root),
                    bracket_mode: BracketMode::Additive,
                    case_insensitive: false,
                    allow_invalid_glob_literal_fallback: true,
                },
            )?;
            input_prefixes.push(
                normalized
                    .split('/')
                    .take_while(|part| !part.contains(['*', '?', '[']))
                    .collect(),
            );
        }
        let outputs = OutputGlobs::new_expanding_bare_dirs_in(root, outputs)?;
        Ok(Self {
            root: std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf()),
            inputs: input_builder.build().map_err(|error| error.to_string())?,
            outputs,
            input_prefixes,
            all_inputs: inputs.is_empty(),
            package_files: None,
            config_files: false,
            literal_files: Vec::new(),
            config_dependencies: HashSet::new(),
        })
    }

    fn for_file(file: &Path) -> Result<Self, String> {
        let file = normalize_file_path(file)?;
        Self::for_normalized_file(&file)
    }

    fn for_normalized_file(file: &Path) -> Result<Self, String> {
        let file = file.to_path_buf();
        let root = file.parent().ok_or("watched file has no parent")?;
        let mut filter = Self::new(root, &[], &[])?;
        let mut current = file;
        for _ in 0..40 {
            if filter.literal_files.contains(&current) {
                break;
            }
            filter.literal_files.push(current.clone());
            let Ok(target) = std::fs::read_link(&current) else {
                break;
            };
            let target = if target.is_absolute() {
                target
            } else {
                current
                    .parent()
                    .ok_or("symlink has no parent")?
                    .join(target)
            };
            let Ok(target) = normalize_file_path(&target) else {
                break;
            };
            current = target;
        }
        if let Ok(target) = std::fs::canonicalize(&filter.literal_files[0])
            && !filter.literal_files.contains(&target)
        {
            filter.literal_files.push(target);
        }
        Ok(filter)
    }

    /// Also observe every file of the package that Git doesn't ignore, and its
    /// `.env` files, which Git usually does.
    pub fn with_package_files(mut self) -> Self {
        self.package_files = Some(PackageIgnore::load(&self.root));
        self
    }

    /// Whether the package-file rules, when they apply, leave `relative` out.
    fn package_files_exclude(&self, relative: &Path, is_directory: bool) -> Option<bool> {
        self.package_files.as_ref().map(|ignore| {
            let name = relative.file_name().unwrap_or_default();
            is_tool_residue(name)
                || !is_dotenv_file(relative)
                    && ignore.ignores_path_or_parent(relative, is_directory)
        })
    }

    /// Observe task configuration changes even outside the declared inputs.
    pub fn with_config_files(mut self) -> Self {
        self.config_files = true;
        self
    }

    /// These literal dependencies are observed before task input/output exclusions.
    pub fn with_config_dependencies(mut self, paths: &[String]) -> Self {
        self.config_dependencies
            .extend(paths.iter().map(|path| self.root.join(path)));
        self
    }

    fn matches(&self, event: &notify::Event) -> bool {
        event.need_rescan()
            || (is_relevant_event(&event.kind)
                && event.paths.iter().any(|path| self.matches_path(path)))
    }

    fn matches_path(&self, path: &Path) -> bool {
        if self.config_dependencies.contains(path)
            || self
                .config_dependencies
                .iter()
                .any(|dependency| dependency.starts_with(path))
        {
            return true;
        }
        if !self.literal_files.is_empty() {
            return self.literal_files.iter().any(|file| file.starts_with(path));
        }
        let Ok(relative) = path.strip_prefix(&self.root) else {
            return false;
        };
        if relative.components().any(|part| match part {
            Component::ParentDir => true,
            Component::Normal(name) => is_state_directory(name),
            _ => false,
        }) {
            return false;
        }
        let name = relative.file_name().unwrap_or_default().to_string_lossy();
        if name.ends_with(".swp") || name.ends_with('~') {
            return false;
        }
        if self.config_files
            && (relative == Path::new("package.json") || relative == Path::new("lpm.json"))
        {
            return true;
        }
        if self.outputs.contains(relative) {
            return false;
        }
        if self.inputs.is_match(relative) {
            return true;
        }
        match self.package_files_exclude(relative, path.is_dir()) {
            Some(excluded) => !excluded,
            None => self.all_inputs,
        }
    }
}

fn normalize_file_path(file: &Path) -> Result<PathBuf, String> {
    let parent = file
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let absolute = std::path::absolute(parent).map_err(|error| error.to_string())?;
    let mut ancestor = absolute.as_path();
    let mut parent = loop {
        match std::fs::canonicalize(ancestor) {
            Ok(mut resolved) => {
                for component in absolute
                    .strip_prefix(ancestor)
                    .map_err(|error| error.to_string())?
                    .components()
                {
                    match component {
                        Component::Normal(name) => resolved.push(name),
                        Component::ParentDir => {
                            resolved.pop();
                        }
                        Component::CurDir => {}
                        _ => return Err("invalid watched file parent".into()),
                    }
                }
                break resolved;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ancestor = ancestor.parent().ok_or_else(|| error.to_string())?;
            }
            Err(error) => return Err(error.to_string()),
        }
    };
    let name = file.file_name().ok_or("watched file has no name")?;
    parent.push(name);
    Ok(parent)
}

fn normalize_watch_glob(pattern: &str) -> String {
    pattern
        .split(std::path::is_separator)
        .filter(|component| !component.is_empty() && *component != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn compile_watch_glob_with_case(pattern: &str, case_insensitive: bool) -> Result<Glob, String> {
    glob::Pattern::new(pattern).map_err(|error| error.to_string())?;
    // Task-cache globs treat braces and Unix backslashes as literal characters.
    let mut compatible = String::with_capacity(pattern.len());
    let mut characters = pattern.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '{' => compatible.push_str("[{]"),
            '}' => compatible.push_str("[}]"),
            '[' => {
                let class_start = compatible.len();
                compatible.push('[');
                if characters.peek() == Some(&'!') {
                    compatible.push(characters.next().unwrap_or('!'));
                }
                if characters.peek() == Some(&']') {
                    compatible.push(characters.next().unwrap_or(']'));
                }
                for part in characters.by_ref() {
                    compatible.push(part);
                    if part == ']' {
                        break;
                    }
                }
                if compatible[class_start..].starts_with("[^") {
                    let class = &compatible[class_start..];
                    let body = &class[1..class.len() - 1];
                    let candidate = body
                        .chars()
                        .find(|character| !matches!(character, '^' | '!' | '-'));
                    let parsed = glob::Pattern::new(class).map_err(|error| error.to_string())?;
                    if let Some(first) = candidate.or_else(|| parsed.matches("-").then_some('-')) {
                        // Duplicate a literal member before '^', preserving all original ranges.
                        compatible.insert(class_start + 1, first);
                    } else {
                        let replacement = match (parsed.matches("^"), parsed.matches("!")) {
                            (true, true) => "{^,!}",
                            (true, false) => "^",
                            (false, true) => "!",
                            (false, false) => "\0",
                        };
                        compatible.truncate(class_start);
                        compatible.push_str(replacement);
                    }
                }
            }
            _ => compatible.push(character),
        }
    }
    GlobBuilder::new(&compatible)
        .literal_separator(true)
        .backslash_escape(false)
        .case_insensitive(case_insensitive)
        .build()
        .map_err(|error| error.to_string())
}

/// Replaceable rules shared by the task callback and notification thread.
#[derive(Clone)]
pub struct WatchFilterHandle(Arc<RwLock<WatchFilter>>);

impl WatchFilterHandle {
    pub fn replace_config_dependencies(&self, paths: &[String]) {
        let mut filter = self.0.write().unwrap_or_else(|error| error.into_inner());
        let root = filter.root.clone();
        filter.config_dependencies.clear();
        filter
            .config_dependencies
            .extend(paths.iter().map(|path| root.join(path)));
    }

    /// Create a shared filter.
    pub fn new(filter: WatchFilter) -> Self {
        Self(Arc::new(RwLock::new(filter)))
    }

    /// Replace a complete, validated filter before executing the next task.
    pub fn replace(&self, filter: WatchFilter) {
        *self.0.write().unwrap_or_else(|error| error.into_inner()) = filter;
    }

    fn matches(&self, event: &notify::Event) -> bool {
        self.0
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .matches(event)
    }
}

#[derive(Default)]
struct PendingChange {
    last_relevant: Option<Instant>,
    error: Option<String>,
}

#[derive(Clone, Default)]
struct WatchState(Arc<Mutex<PendingChange>>);

impl WatchState {
    fn take_ready(&self, now: Instant) -> Result<bool, String> {
        let mut pending = self.0.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(error) = pending.error.take() {
            return Err(error);
        }
        if pending
            .last_relevant
            .is_some_and(|last| now.saturating_duration_since(last) >= Duration::from_millis(200))
        {
            pending.last_relevant = None;
            return Ok(true);
        }
        Ok(false)
    }

    fn start_initial_run(&self) -> Result<(), String> {
        let mut pending = self.0.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(error) = pending.error.take() {
            return Err(error);
        }
        Ok(())
    }
}

/// The user data of the recursive project watch, which notify attaches to the
/// events and errors of every directory below it.
const RECURSIVE_ROOT_WATCH: u64 = 1;

struct WatchNotifications {
    state: WatchState,
    filter: WatchFilterHandle,
    wake: mpsc::SyncSender<()>,
    recursive_root: Option<PathBuf>,
}

impl WatchNotifications {
    fn new(filter: WatchFilterHandle) -> (Self, mpsc::Receiver<()>) {
        let (wake, receiver) = mpsc::sync_channel(1);
        (
            Self {
                state: WatchState::default(),
                filter,
                wake,
                recursive_root: None,
            },
            receiver,
        )
    }

    fn below_recursive_root(mut self, root: PathBuf) -> Self {
        self.recursive_root = Some(root);
        self
    }

    /// Recursive inotify and kqueue watches report each directory below the
    /// root that they can't watch, such as an unreadable one, and keep watching
    /// the rest of the tree. Only the watch limit, which stops every later
    /// watch, and failures of the root itself end the watch.
    fn skips_directory_below_root(&self, error: &notify::Error) -> bool {
        let Some(root) = &self.recursive_root else {
            return false;
        };
        if matches!(error.kind, notify::ErrorKind::MaxFilesWatch) {
            return false;
        }
        if error.paths.is_empty() {
            // inotify reports a failed stat of a new directory without its
            // path, but with the tag of the watch it belongs to. Failures of
            // the watcher itself carry no tag.
            return matches!(error.kind, notify::ErrorKind::Io(_))
                && error.user_data() == Some(RECURSIVE_ROOT_WATCH);
        }
        error
            .paths
            .iter()
            .all(|path| path != root && path.starts_with(root))
    }

    fn submit(&self, event: notify::Result<notify::Event>) {
        let error = match event {
            Ok(event) if self.filter.matches(&event) => None,
            Ok(_) => return,
            Err(error) if self.skips_directory_below_root(&error) => {
                tracing::debug!("file watcher skipped a directory: {error}");
                return;
            }
            Err(error) => {
                let mut message = error.to_string();
                message.truncate(message.floor_char_boundary(4096));
                Some(message)
            }
        };
        let mut pending = self
            .state
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(error) = error {
            if pending.error.is_none() {
                pending.error = Some(error);
            }
        } else {
            pending.last_relevant = Some(Instant::now());
        }
        drop(pending);
        let _ = self.wake.try_send(());
    }
}

/// Watch inputs and rerun after 200 ms of quiet. Each callback runs to completion.
pub fn watch_and_run(
    watch_dir: &Path,
    on_change: OnChange,
    input_globs: &[String],
    shutdown: Option<mpsc::Receiver<()>>,
) -> Result<(), String> {
    let filter = WatchFilterHandle::new(WatchFilter::new(watch_dir, input_globs, &[])?);
    watch_and_run_with_filter(watch_dir, on_change, filter, shutdown)
}

/// Watch with rules that the callback can replace between runs.
pub fn watch_and_run_with_filter(
    watch_dir: &Path,
    on_change: OnChange,
    filter: WatchFilterHandle,
    shutdown: Option<mpsc::Receiver<()>>,
) -> Result<(), String> {
    watch_and_run_until(watch_dir, on_change, filter, move || {
        shutdown
            .as_ref()
            .is_some_and(|receiver| receiver.try_recv().is_ok())
    })
}

/// Keep observing changes until the caller requests a stop.
pub fn watch_and_run_until(
    watch_dir: &Path,
    on_change: OnChange,
    filter: WatchFilterHandle,
    should_stop: impl Fn() -> bool,
) -> Result<(), String> {
    watch_and_run_until_with_extra_dirs(watch_dir, &[], on_change, filter, should_stop)
}

/// Keep observing changes in `watch_dir` plus any external directories (such
/// as sibling workspace dependencies contributing env contracts) until the
/// caller requests a stop.
pub fn watch_and_run_until_with_extra_dirs(
    watch_dir: &Path,
    extra_dirs: &[PathBuf],
    on_change: OnChange,
    filter: WatchFilterHandle,
    should_stop: impl Fn() -> bool,
) -> Result<(), String> {
    let watch_dir = std::fs::canonicalize(watch_dir).map_err(|error| error.to_string())?;
    let (notifications, receiver) = WatchNotifications::new(filter.clone());
    let notifications = notifications.below_recursive_root(watch_dir.clone());
    let state = notifications.state.clone();
    let mut watcher = file_watcher(move |event| notifications.submit(event))?;
    watcher
        .watch_with(
            &watch_dir,
            notify::WatchPathConfig::new(RecursiveMode::Recursive)
                .with_user_data(RECURSIVE_ROOT_WATCH),
        )
        .map_err(|error| format!("failed to watch directory: {error}"))?;
    // Watch extra dependency directories non-recursively so sibling `node_modules`,
    // build outputs, and unreadable subdirectories (e.g. Docker-owned data dirs)
    // neither exhaust inotify watches nor abort the watcher on Linux.
    let mut watched_extra: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    for extra in extra_dirs {
        let Ok(canon) = std::fs::canonicalize(extra) else {
            continue;
        };
        if canon.starts_with(&watch_dir) || !watched_extra.insert(canon.clone()) {
            continue;
        }
        if let Err(error) = watcher.watch(&canon, RecursiveMode::NonRecursive) {
            tracing::debug!(
                "file watcher skipped extra directory {}: {error}",
                canon.display()
            );
        }
    }
    run_watch_loop(
        receiver,
        on_change,
        state,
        cfg!(target_os = "macos").then_some(filter),
        should_stop,
    )
}

/// Watch a literal entrypoint and refresh its symlink targets before each run.
pub fn watch_file_and_run(
    file: &Path,
    on_change: OnChange,
    should_stop: impl Fn() -> bool,
) -> Result<(), String> {
    watch_file_and_run_inner(file, None, on_change, should_stop)
}

/// Watch a literal entrypoint plus the changing schema dependency closure.
pub fn watch_file_and_run_with_config(
    file: &Path,
    project_root: &Path,
    config_paths: Box<dyn FnMut() -> Vec<String> + Send>,
    on_change: OnChange,
    should_stop: impl Fn() -> bool,
) -> Result<(), String> {
    let root = std::fs::canonicalize(project_root).map_err(|error| error.to_string())?;
    watch_file_and_run_inner(file, Some((root, config_paths)), on_change, should_stop)
}

type FileConfigWatch = Option<(PathBuf, Box<dyn FnMut() -> Vec<String> + Send>)>;

fn file_config_dependencies(config: &mut FileConfigWatch) -> Vec<PathBuf> {
    match config {
        Some((root, paths)) => ["lpm.json".into(), "package.json".into()]
            .into_iter()
            .chain(paths())
            .map(|path: String| root.join(path))
            .collect(),
        None => Vec::new(),
    }
}

fn watch_file_and_run_inner(
    file: &Path,
    mut config: FileConfigWatch,
    mut on_change: OnChange,
    should_stop: impl Fn() -> bool,
) -> Result<(), String> {
    let file = normalize_file_path(file)?;
    let filter = WatchFilterHandle::new(WatchFilter::for_file(&file)?);
    let (notifications, receiver) = WatchNotifications::new(filter.clone());
    let state = notifications.state.clone();
    let errors = state.clone();
    let recovery_filter = filter.clone();
    let mut watcher = file_watcher(move |event| notifications.submit(event))?;
    let mut roots = HashMap::new();
    let dependencies = file_config_dependencies(&mut config);
    refresh_file_watch(
        &file,
        &mut watcher,
        &mut roots,
        &filter,
        &dependencies,
        config.as_ref().map(|(root, _)| root.as_path()),
    )?;
    run_watch_loop(
        receiver,
        Box::new(move || {
            let dependencies = file_config_dependencies(&mut config);
            if let Err(error) = refresh_file_watch(
                &file,
                &mut watcher,
                &mut roots,
                &filter,
                &dependencies,
                config.as_ref().map(|(root, _)| root.as_path()),
            ) {
                errors
                    .0
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .error = Some(error);
                return;
            }
            on_change();
        }),
        state,
        cfg!(target_os = "macos").then_some(recovery_filter),
        should_stop,
    )
}

/// Only creations, removals and modifications can start a run, so access events
/// are never requested: on inotify, a task reading its inputs would otherwise
/// queue an event for every file it opens and could overflow the queue, which
/// reports a rescan and reruns the task.
///
/// Recursive watches don't follow directory symlinks, as FSEvents and Windows
/// never do. inotify reports a directory reached by two paths under only one of
/// them, so following `node_modules/<package>` links to workspace packages hid
/// their edits behind an ignored `node_modules` path.
fn file_watcher(handler: impl notify::EventHandler) -> Result<RecommendedWatcher, String> {
    RecommendedWatcher::new(
        handler,
        notify::Config::default()
            .with_event_kinds(notify::EventKindMask::CORE)
            .with_follow_symlinks(false),
    )
    .map_err(|error| format!("failed to create file watcher: {error}"))
}

fn refresh_file_watch(
    file: &Path,
    watcher: &mut impl Watcher,
    roots: &mut HashMap<PathBuf, Option<(u64, u64)>>,
    filter: &WatchFilterHandle,
    dependencies: &[PathBuf],
    project_root: Option<&Path>,
) -> Result<(), String> {
    let mut next_filter = WatchFilter::for_normalized_file(file)?;
    next_filter
        .config_dependencies
        .extend(dependencies.iter().cloned());
    let mut next_roots = HashMap::new();
    for path in next_filter
        .literal_files
        .iter()
        .chain(&next_filter.config_dependencies)
    {
        let mut parent = path.parent();
        let mut external_ancestors = 0;
        while let Some(directory) = parent {
            if let Ok(metadata) = std::fs::symlink_metadata(directory)
                && metadata.is_dir()
            {
                next_roots.insert(
                    directory.to_path_buf(),
                    watched_directory_identity(directory, &metadata),
                );
                if project_root == Some(directory) {
                    break;
                }
                if project_root.is_none_or(|root| !directory.starts_with(root)) {
                    external_ancestors += 1;
                    if external_ancestors == 2 {
                        break;
                    }
                }
            }
            parent = directory.parent();
        }
    }
    // FSEvents caps the roots a process may watch, so obsolete roots go first:
    // a refresh then fits whenever the new set does.
    for root in roots.keys().filter(|root| !next_roots.contains_key(*root)) {
        retire_file_watch(watcher, root)?;
    }
    for (root, identity) in &next_roots {
        if identity.is_none() || roots.get(root) != Some(identity) {
            if roots.contains_key(root) {
                retire_file_watch(watcher, root)?;
            }
            watcher
                .watch(root, RecursiveMode::NonRecursive)
                .map_err(|error| error.to_string())?;
        }
    }
    filter.replace(next_filter);
    *roots = next_roots;
    Ok(())
}

fn retire_file_watch(watcher: &mut impl Watcher, root: &Path) -> Result<(), String> {
    match watcher.unwatch(root) {
        Ok(()) => Ok(()),
        Err(error) if matches!(error.kind, notify::ErrorKind::WatchNotFound) => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "The cross-platform interface supports unavailable directory identities."
)]
fn watched_directory_identity(_: &Path, metadata: &std::fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    Some((metadata.dev(), metadata.ino()))
}

#[cfg(windows)]
fn watched_directory_identity(path: &Path, _: &std::fs::Metadata) -> Option<(u64, u64)> {
    crate::hasher::path_object_identity(path)
}

#[cfg(not(any(unix, windows)))]
fn watched_directory_identity(_: &Path, _: &std::fs::Metadata) -> Option<(u64, u64)> {
    None
}

fn run_watch_loop(
    receiver: mpsc::Receiver<()>,
    mut on_change: OnChange,
    state: WatchState,
    recovery: Option<WatchFilterHandle>,
    should_stop: impl Fn() -> bool,
) -> Result<(), String> {
    let stopped = std::cell::Cell::new(false);
    let should_stop = || {
        let stop = stopped.get() || should_stop();
        stopped.set(stop);
        stop
    };
    state.start_initial_run()?;
    if should_stop() {
        return Ok(());
    }
    let mut recovery = recovery.map(reconcile::Recovery::new);
    if let Some(recovery) = &mut recovery {
        recovery.before_run(&should_stop);
    }
    if should_stop() {
        return Ok(());
    }
    on_change();
    loop {
        if should_stop() {
            return Ok(());
        }
        if let Some(recovery) = &mut recovery
            && recovery.poll(&should_stop)
        {
            state
                .0
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .last_relevant = Some(Instant::now());
        }
        // Clear only immediately before execution, preserving edits made while a task runs.
        if state.take_ready(Instant::now())? {
            if let Some(recovery) = &mut recovery {
                recovery.before_run(&should_stop);
            }
            if should_stop() {
                return Ok(());
            }
            on_change();
            continue;
        }
        match receiver.recv_timeout(Duration::from_millis(50)) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err("file watcher disconnected".into());
            }
        }
    }
}

fn is_relevant_event(kind: &EventKind) -> bool {
    matches!(
        kind,
        EventKind::Modify(_) | EventKind::Create(_) | EventKind::Remove(_)
    )
}

/// Match a path against input globs, relative to the project directory.
pub fn matches_input_globs(path: &Path, project_dir: &Path, globs: &[String]) -> bool {
    let relative = path.strip_prefix(project_dir).unwrap_or(path);
    globs.iter().any(|pattern| {
        Glob::new(pattern).is_ok_and(|glob| glob.compile_matcher().is_match(relative))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watching_a_packages_files_leaves_out_what_tools_record_beside_them() {
        let directory = tempfile::tempdir().unwrap();
        let filter = WatchFilter::new(directory.path(), &[], &[])
            .map(|filter| WatchFilter {
                all_inputs: false,
                ..filter.with_package_files()
            })
            .unwrap();

        for (file, watched) in [
            ("src/a.ts", true),
            (".env.production", true),
            ("tsconfig.tsbuildinfo", false),
            (".DS_Store", false),
        ] {
            assert_eq!(
                filter.matches_path(&filter.root.join(file)),
                watched,
                "{file}"
            );
        }
    }

    #[test]
    fn failed_definition_repair_paths_replace_obsolete_dependencies() {
        let directory = tempfile::tempdir().unwrap();
        let handle = WatchFilterHandle::new(
            WatchFilter::new(directory.path(), &[], &[])
                .unwrap()
                .with_config_files(),
        );
        for index in 0..128 {
            handle.replace_config_dependencies(&[format!("missing-{index}.json")]);
        }
        let filter = handle.0.read().unwrap();
        assert_eq!(filter.config_dependencies.len(), 1);
        assert!(
            filter
                .config_dependencies
                .contains(&filter.root.join("missing-127.json"))
        );
    }
    use std::path::PathBuf;

    #[derive(Default)]
    struct RecordedWatches(Vec<(PathBuf, bool)>, Vec<RecursiveMode>, HashSet<PathBuf>);
    impl Watcher for RecordedWatches {
        fn new<F: notify::EventHandler>(_: F, _: notify::Config) -> notify::Result<Self> {
            Ok(Self::default())
        }
        fn watch(&mut self, path: &Path, mode: RecursiveMode) -> notify::Result<()> {
            self.0.push((path.to_path_buf(), true));
            self.1.push(mode);
            Ok(())
        }
        fn unwatch(&mut self, path: &Path) -> notify::Result<()> {
            self.0.push((path.to_path_buf(), false));
            if self.2.contains(path) {
                return Err(notify::Error::new(notify::ErrorKind::WatchNotFound));
            }
            Ok(())
        }
        fn kind() -> notify::WatcherKind {
            notify::WatcherKind::NullWatcher
        }
    }

    #[test]
    fn file_config_watches_only_existing_dependency_ancestors_without_recursion() {
        let project = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(project.path()).unwrap();
        std::fs::write(root.join("entry.cjs"), "").unwrap();
        std::fs::create_dir(root.join("schemas")).unwrap();
        let file = root.join("entry.cjs");
        let filter = WatchFilterHandle::new(WatchFilter::for_file(&file).unwrap());
        let mut watcher = RecordedWatches::default();
        let mut roots = HashMap::new();
        refresh_file_watch(
            &file,
            &mut watcher,
            &mut roots,
            &filter,
            &[
                root.join("lpm.json"),
                root.join("schemas/missing/base.json"),
            ],
            Some(&root),
        )
        .unwrap();
        assert!(roots.contains_key(&root));
        assert!(roots.contains_key(&root.join("schemas")));
        assert!(!roots.contains_key(&root.join("schemas/missing")));
        assert!(
            watcher
                .1
                .iter()
                .all(|mode| *mode == RecursiveMode::NonRecursive)
        );
    }

    /// Refuses a watch that would exceed `limit` active roots, as FSEvents does
    /// past its root budget.
    struct LimitedWatches {
        active: HashSet<PathBuf>,
        limit: usize,
    }

    impl Watcher for LimitedWatches {
        fn new<F: notify::EventHandler>(_: F, _: notify::Config) -> notify::Result<Self> {
            unreachable!("constructed directly")
        }
        fn watch(&mut self, path: &Path, _: RecursiveMode) -> notify::Result<()> {
            if !self.active.contains(path) && self.active.len() == self.limit {
                return Err(notify::Error::new(notify::ErrorKind::MaxFilesWatch));
            }
            self.active.insert(path.to_path_buf());
            Ok(())
        }
        fn unwatch(&mut self, path: &Path) -> notify::Result<()> {
            if self.active.remove(path) {
                Ok(())
            } else {
                Err(notify::Error::new(notify::ErrorKind::WatchNotFound))
            }
        }
        fn kind() -> notify::WatcherKind {
            notify::WatcherKind::NullWatcher
        }
    }

    #[test]
    fn file_watch_retires_obsolete_roots_before_adding_replacements() {
        let project = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(project.path()).unwrap();
        let file = root.join("entry.cjs");
        std::fs::write(&file, "").unwrap();
        for directory in ["a", "b", "c", "d"] {
            std::fs::create_dir(root.join(directory)).unwrap();
        }
        let filter = WatchFilterHandle::new(WatchFilter::for_file(&file).unwrap());
        let mut watcher = LimitedWatches {
            active: HashSet::new(),
            limit: 3,
        };
        let mut roots = HashMap::new();
        refresh_file_watch(
            &file,
            &mut watcher,
            &mut roots,
            &filter,
            &[root.join("a/schema.json"), root.join("b/schema.json")],
            Some(&root),
        )
        .unwrap();
        refresh_file_watch(
            &file,
            &mut watcher,
            &mut roots,
            &filter,
            &[root.join("c/schema.json"), root.join("d/schema.json")],
            Some(&root),
        )
        .unwrap();
        assert_eq!(
            watcher.active,
            HashSet::from([root.clone(), root.join("c"), root.join("d")])
        );
    }

    #[test]
    fn file_watch_rearms_a_replaced_dependency_directory() {
        let project = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(project.path()).unwrap();
        std::fs::write(root.join("entry.cjs"), "").unwrap();
        std::fs::create_dir(root.join("schemas")).unwrap();
        let file = root.join("entry.cjs");
        let filter = WatchFilterHandle::new(WatchFilter::for_file(&file).unwrap());
        let mut watcher = RecordedWatches::default();
        let mut roots = HashMap::new();
        let dependencies = [root.join("schemas/base.json")];
        refresh_file_watch(
            &file,
            &mut watcher,
            &mut roots,
            &filter,
            &dependencies,
            Some(&root),
        )
        .unwrap();
        std::fs::rename(root.join("schemas"), root.join("retained")).unwrap();
        std::fs::create_dir(root.join("schemas")).unwrap();
        refresh_file_watch(
            &file,
            &mut watcher,
            &mut roots,
            &filter,
            &dependencies,
            Some(&root),
        )
        .unwrap();
        assert_eq!(
            watcher
                .0
                .iter()
                .filter(|(path, added)| *added && path == &root.join("schemas"))
                .count(),
            2
        );
    }

    #[test]
    fn file_watch_retires_deleted_dependencies_and_rearms_recreated_directories() {
        let project = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(project.path()).unwrap();
        let file = root.join("entry.cjs");
        let directory = root.join("schemas");
        std::fs::write(&file, "").unwrap();
        std::fs::create_dir(&directory).unwrap();
        let filter = WatchFilterHandle::new(WatchFilter::for_file(&file).unwrap());
        let mut watcher = RecordedWatches::default();
        let mut roots = HashMap::new();
        let dependencies = [directory.join("base.json")];
        refresh_file_watch(
            &file,
            &mut watcher,
            &mut roots,
            &filter,
            &dependencies,
            Some(&root),
        )
        .unwrap();
        std::fs::remove_dir(&directory).unwrap();
        watcher.2.insert(directory.clone());
        refresh_file_watch(
            &file,
            &mut watcher,
            &mut roots,
            &filter,
            &dependencies,
            Some(&root),
        )
        .unwrap();
        assert!(!roots.contains_key(&directory));
        assert!(roots.contains_key(&root));
        std::fs::create_dir(&directory).unwrap();
        refresh_file_watch(
            &file,
            &mut watcher,
            &mut roots,
            &filter,
            &dependencies,
            Some(&root),
        )
        .unwrap();
        assert_eq!(
            watcher
                .0
                .iter()
                .filter(|(path, added)| *added && path == &directory)
                .count(),
            2
        );
    }

    #[test]
    fn file_watch_recovers_after_its_entrypoint_parent_is_temporarily_missing() {
        let project = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(project.path()).unwrap();
        let directory = root.join("src");
        let file = directory.join("entry.cjs");
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(&file, "").unwrap();
        let filter = WatchFilterHandle::new(WatchFilter::for_file(&file).unwrap());
        let mut watcher = RecordedWatches::default();
        let mut roots = HashMap::new();
        refresh_file_watch(&file, &mut watcher, &mut roots, &filter, &[], Some(&root)).unwrap();
        std::fs::rename(&directory, root.join("old-src")).unwrap();
        refresh_file_watch(&file, &mut watcher, &mut roots, &filter, &[], Some(&root)).unwrap();
        assert!(roots.contains_key(&root));
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(&file, "").unwrap();
        refresh_file_watch(&file, &mut watcher, &mut roots, &filter, &[], Some(&root)).unwrap();
        assert_eq!(
            watcher
                .0
                .iter()
                .filter(|(path, added)| *added && path == &directory)
                .count(),
            2
        );
        assert!(filter.0.read().unwrap().matches_path(&file));
    }

    #[test]
    fn literal_entrypoint_ancestor_events_trigger_reload_without_matching_siblings() {
        let project = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(project.path()).unwrap();
        std::fs::create_dir(root.join("src")).unwrap();
        let file = root.join("src/entry.cjs");
        std::fs::write(&file, "").unwrap();
        let filter = WatchFilter::for_file(&file).unwrap();
        assert!(filter.matches_path(&root.join("src")));
        assert!(!filter.matches_path(&root.join("src/sibling.cjs")));
    }

    #[cfg(unix)]
    #[test]
    fn file_watch_retains_missing_external_symlink_targets_and_their_repair_ancestors() {
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(project.path()).unwrap();
        let external = std::fs::canonicalize(outside.path()).unwrap();
        let target = external.join("missing/entry.cjs");
        let file = root.join("entry.cjs");
        std::os::unix::fs::symlink(&target, &file).unwrap();
        let filter = WatchFilterHandle::new(WatchFilter::for_file(&file).unwrap());
        let mut watcher = RecordedWatches::default();
        let mut roots = HashMap::new();
        refresh_file_watch(&file, &mut watcher, &mut roots, &filter, &[], Some(&root)).unwrap();
        assert!(filter.0.read().unwrap().matches_path(&target));
        assert!(roots.contains_key(&external));
        std::fs::create_dir(external.join("missing")).unwrap();
        std::fs::write(&target, "").unwrap();
        refresh_file_watch(&file, &mut watcher, &mut roots, &filter, &[], Some(&root)).unwrap();
        assert!(roots.contains_key(&external.join("missing")));
        assert!(roots.contains_key(&external));
        assert!(
            watcher
                .1
                .iter()
                .all(|mode| *mode == RecursiveMode::NonRecursive)
        );
    }

    #[cfg(unix)]
    #[test]
    fn literal_symlink_refresh_retains_shared_parent_watches() {
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(project.path()).unwrap();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(root.join("first.cjs"), "").unwrap();
        std::fs::write(outside.path().join("second.cjs"), "").unwrap();
        let entry = root.join("src/entry.cjs");
        std::os::unix::fs::symlink(root.join("first.cjs"), &entry).unwrap();
        let filter = WatchFilterHandle::new(WatchFilter::for_file(&entry).unwrap());
        let mut watcher = RecordedWatches::default();
        let mut roots = HashMap::new();
        refresh_file_watch(&entry, &mut watcher, &mut roots, &filter, &[], Some(&root)).unwrap();
        std::fs::remove_file(&entry).unwrap();
        std::os::unix::fs::symlink(outside.path().join("second.cjs"), &entry).unwrap();
        refresh_file_watch(&entry, &mut watcher, &mut roots, &filter, &[], Some(&root)).unwrap();
        assert!(
            watcher
                .0
                .iter()
                .filter(|(path, added)| path == &root && *added)
                .count()
                == 1,
            "{:?}",
            watcher.0
        );
        assert!(watcher.0.iter().any(|(_, added)| *added));
    }

    #[test]
    fn mandatory_dependency_ancestors_trigger_reloads_outside_inputs_and_outputs() {
        let root = Path::new("/project");
        let filter = WatchFilter::new(root, &["src/**".into()], &["config/**".into()])
            .unwrap()
            .with_config_dependencies(&["config/nested/schema[base].json".into()]);
        for kind in [
            EventKind::Remove(notify::event::RemoveKind::Folder),
            EventKind::Create(notify::event::CreateKind::Folder),
            EventKind::Modify(notify::event::ModifyKind::Name(
                notify::event::RenameMode::Any,
            )),
        ] {
            assert!(
                filter.matches(&notify::Event::new(kind).add_path(root.join("config"))),
                "{kind:?}"
            );
        }
        assert!(
            !filter.matches(
                &notify::Event::new(EventKind::Modify(notify::event::ModifyKind::Any))
                    .add_path(root.join("config/unrelated.txt"))
            )
        );
    }

    fn matches_watch_event(event: &notify::Event, root: &Path, inputs: &[String]) -> bool {
        WatchFilter::new(root, inputs, &[]).unwrap().matches(event)
    }

    #[test]
    fn file_outputs_do_not_exclude_parent_directory_changes() {
        let filter =
            WatchFilter::new(Path::new("/project"), &[], &["**/generated.txt".into()]).unwrap();
        let event = notify::Event::new(EventKind::Create(notify::event::CreateKind::Folder))
            .add_path(Path::new("/project/src/new").to_path_buf());
        assert!(filter.matches(&event));
    }

    #[test]
    fn replaced_watch_rules_exclude_old_inputs_and_new_outputs() {
        let root = Path::new("/project");
        let filter = WatchFilterHandle::new(
            WatchFilter::new(root, &["old/**".into()], &[])
                .unwrap()
                .with_config_files(),
        );
        let (notifications, receiver) = WatchNotifications::new(filter.clone());
        filter.replace(
            WatchFilter::new(root, &["new/**".into()], &["new/generated/**".into()])
                .unwrap()
                .with_config_files(),
        );
        for path in ["old/input.txt", "new/generated", "new/generated/output.txt"] {
            notifications.submit(Ok(notify::Event::new(EventKind::Modify(
                notify::event::ModifyKind::Any,
            ))
            .add_path(root.join(path))));
        }
        assert!(receiver.try_recv().is_err());
        for path in ["new/input.txt", "lpm.json", "package.json"] {
            notifications.submit(Ok(notify::Event::new(EventKind::Modify(
                notify::event::ModifyKind::Any,
            ))
            .add_path(root.join(path))));
            assert!(receiver.try_recv().is_ok(), "{path}");
        }
    }

    #[test]
    fn literal_watch_rules_exclude_siblings_but_accept_rescans() {
        let directory = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(directory.path()).unwrap();
        std::fs::create_dir(root.join("scripts")).unwrap();
        for entry in [
            "scripts/../entry.js",
            "scripts/[entry].js",
            "scripts/unclosed[.js",
        ] {
            let filter = WatchFilter::for_file(&root.join(entry)).unwrap();
            let event = |path| {
                notify::Event::new(EventKind::Modify(notify::event::ModifyKind::Any)).add_path(path)
            };
            assert!(
                !filter.matches(&event(root.join("scripts/e.js"))),
                "{entry}"
            );
            assert!(
                filter.matches(&event(normalize_file_path(&root.join(entry)).unwrap())),
                "{entry}"
            );
            assert!(filter.matches(
                &notify::Event::new(EventKind::Other).set_flag(notify::event::Flag::Rescan)
            ));
        }
    }

    #[test]
    fn subtree_output_roots_are_excluded_for_untyped_and_rename_events() {
        let filter =
            WatchFilter::new(Path::new("/project"), &[], &["artifacts/*/**".into()]).unwrap();
        for kind in [
            EventKind::Create(notify::event::CreateKind::Any),
            EventKind::Remove(notify::event::RemoveKind::Any),
            EventKind::Modify(notify::event::ModifyKind::Name(
                notify::event::RenameMode::Any,
            )),
        ] {
            let event = notify::Event::new(kind)
                .add_path(Path::new("/project/artifacts/job-1").to_path_buf());
            assert!(!filter.matches(&event), "{kind:?}");
        }
        let parent = notify::Event::new(EventKind::Create(notify::event::CreateKind::Folder))
            .add_path(Path::new("/project/artifacts").to_path_buf());
        assert!(filter.matches(&parent));
    }

    #[test]
    fn rescan_notifications_trigger_a_bounded_rebuild_without_paths() {
        let filter = WatchFilterHandle::new(
            WatchFilter::new(Path::new("/project"), &["src/**".into()], &[]).unwrap(),
        );
        let (notifications, receiver) = WatchNotifications::new(filter);
        for _ in 0..10_000 {
            notifications.submit(Ok(
                notify::Event::new(EventKind::Other).set_flag(notify::event::Flag::Rescan)
            ));
        }
        assert_eq!(receiver.try_iter().count(), 1);
        assert!(
            notifications
                .state
                .take_ready(Instant::now() + Duration::from_secs(1))
                .unwrap()
        );
        assert!(
            !notifications
                .state
                .take_ready(Instant::now() + Duration::from_secs(1))
                .unwrap()
        );
    }

    #[test]
    fn single_star_inputs_do_not_match_nested_directories() {
        let filter = WatchFilter::new(Path::new("/project"), &["src/*.ts".into()], &[]).unwrap();
        for (path, expected) in [("src/main.ts", true), ("src/nested/main.ts", false)] {
            let event = notify::Event::new(EventKind::Modify(notify::event::ModifyKind::Any))
                .add_path(Path::new("/project").join(path));
            assert_eq!(filter.matches(&event), expected, "{path}");
        }
    }

    #[test]
    fn watch_globs_match_task_cache_path_syntax() {
        for (pattern, path, expected) in [
            ("./src/*.ts", "src/main.ts", true),
            ("generated/{a,b}/**", "generated/a/file.txt", false),
            ("generated/{a,b}/**", "generated/{a,b}/file.txt", true),
            ("src/[[]name].ts", "src/[name].ts", true),
            ("app/./[id]/**", "app/[id]/page.tsx", true),
            ("app/[post-id]/**", "app/[post-id]/page.tsx", true),
            ("app/[blog-id]/**", "app/[blog-id]/page.tsx", true),
            ("app/[blog-slug]/**", "app/[blog-slug]/page.tsx", true),
            ("app/[blog-post-id]/**", "app/[blog-post-id]/page.tsx", true),
            ("app/[user-view]/**", "app/[user-view]/page.tsx", true),
            ("app/[doc-id]/**", "app/[doc-id]/page.tsx", true),
            ("app/[id=int]/**", "app/[id=int]/page.tsx", true),
            ("app/[blog-id=int]/**", "app/[blog-id=int]/page.tsx", true),
            ("app/[[opt]]/**", "app/[[opt]]/page.tsx", true),
            ("app/[z-a]/**", "app/[z-a]/page.tsx", true),
            ("src/[ab].js", "src/a.js", true),
            ("src/[ab]/**", "src/a/foo.ts", true),
            ("src/[a-z0-9]/**", "src/a/foo.ts", true),
            ("src/[a-z0-9]/**", "src/7/foo.ts", true),
            ("src/[0-9a-f]/**", "src/f/foo.ts", true),
            ("src/[a-zA-Z]/**", "src/Z/foo.ts", true),
        ] {
            let filter = WatchFilter::new(Path::new("/project"), &[pattern.into()], &[]).unwrap();
            let event = notify::Event::new(EventKind::Modify(notify::event::ModifyKind::Any))
                .add_path(Path::new("/project").join(path));
            assert_eq!(filter.matches(&event), expected, "{pattern}: {path}");
        }

        let absent_out_filter =
            WatchFilter::new(Path::new("/project"), &[], &["app/[id]/**".into()]).unwrap();
        let source_event = notify::Event::new(EventKind::Modify(notify::event::ModifyKind::Any))
            .add_path(Path::new("/project").join("app/i/source.ts"));
        assert!(
            absent_out_filter.matches(&source_event),
            "absent route-style output app/[id]/** must not suppress watch reruns on app/i/source.ts"
        );
        let route_output_event =
            notify::Event::new(EventKind::Modify(notify::event::ModifyKind::Any))
                .add_path(Path::new("/project").join("app/[id]/page.js"));
        assert!(
            !absent_out_filter.matches(&route_output_event),
            "route-style output app/[id]/** must still exclude literal app/[id]/page.js"
        );

        let char_class_out_filter = WatchFilter::new(
            Path::new("/project"),
            &[],
            &["src/gen/[ab].ts".into(), "dist/[ab].js".into()],
        )
        .unwrap();
        for excluded in ["src/gen/a.ts", "dist/a.js"] {
            let ev = notify::Event::new(EventKind::Modify(notify::event::ModifyKind::Any))
                .add_path(Path::new("/project").join(excluded));
            assert!(
                !char_class_out_filter.matches(&ev),
                "WatchFilter must exclude character-class output {excluded}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn native_windows_paths_preserve_inputs_and_exclude_output_roots() {
        let root = Path::new(r"C:\project");
        let filter = WatchFilter::new(root, &[r"src\*.ts".into()], &[r"dist\**".into()]).unwrap();
        for (path, expected) in [
            (r"C:\project\src\main.ts", true),
            (r"C:\project\src\deep\main.ts", false),
            (r"C:\project\dist", false),
            (r"C:\project\node_modules", false),
        ] {
            let event = notify::Event::new(EventKind::Create(notify::event::CreateKind::Any))
                .add_path(PathBuf::from(path));
            assert_eq!(filter.matches(&event), expected, "{path}");
        }
    }

    #[test]
    fn notification_errors_are_bounded_and_preserve_valid_utf8() {
        let filter =
            WatchFilterHandle::new(WatchFilter::new(Path::new("/project"), &[], &[]).unwrap());
        let (notifications, receiver) = WatchNotifications::new(filter);
        for _ in 0..100 {
            notifications.submit(Err(notify::Error::generic(&"é".repeat(10_000))));
        }
        assert_eq!(receiver.try_iter().count(), 1);
        let error = notifications.state.take_ready(Instant::now()).unwrap_err();
        assert!(error.len() <= 4096);
        assert!(!error.is_empty());
    }

    #[test]
    fn character_class_carets_remain_literal_like_task_cache_globs() {
        for (pattern, path, expected) in [
            ("src/[^a].ts", "src/a.ts", true),
            ("src/[^a].ts", "src/b.ts", false),
            ("src/[^].ts", "src/^.ts", true),
            ("src/[!^].ts", "src/a.ts", true),
        ] {
            let filter = WatchFilter::new(Path::new("/project"), &[pattern.into()], &[]).unwrap();
            let event = notify::Event::new(EventKind::Modify(notify::event::ModifyKind::Any))
                .add_path(Path::new("/project").join(path));
            assert_eq!(filter.matches(&event), expected, "{pattern}: {path}");
        }
    }

    #[test]
    fn repeated_recursive_output_globs_exclude_the_same_root() {
        let filter = WatchFilter::new(Path::new("/project"), &[], &["dist/**/**".into()]).unwrap();
        let event = notify::Event::new(EventKind::Remove(notify::event::RemoveKind::Any))
            .add_path(Path::new("/project/dist").to_path_buf());
        assert!(!filter.matches(&event));
    }

    #[test]
    fn metadata_changes_still_trigger_tasks() {
        let filter = WatchFilter::new(Path::new("/project"), &[], &[]).unwrap();
        let event = notify::Event::new(EventKind::Modify(notify::event::ModifyKind::Metadata(
            notify::event::MetadataKind::Permissions,
        )))
        .add_path(Path::new("/project/src/script.sh").to_path_buf());
        assert!(filter.matches(&event));
    }

    #[test]
    fn mixed_paths_must_have_one_nonignored_matching_path() {
        let event = notify::Event::new(EventKind::Modify(notify::event::ModifyKind::Any))
            .add_path(PathBuf::from("/project/node_modules/tool/index.ts"))
            .add_path(PathBuf::from("/project/docs/readme.txt"));
        assert!(!matches_watch_event(
            &event,
            Path::new("/project"),
            &["**/*.ts".into()]
        ));
    }

    #[test]
    fn ignored_directory_roots_do_not_trigger_watch() {
        for name in [".git", "node_modules", ".lpm"] {
            let event = notify::Event::new(EventKind::Create(notify::event::CreateKind::Folder))
                .add_path(Path::new("/project").join(name));
            assert!(
                !matches_watch_event(&event, Path::new("/project"), &[]),
                "{name}"
            );
        }
    }

    #[test]
    fn missed_native_notifications_still_run_changed_inputs() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("input.txt");
        std::fs::write(&input, "initial").unwrap();
        let filter = WatchFilterHandle::new(
            WatchFilter::new(directory.path(), &["input.txt".into()], &[]).unwrap(),
        );
        let (notifications, receiver) = WatchNotifications::new(filter.clone());
        let state = notifications.state.clone();
        let (shutdown_tx, shutdown_rx) = mpsc::channel();
        let (ran_tx, ran_rx) = mpsc::channel();
        let watched_input = input.clone();
        let watcher = std::thread::spawn(move || {
            run_watch_loop(
                receiver,
                Box::new(move || {
                    ran_tx
                        .send(std::fs::read_to_string(&watched_input).unwrap())
                        .unwrap();
                }),
                state,
                Some(filter),
                || shutdown_rx.try_recv().is_ok(),
            )
        });
        assert_eq!(
            ran_rx.recv_timeout(Duration::from_secs(3)).unwrap(),
            "initial"
        );
        std::fs::write(&input, "changed input").unwrap();
        let changed = ran_rx.recv_timeout(Duration::from_secs(3));
        let _ = shutdown_tx.send(());
        watcher.join().unwrap().unwrap();
        drop(notifications);
        assert_eq!(
            changed.as_deref(),
            Ok("changed input"),
            "an edit with no native callback was lost"
        );
    }

    #[test]
    fn startup_changes_are_retained_for_a_followup_cycle() {
        let filter =
            WatchFilterHandle::new(WatchFilter::new(Path::new("/project"), &[], &[]).unwrap());
        let (notifications, receiver) = WatchNotifications::new(filter);
        notifications.submit(Ok(notify::Event::new(EventKind::Modify(
            notify::event::ModifyKind::Any,
        ))
        .add_path(Path::new("/project/lpm.json").to_path_buf())));
        let (shutdown_tx, shutdown_rx) = mpsc::channel();
        let (ran_tx, ran_rx) = mpsc::channel();
        let watcher = std::thread::spawn(move || {
            run_watch_loop(
                receiver,
                Box::new(move || {
                    let _ = ran_tx.send(());
                }),
                notifications.state,
                None,
                || shutdown_rx.try_recv().is_ok(),
            )
        });
        ran_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let second = ran_rx.recv_timeout(Duration::from_millis(700));
        let _ = shutdown_tx.send(());
        watcher.join().unwrap().unwrap();
        assert!(
            second.is_ok(),
            "startup change was lost before the initial callback"
        );
    }

    #[test]
    fn watcher_errors_reach_the_waiting_loop() {
        let filter =
            WatchFilterHandle::new(WatchFilter::new(Path::new("/project"), &[], &[]).unwrap());
        let (notifications, _) = WatchNotifications::new(filter);
        notifications.submit(Err(notify::Error::generic("fixture watcher failed")));
        assert!(
            notifications
                .state
                .take_ready(Instant::now())
                .unwrap_err()
                .contains("fixture watcher failed")
        );
    }

    /// Restores a directory's permissions so the temporary tree can be removed.
    #[cfg(target_os = "linux")]
    struct Unreadable(PathBuf);

    #[cfg(target_os = "linux")]
    impl Unreadable {
        /// `None` when permissions don't apply to this process, as for root.
        fn new(directory: PathBuf) -> Option<Self> {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o000)).unwrap();
            Self(directory).denied()
        }

        /// Creates the directory unreadable in one step, so a watcher never
        /// sees it readable.
        fn create(directory: PathBuf) -> Option<Self> {
            use std::os::unix::fs::DirBuilderExt as _;
            std::fs::DirBuilder::new()
                .mode(0o000)
                .create(&directory)
                .unwrap();
            Self(directory).denied()
        }

        fn denied(self) -> Option<Self> {
            std::fs::read_dir(&self.0).is_err().then_some(self)
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for Unreadable {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        }
    }

    /// Watches `root` for all inputs and expects the initial run, then a rerun
    /// after each step.
    #[cfg(target_os = "linux")]
    fn assert_each_step_reruns(root: &Path, steps: Vec<Box<dyn FnOnce() + '_>>) {
        let (ran_tx, ran_rx) = mpsc::channel();
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let watch_root = root.to_path_buf();
        let filter = WatchFilterHandle::new(WatchFilter::new(root, &[], &[]).unwrap());
        let watcher = std::thread::spawn(move || {
            watch_and_run_until(
                &watch_root,
                Box::new(move || {
                    let _ = ran_tx.send(());
                }),
                filter,
                move || stop_rx.try_recv().is_ok(),
            )
        });
        let mut runs = Vec::with_capacity(steps.len() + 1);
        runs.push(ran_rx.recv_timeout(Duration::from_secs(5)));
        for step in steps {
            if runs.last().is_some_and(Result::is_err) {
                break;
            }
            step();
            runs.push(ran_rx.recv_timeout(Duration::from_secs(5)));
        }
        let _ = stop_tx.send(());
        assert_eq!(watcher.join().unwrap(), Ok(()));
        assert!(
            runs.iter().all(Result::is_ok),
            "the watch stopped rerunning: {runs:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recursive_watch_reruns_for_workspace_packages_linked_from_node_modules() {
        let project = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(project.path()).unwrap();
        for package in ["a", "b"] {
            std::fs::create_dir_all(root.join("packages").join(package).join("node_modules"))
                .unwrap();
        }
        std::os::unix::fs::symlink("../../b", root.join("packages/a/node_modules/b")).unwrap();
        std::os::unix::fs::symlink("../../a", root.join("packages/b/node_modules/a")).unwrap();
        assert_each_step_reruns(
            &root,
            vec![
                Box::new(|| std::fs::write(root.join("packages/a/index.js"), "").unwrap()),
                Box::new(|| std::fs::write(root.join("packages/b/index.js"), "").unwrap()),
            ],
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recursive_watch_keeps_running_past_an_unreadable_input_directory() {
        let project = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(project.path()).unwrap();
        std::fs::create_dir_all(root.join("src/locked")).unwrap();
        let input = root.join("src/input.txt");
        std::fs::write(&input, "initial").unwrap();
        let Some(_locked) = Unreadable::new(root.join("src/locked")) else {
            return;
        };
        assert_each_step_reruns(
            &root,
            vec![Box::new(|| std::fs::write(&input, "changed").unwrap())],
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recursive_watch_keeps_running_after_an_unreadable_directory_appears() {
        let project = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(project.path()).unwrap();
        std::fs::create_dir(root.join("src")).unwrap();
        let input = root.join("src/input.txt");
        std::fs::write(&input, "initial").unwrap();
        let probe = tempfile::tempdir().unwrap();
        if Unreadable::create(probe.path().join("probe")).is_none() {
            return;
        }
        let mut _locked = None;
        assert_each_step_reruns(
            &root,
            vec![
                Box::new(|| {
                    _locked = Some(
                        Unreadable::create(root.join("src/locked"))
                            .expect("a mode-000 directory is unreadable"),
                    );
                }),
                Box::new(|| std::fs::write(&input, "changed").unwrap()),
            ],
        );
    }

    /// inotify stats each new directory before it watches it. When the
    /// directory's parent turns unreadable first, notify reports the failure
    /// without a path.
    #[cfg(target_os = "linux")]
    #[test]
    fn recursive_watch_keeps_running_when_new_directories_race_a_permission_change() {
        let project = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(project.path()).unwrap();
        std::fs::create_dir(root.join("node_modules")).unwrap();
        let input = root.join("input.txt");
        std::fs::write(&input, "initial").unwrap();
        let probe = tempfile::tempdir().unwrap();
        if Unreadable::create(probe.path().join("probe")).is_none() {
            return;
        }
        let mut locked = Vec::with_capacity(64);
        assert_each_step_reruns(
            &root,
            vec![Box::new(|| {
                for attempt in 0..64 {
                    let parent = root.join(format!("node_modules/race-{attempt}"));
                    std::fs::create_dir(&parent).unwrap();
                    std::thread::sleep(Duration::from_millis(5));
                    std::fs::create_dir(parent.join("child")).unwrap();
                    locked.push(Unreadable::new(parent).expect("permissions apply"));
                }
                std::thread::sleep(Duration::from_millis(100));
                std::fs::write(&input, "changed").unwrap();
            })],
        );
    }

    #[test]
    fn directory_failures_below_a_recursive_root_keep_the_watch_running() {
        let root = PathBuf::from("/project");
        let filter = WatchFilterHandle::new(WatchFilter::new(&root, &[], &[]).unwrap());
        let (notifications, receiver) = WatchNotifications::new(filter);
        let notifications = notifications.below_recursive_root(root.clone());
        for directory in ["src/locked", "node_modules/.cache/locked"] {
            notifications.submit(Err(notify::Error::io(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            ))
            .add_path(root.join(directory))));
        }
        notifications.submit(Err(notify::Error::io(std::io::Error::from(
            std::io::ErrorKind::NotADirectory,
        ))
        .set_user_data(RECURSIVE_ROOT_WATCH)));
        assert!(receiver.try_recv().is_err());
        assert_eq!(
            notifications
                .state
                .take_ready(Instant::now() + Duration::from_secs(1)),
            Ok(false)
        );
    }

    #[test]
    fn watch_limits_and_root_failures_still_end_a_recursive_watch() {
        let root = PathBuf::from("/project");
        let denied =
            || notify::Error::io(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        for error in [
            notify::Error::new(notify::ErrorKind::MaxFilesWatch).add_path(root.join("src/deep")),
            denied().add_path(root.clone()),
            denied().add_path(PathBuf::from("/elsewhere/src")),
            denied()
                .add_path(root.join("src/locked"))
                .add_path(PathBuf::from("/elsewhere/src")),
            notify::Error::generic("inotify read failed"),
            denied(),
            notify::Error::generic("inotify read failed").set_user_data(RECURSIVE_ROOT_WATCH),
            notify::Error::new(notify::ErrorKind::MaxFilesWatch)
                .set_user_data(RECURSIVE_ROOT_WATCH),
        ] {
            let description = error.to_string();
            let filter = WatchFilterHandle::new(WatchFilter::new(&root, &[], &[]).unwrap());
            let (notifications, receiver) = WatchNotifications::new(filter);
            let notifications = notifications.below_recursive_root(root.clone());
            notifications.submit(Err(error));
            assert!(receiver.try_recv().is_ok(), "{description}");
            assert!(
                notifications.state.take_ready(Instant::now()).is_err(),
                "{description}"
            );
        }
    }

    #[test]
    fn non_recursive_watch_failures_end_the_watch() {
        let filter =
            WatchFilterHandle::new(WatchFilter::new(Path::new("/project"), &[], &[]).unwrap());
        let (notifications, _) = WatchNotifications::new(filter);
        notifications.submit(Err(notify::Error::io(std::io::Error::from(
            std::io::ErrorKind::PermissionDenied,
        ))
        .add_path(PathBuf::from("/project/src"))));
        assert!(notifications.state.take_ready(Instant::now()).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reading_watched_files_queues_no_access_events() {
        let directory = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(directory.path()).unwrap();
        let input = root.join("input.txt");
        std::fs::write(&input, "input").unwrap();
        let (events_tx, events_rx) = mpsc::channel();
        let mut watcher = file_watcher(move |event: notify::Result<notify::Event>| {
            let _ = events_tx.send(event.map(|event| event.kind));
        })
        .unwrap();
        watcher.watch(&root, RecursiveMode::Recursive).unwrap();
        for _ in 0..16 {
            std::fs::read(&input).unwrap();
        }
        std::fs::write(root.join("sentinel"), "").unwrap();
        let mut before_sentinel = Vec::new();
        loop {
            let kind = events_rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .unwrap();
            if matches!(kind, EventKind::Create(_)) {
                break;
            }
            before_sentinel.push(kind);
        }
        assert!(before_sentinel.is_empty(), "{before_sentinel:?}");
    }

    #[test]
    fn ignored_event_traffic_cannot_starve_a_pending_rebuild() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let filter =
            WatchFilterHandle::new(WatchFilter::new(Path::new("/project"), &[], &[]).unwrap());
        let (notifications, rx) = WatchNotifications::new(filter);
        let state = notifications.state.clone();
        let (shutdown_tx, shutdown_rx) = mpsc::channel();
        let (ran_tx, ran_rx) = mpsc::channel();
        let watcher = std::thread::spawn(move || {
            run_watch_loop(
                rx,
                Box::new(move || {
                    let _ = ran_tx.send(());
                }),
                state,
                None,
                || shutdown_rx.try_recv().is_ok(),
            )
        });
        ran_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        notifications.submit(Ok(notify::Event::new(EventKind::Modify(
            notify::event::ModifyKind::Any,
        ))
        .add_path(PathBuf::from("/project/src/file.ts"))));
        let stop = Arc::new(AtomicBool::new(false));
        let producer_stop = Arc::clone(&stop);
        let producer = std::thread::spawn(move || {
            while !producer_stop.load(Ordering::Relaxed) {
                notifications.submit(Ok(notify::Event::new(EventKind::Create(
                    notify::event::CreateKind::File,
                ))
                .add_path(PathBuf::from("/project/.lpm/log"))));
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let result = ran_rx.recv_timeout(Duration::from_millis(700));
        stop.store(true, Ordering::Relaxed);
        let _ = shutdown_tx.send(());
        producer.join().unwrap();
        let _ = watcher.join().unwrap();
        assert!(
            result.is_ok(),
            "ignored events prevented the pending rebuild"
        );
    }

    #[test]
    fn relevant_event_filtering() {
        assert!(is_relevant_event(&EventKind::Modify(
            notify::event::ModifyKind::Data(notify::event::DataChange::Content)
        )));
        assert!(is_relevant_event(&EventKind::Create(
            notify::event::CreateKind::File
        )));
        assert!(is_relevant_event(&EventKind::Remove(
            notify::event::RemoveKind::File
        )));
        assert!(!is_relevant_event(&EventKind::Access(
            notify::event::AccessKind::Read
        )));
    }

    #[test]
    fn glob_matching() {
        let project = PathBuf::from("/project");

        assert!(matches_input_globs(
            &PathBuf::from("/project/src/index.js"),
            &project,
            &["src/**".into()]
        ));

        assert!(!matches_input_globs(
            &PathBuf::from("/project/dist/output.js"),
            &project,
            &["src/**".into()]
        ));

        assert!(matches_input_globs(
            &PathBuf::from("/project/package.json"),
            &project,
            &["package.json".into()]
        ));
    }

    #[test]
    fn glob_matching_node_modules_excluded() {
        let project = PathBuf::from("/project");

        // node_modules shouldn't match src/**
        assert!(!matches_input_globs(
            &PathBuf::from("/project/node_modules/react/index.js"),
            &project,
            &["src/**".into()]
        ));
    }

    // -- watch filters by input globs --

    #[test]
    fn glob_matching_filters_non_matching_files() {
        let project = PathBuf::from("/project");

        // src/main.rs matches "src/**"
        assert!(matches_input_globs(
            &PathBuf::from("/project/src/main.rs"),
            &project,
            &["src/**".into()]
        ));

        // README.md does NOT match "src/**"
        assert!(!matches_input_globs(
            &PathBuf::from("/project/README.md"),
            &project,
            &["src/**".into()]
        ));
    }

    // -- shutdown mechanism --

    #[test]
    fn watch_shuts_down_on_signal() {
        let dir = tempfile::tempdir().unwrap();
        let (shutdown_tx, shutdown_rx) = std::sync::mpsc::channel();

        let watch_dir = dir.path().to_path_buf();
        let handle = std::thread::spawn(move || {
            watch_and_run(&watch_dir, Box::new(|| {}), &[], Some(shutdown_rx))
        });

        // Give the watcher a moment to start, then signal shutdown
        std::thread::sleep(Duration::from_millis(100));
        shutdown_tx.send(()).unwrap();

        let result = handle.join().unwrap();
        assert!(result.is_ok(), "watch_and_run should return Ok on shutdown");
    }

    // -- Input glob filtering is comprehensive --

    #[test]
    fn glob_matching_multiple_patterns() {
        let project = PathBuf::from("/project");
        let globs = vec!["src/**".into(), "lib/**".into(), "package.json".into()];

        // Matches src/**
        assert!(matches_input_globs(
            &PathBuf::from("/project/src/utils/helper.ts"),
            &project,
            &globs
        ));
        // Matches lib/**
        assert!(matches_input_globs(
            &PathBuf::from("/project/lib/core.js"),
            &project,
            &globs
        ));
        // Matches package.json
        assert!(matches_input_globs(
            &PathBuf::from("/project/package.json"),
            &project,
            &globs
        ));
        // Does NOT match
        assert!(!matches_input_globs(
            &PathBuf::from("/project/dist/output.js"),
            &project,
            &globs
        ));
        assert!(!matches_input_globs(
            &PathBuf::from("/project/README.md"),
            &project,
            &globs
        ));
    }

    #[test]
    fn glob_matching_empty_globs_matches_nothing() {
        let project = PathBuf::from("/project");
        // Empty globs = match nothing (the watch loop short-circuits to "match all"
        // when input_globs is empty, but the matcher itself returns false)
        assert!(!matches_input_globs(
            &PathBuf::from("/project/src/index.js"),
            &project,
            &[]
        ));
    }
}
