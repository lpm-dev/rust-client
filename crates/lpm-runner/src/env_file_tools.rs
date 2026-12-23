//! Tools that load `.env` files themselves.
//!
//! They never replace a variable their process already has. A value LPM took
//! from `.env` would therefore win over the `.env.production` such a tool
//! reads for a build, so LPM leaves a name to the tool when the tool would
//! read another value for it.

use crate::dotenv;
use crate::shell_words::{self, Part};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Which names a tool takes from the files it loads. The rest it ignores, so a
/// value LPM holds back would reach nobody.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Exposes {
    Everything,
    /// Those with one of these prefixes, unless its config loads others.
    Prefixed(&'static [&'static str]),
}

/// The files a tool loads, by its mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Files {
    /// `.env`, `.env.local`, `.env.<mode>`, `.env.<mode>.local`, the last one
    /// that sets a name deciding it.
    ModeOverLocal,
    /// The same files with `.env.local` over `.env.<mode>`, and without
    /// `.env.local` in the test mode.
    LocalOverMode,
    /// `.env.<mode>` alone.
    ModeOnly,
    /// `.env` alone.
    Base,
    /// Files of any mode: which one it uses isn't known from the command.
    AnyMode,
}

struct Tool {
    name: &'static str,
    files: Files,
    exposes: Exposes,
    /// The mode of each subcommand, and of a run without one of them.
    modes: &'static [(&'static str, &'static str)],
    otherwise: &'static str,
}

const BUILD_IS_PRODUCTION: &[(&str, &str)] = &[
    ("build", "production"),
    ("export", "production"),
    ("generate", "production"),
    ("preview", "production"),
    ("serve", "production"),
    ("start", "production"),
    ("test", "test"),
];
const SERVE_IS_DEVELOPMENT: &[(&str, &str)] = &[
    ("build", "production"),
    ("preview", "production"),
    ("test", "test"),
    ("test:unit", "test"),
];
const VITE_NAMES: Exposes = Exposes::Prefixed(&["VITE_"]);

const TOOLS: &[Tool] = &[
    tool("astro", Files::ModeOverLocal, Exposes::Everything),
    Tool {
        modes: &[("export", "production"), ("export:embed", "production")],
        ..tool("expo", Files::LocalOverMode, Exposes::Everything)
    },
    Tool {
        modes: BUILD_IS_PRODUCTION,
        ..tool("gatsby", Files::ModeOnly, Exposes::Everything)
    },
    Tool {
        modes: BUILD_IS_PRODUCTION,
        ..tool("next", Files::LocalOverMode, Exposes::Everything)
    },
    tool("nuxi", Files::Base, Exposes::Everything),
    tool("nuxt", Files::Base, Exposes::Everything),
    tool("nx", Files::AnyMode, Exposes::Everything),
    tool("parcel", Files::ModeOverLocal, Exposes::Everything),
    tool("react-router", Files::ModeOverLocal, Exposes::Everything),
    tool("react-scripts", Files::LocalOverMode, Exposes::Everything),
    tool("remix", Files::Base, Exposes::Everything),
    tool("rsbuild", Files::ModeOverLocal, Exposes::Everything),
    tool("rspress", Files::ModeOverLocal, Exposes::Everything),
    Tool {
        exposes: Exposes::Prefixed(&["STORYBOOK_", "VITE_"]),
        ..tool("storybook", Files::ModeOverLocal, VITE_NAMES)
    },
    tool("svelte-kit", Files::ModeOverLocal, Exposes::Everything),
    tool("vinxi", Files::ModeOverLocal, Exposes::Everything),
    tool("vite", Files::ModeOverLocal, VITE_NAMES),
    tool("vite-node", Files::ModeOverLocal, VITE_NAMES),
    tool("vitepress", Files::ModeOverLocal, VITE_NAMES),
    Tool {
        otherwise: "test",
        modes: &[],
        ..tool("vitest", Files::ModeOverLocal, VITE_NAMES)
    },
    tool("vp", Files::ModeOverLocal, VITE_NAMES),
    tool("vue-cli-service", Files::ModeOverLocal, Exposes::Everything),
    tool("waku", Files::ModeOverLocal, Exposes::Everything),
    tool("wrangler", Files::AnyMode, Exposes::Everything),
];

const fn tool(name: &'static str, files: Files, exposes: Exposes) -> Tool {
    Tool {
        name,
        files,
        exposes,
        modes: SERVE_IS_DEVELOPMENT,
        otherwise: "development",
    }
}

/// Tools whose first argument after a subcommand is the folder they work in.
const TAKE_A_FOLDER: &[&str] = &[
    "expo",
    "next",
    "nuxi",
    "nuxt",
    "react-router",
    "remix",
    "vite",
    "vitepress",
    "vp",
];

/// Options of these tools that the word after them doesn't belong to.
const SWITCHES: &[&str] = &[
    "--clear",
    "--clearScreen",
    "--cors",
    "--coverage",
    "--debug",
    "--dev",
    "--emptyOutDir",
    "--force",
    "--host",
    "--https",
    "--lan",
    "--localhost",
    "--manifest",
    "--minify",
    "--open",
    "--prerender",
    "--profile",
    "--run",
    "--silent",
    "--sourcemap",
    "--ssr",
    "--strictPort",
    "--tunnel",
    "--turbo",
    "--turbopack",
    "--ui",
    "--verbose",
    "--watch",
    "--webpack",
    "-d",
    "-w",
];

/// Options of Node, and of programs that pass them on, that take the word
/// after them.
const NODE_OPERANDS: &[&str] = &[
    "--conditions",
    "--disable-warning",
    "--experimental-loader",
    "--icu-data-dir",
    "--import",
    "--input-type",
    "--loader",
    "--max-http-header-size",
    "--project",
    "--redirect-warnings",
    "--require",
    "--test-name-pattern",
    "--test-reporter",
    "--test-reporter-destination",
    "--title",
    "--tsconfig",
    "--watch-path",
    "-C",
    "-P",
    "-r",
];

/// One tool a command starts, and the `.env` files it loads.
#[derive(Debug, PartialEq, Eq)]
struct Load {
    directory: PathBuf,
    /// In increasing priority.
    files: Vec<String>,
    /// Any `.env.<mode>` of the directory may be loaded too.
    any_mode: bool,
    /// `.env.local` of the project stays over the tool's files, which it
    /// isn't one of only because the tool doesn't know it.
    under_env_local: bool,
    /// The prefixes of the names the tool takes from the files, or `None`
    /// for every name.
    prefixes: Option<Vec<String>>,
}

/// The names among `candidates`, with the values LPM has for them, that tools
/// `command` starts in `cwd` read another value for. Files a tool couldn't
/// read either are passed over.
pub(crate) fn names_left_to_tools(
    candidates: &HashMap<&str, &str>,
    project_dir: &Path,
    cwd: &Path,
    command: &str,
) -> BTreeSet<String> {
    let node_env = candidates.get("NODE_ENV").map(|value| (*value).to_string());
    let mut search = Search::with_node_env(node_env);
    search.command(command, cwd, project_dir);
    let mut left = BTreeSet::new();
    for load in &search.loads {
        load.leave_names(candidates, project_dir, &mut left);
    }
    left
}

/// The files that decide which variables tools started by `commands` in
/// `project_dir` get: the ones they load and the configs that name those.
/// They are relative to the project where they are below it, and leave out the
/// `.env` files right in it.
pub fn variable_sources(
    commands: &[(&str, &[String])],
    project_dir: &Path,
    node_env: Option<String>,
) -> Vec<PathBuf> {
    let mut search = Search::with_node_env(node_env);
    for (command, arguments) in commands {
        search.command_with(command, arguments, project_dir, project_dir);
    }
    let mut found = search.configs;
    for load in search.loads {
        let mut files = load.files;
        if load.any_mode {
            files.extend(mode_files(&load.directory));
        }
        found.extend(files.iter().map(|file| load.directory.join(file)));
    }
    let found: BTreeSet<PathBuf> = found
        .iter()
        .map(|file| without_dots(file, project_dir))
        .filter(|file| file.components().count() > 1 || !is_dotenv_file(file))
        .collect();
    found.into_iter().collect()
}

fn is_dotenv_file(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| lpm_common::is_dotenv_file_name(&name.to_string_lossy()))
}

/// `path` relative to `root` where it is below it, and without the parts that
/// lead nowhere: `a/../b` and `./b` are `b`.
fn without_dots(path: &Path, root: &Path) -> PathBuf {
    use std::path::Component;
    let relative_to_root = |path: &Path| path.strip_prefix(root).map(Path::to_path_buf);
    let mut plain = PathBuf::new();
    for part in relative_to_root(path)
        .unwrap_or_else(|_| path.into())
        .components()
    {
        match part {
            Component::CurDir => {}
            Component::ParentDir
                if matches!(plain.components().next_back(), Some(Component::Normal(_))) =>
            {
                // Windows takes the names away before it follows a link.
                let folder = root.join(&plain);
                let real = (cfg!(unix) && folder.is_symlink())
                    .then(|| folder.canonicalize().ok())
                    .flatten();
                if let Some(real) = real {
                    plain = real;
                }
                plain.pop();
            }
            _ => plain.push(part),
        }
    }
    let root = root.canonicalize();
    root.ok()
        .and_then(|root| plain.strip_prefix(root).ok().map(Path::to_path_buf))
        .unwrap_or(plain)
}

impl Load {
    fn leave_names(
        &self,
        candidates: &HashMap<&str, &str>,
        project_dir: &Path,
        left: &mut BTreeSet<String>,
    ) {
        let in_project = lpm_workspace::is_same_directory(&self.directory, project_dir);
        let is_base = |file: &str| in_project && matches!(file, ".env" | ".env.local");
        let mut reads: HashMap<String, (String, bool)> = HashMap::new();
        for file in &self.files {
            for (name, value) in read(&self.directory.join(file)) {
                reads.insert(name, (value, is_base(file)));
            }
        }
        let differs = |name: &str, value: &str, from_base: bool| {
            lookup(candidates, name).is_some_and(|own| {
                if own == value {
                    is_read_differently(value)
                } else {
                    !(from_base && self.under_env_local)
                }
            })
        };
        let mut pending: Vec<&str> = reads
            .keys()
            .map(String::as_str)
            .filter(|name| self.exposes(name))
            .collect();
        let mut seen: HashSet<&str> = pending.iter().copied().collect();
        while let Some(name) = pending.pop() {
            let (value, from_base) = &reads[name];
            if differs(name, value, *from_base) {
                left.insert(name.to_string());
            }
            // A name the tool doesn't expose still decides one that it does,
            // when the value of that one refers to it.
            for referred in references(value) {
                if let Some((name, _)) = reads.get_key_value(referred)
                    && seen.insert(name)
                {
                    pending.push(name);
                }
            }
        }
        if self.any_mode {
            for file in mode_files(&self.directory) {
                for (name, value) in read(&self.directory.join(file)) {
                    if lookup(candidates, &name).is_some_and(|own| own != value) {
                        left.insert(name);
                    }
                }
            }
        }
    }

    fn exposes(&self, name: &str) -> bool {
        self.prefixes.as_ref().is_none_or(|prefixes| {
            prefixes
                .iter()
                .any(|prefix| name.starts_with(prefix.as_str()))
        })
    }
}

/// The names a value refers to as `$NAME` or `${NAME}`.
fn references(value: &str) -> impl Iterator<Item = &str> {
    value.split('$').skip(1).filter_map(|rest| {
        let rest = rest.strip_prefix('{').unwrap_or(rest);
        let end = rest
            .find(|char: char| !char.is_ascii_alphanumeric() && char != '_')
            .unwrap_or(rest.len());
        (end > 0).then(|| &rest[..end])
    })
}

fn lookup<'a>(candidates: &HashMap<&str, &'a str>, name: &str) -> Option<&'a str> {
    if cfg!(windows) {
        candidates
            .iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
            .map(|(_, value)| *value)
    } else {
        candidates.get(name).copied()
    }
}

fn read(path: &Path) -> HashMap<String, String> {
    if !path.is_file() {
        return HashMap::new();
    }
    dotenv::parse_env_file(path).unwrap_or_default()
}

/// The `.env.<mode>` files of a directory. A copy, or one encrypted for
/// sharing, isn't a mode.
fn mode_files(directory: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| {
            lpm_common::is_dotenv_file_name(name)
                && name.strip_prefix(".env.").is_some_and(|mode| {
                    let mode = mode.strip_suffix(".local").unwrap_or(mode);
                    mode != "local"
                        && !mode.contains('.')
                        && !matches!(
                            mode,
                            "age" | "backup" | "bak" | "enc" | "gpg" | "keys" | "old" | "vault"
                        )
                })
        })
        .collect()
}

/// Whether dotenv tools may make another value of what LPM reads as `value`:
/// they expand `$NAME`, and some end an unquoted value at any `#`.
fn is_read_differently(value: &str) -> bool {
    value.contains(['$', '#'])
}

/// Scripts that call each other with growing arguments never repeat.
const MAX_SCRIPT_DEPTH: usize = 16;
const MAX_SCRIPTS: usize = 256;

/// Finds the tools a command starts, following the scripts it runs by name.
#[derive(Default)]
struct Search {
    loads: Vec<Load>,
    /// The configs that were read to find them.
    configs: Vec<PathBuf>,
    node_env: Option<String>,
    scripts: HashMap<PathBuf, HashMap<String, String>>,
    /// The scripts read so far, with their arguments.
    visited: HashSet<(PathBuf, Vec<String>)>,
    /// How many scripts deep the one being read is.
    depth: usize,
}

impl Search {
    fn with_node_env(node_env: Option<String>) -> Self {
        Self {
            node_env: node_env.or_else(|| std::env::var("NODE_ENV").ok()),
            ..Self::default()
        }
    }

    /// Reads `command` as the shell that starts in `cwd` would.
    fn command(&mut self, command: &str, cwd: &Path, project_dir: &Path) {
        self.command_with(command, &[], cwd, project_dir);
    }

    /// [`Self::command`] with `arguments` after it.
    fn command_with(
        &mut self,
        command: &str,
        arguments: &[String],
        cwd: &Path,
        project_dir: &Path,
    ) {
        let mut directory = cwd.to_path_buf();
        let mut outer_directories = Vec::new();
        let mut parts = shell_words::parts(command);
        let last = parts.iter_mut().rev().find_map(|part| match part {
            Part::Command(words) => Some(words),
            Part::Open | Part::Close => None,
        });
        if let Some(last) = last {
            last.extend_from_slice(arguments);
        }
        for part in parts {
            match part {
                Part::Open => outer_directories.push(directory.clone()),
                Part::Close => directory = outer_directories.pop().unwrap_or(directory),
                Part::Command(words) if words[0] == "cd" => {
                    if let Some(target) = words.get(1) {
                        directory = directory.join(target);
                    }
                }
                Part::Command(words) => self.program(&words, &directory, project_dir),
            }
        }
    }

    /// Reads the program `words` start, with its arguments. What a program
    /// this doesn't know runs is not known either.
    fn program(&mut self, words: &[String], cwd: &Path, project_dir: &Path) {
        let outer_node_env = self.node_env.clone();
        let mut words = words;
        while let [first, rest @ ..] = words
            && shell_words::is_assignment(first)
        {
            if let Some(value) = first.strip_prefix("NODE_ENV=") {
                self.node_env = Some(value.to_string());
            }
            words = rest;
        }
        if let [first, rest @ ..] = words {
            self.known_program(program_name(first), rest, cwd, project_dir);
        }
        self.node_env = outer_node_env;
    }

    fn known_program(&mut self, program: &str, rest: &[String], cwd: &Path, project_dir: &Path) {
        // `remix vite:build` is React Router's build, before it had its name.
        if program == "remix"
            && let [first, others @ ..] = rest
            && let Some(subcommand) = first.strip_prefix("vite:")
        {
            let rest: Vec<String> = std::iter::once(subcommand.to_string())
                .chain(others.iter().cloned())
                .collect();
            return self.known_program("react-router", &rest, cwd, project_dir);
        }
        if let Some(tool) = TOOLS.iter().find(|tool| tool.name == program) {
            let load = self.load(tool, rest, cwd);
            self.loads.push(load);
            return;
        }
        match program {
            "cross-env" | "cross-env-shell" | "env" | "exec" | "nohup" | "time" => {
                self.program(after_options(rest), cwd, project_dir);
            }
            "npx" | "lpx" | "bunx" => {
                if program == "bunx" {
                    self.bun(rest, cwd);
                }
                let (_, rest) = take_files(rest, &[], &["-p", "--package"]);
                self.program(after_options(rest), cwd, project_dir);
            }
            "sh" | "bash" | "zsh" => {
                if let Some(index) = rest.iter().position(|word| word == "-c")
                    && let Some(script) = rest.get(index + 1)
                {
                    self.command(&script.clone(), cwd, project_dir);
                }
            }
            "node" | "tsx" | "ts-node" => {
                let rest = rest.strip_prefix(&["watch".to_string()]).unwrap_or(rest);
                let (files, rest) =
                    take_files(rest, &["--env-file", "--env-file-if-exists"], NODE_OPERANDS);
                self.named(files, cwd);
                self.script_file(rest, cwd, project_dir);
            }
            // Two packages provide it: dotenv and dotenv-cli.
            "dotenv" => {
                let words = rest.strip_prefix(&["run".to_string()]).unwrap_or(rest);
                let (files, rest) = take_files(
                    words,
                    &["-e", "-f", "--env", "--env-file", "--file"],
                    &["-c", "-p", "-v", "--cascade"],
                );
                let options = &words[..words.len() - rest.len()];
                let cascade = options
                    .iter()
                    .position(|word| matches!(word.as_str(), "-c" | "--cascade"))
                    .map(|at| options.get(at + 1).filter(|word| !word.starts_with('-')));
                self.first_of(files, cascade, cwd);
                self.program(after_options(rest), cwd, project_dir);
            }
            "env-cmd" => {
                let (files, rest) = take_files(rest, &["-f", "--file"], &["-e", "-r"]);
                self.first_of(files, None, cwd);
                self.program(after_options(rest), cwd, project_dir);
            }
            "dotenvx" => {
                let rest = rest.strip_prefix(&["run".to_string()]).unwrap_or(rest);
                let (files, rest) = take_files(rest, &["-f", "--env-file"], &["-e", "--env"]);
                self.first_of(files, None, cwd);
                self.program(after_options(rest), cwd, project_dir);
            }
            "dotenv-flow" => {
                self.loads.push(Load {
                    directory: cwd.to_path_buf(),
                    files: Vec::new(),
                    any_mode: true,
                    under_env_local: false,
                    prefixes: None,
                });
                self.program(after_options(rest), cwd, project_dir);
            }
            "concurrently" => {
                for word in rest.iter().filter(|word| !word.starts_with('-')) {
                    match word
                        .split_once(':')
                        .filter(|(runner, _)| matches!(*runner, "npm" | "pnpm" | "yarn" | "bun"))
                    {
                        Some((_, name)) => {
                            let name = name.strip_prefix("run ").unwrap_or(name);
                            self.script_with_arguments(name, cwd, project_dir);
                        }
                        None => self.command(&word.clone(), cwd, project_dir),
                    }
                }
            }
            "npm-run-all" | "run-p" | "run-s" => {
                for word in rest.iter().filter(|word| !word.starts_with('-')) {
                    self.script_with_arguments(word, cwd, project_dir);
                }
            }
            "start-server-and-test" | "start-test" => {
                for word in rest.iter().filter(|word| !word.starts_with('-')) {
                    if !self.script_with_arguments(word, cwd, project_dir) {
                        self.command(&word.clone(), cwd, project_dir);
                    }
                }
            }
            "bun" | "lpm" | "npm" | "pnpm" | "yarn" => {
                self.package_manager(program, rest, cwd, project_dir);
            }
            _ => {}
        }
    }

    /// `npm run build`, `pnpm vite`, `yarn --cwd web build` and the like.
    fn package_manager(&mut self, program: &str, rest: &[String], cwd: &Path, project_dir: &Path) {
        let mut cwd = cwd.to_path_buf();
        if program == "bun" {
            self.bun(rest, &cwd);
            let (files, _) = take_files(rest, &["--env-file"], &["-r", "--preload"]);
            self.named(files, &cwd);
        }
        let mut words = rest.iter();
        let mut position = 0;
        while let Some(word) = words.next() {
            position += 1;
            let (option, inline) = match word.split_once('=') {
                Some((option, value)) => (option, Some(value)),
                None => (word.as_str(), None),
            };
            match option {
                "-C" | "--cwd" | "--dir" | "--prefix" => {
                    let value = inline.map(str::to_string).or_else(|| {
                        position += 1;
                        words.next().cloned()
                    });
                    if let Some(value) = value {
                        cwd = cwd.join(value);
                    }
                }
                // Another package's script, whose folder this doesn't look up.
                "-F" | "--filter" | "-w" | "--workspace" | "workspace" => return,
                "run" | "run-script" | "exec" | "x" | "dlx" | "--" => {}
                _ if option.starts_with('-') => {}
                _ => {
                    let given = &rest[position..];
                    let separator = given.iter().position(|word| word == "--");
                    let arguments = match separator {
                        Some(at) if at == 0 || matches!(program, "lpm" | "npm") => &given[at + 1..],
                        // npm reads what comes before `--` as its own options.
                        None if matches!(program, "lpm" | "npm") => &[],
                        _ => given,
                    };
                    if !self.scripts_matching(word, arguments, &cwd, project_dir) {
                        self.program(&rest[position - 1..], &cwd, project_dir);
                    }
                    return;
                }
            }
        }
    }

    /// Reads the script that `text`, such as `build -- --watch`, names with
    /// its arguments. Returns whether there is one.
    fn script_with_arguments(&mut self, text: &str, cwd: &Path, project_dir: &Path) -> bool {
        let mut words = text.split_whitespace().map(str::to_string);
        let Some(name) = words.next() else {
            return false;
        };
        let arguments: Vec<String> = words.skip_while(|word| word == "--").collect();
        self.scripts_matching(&name, &arguments, cwd, project_dir)
    }

    /// Reads each script `pattern` names, given `arguments`, with the ones npm
    /// runs around it. Returns whether there is one.
    fn scripts_matching(
        &mut self,
        pattern: &str,
        arguments: &[String],
        cwd: &Path,
        project_dir: &Path,
    ) -> bool {
        let directory = if cwd.join("package.json").is_file() {
            cwd
        } else {
            project_dir
        };
        let scripts = self
            .scripts
            .entry(directory.to_path_buf())
            .or_insert_with(|| {
                lpm_workspace::read_package_json(&directory.join("package.json"))
                    .map(|package| package.scripts)
                    .unwrap_or_default()
            });
        let mut found: Vec<(String, String)> = scripts
            .iter()
            .filter(|(name, _)| {
                let name = name.as_str();
                script_pattern_matches(pattern, name)
                    || ["pre", "post"].iter().any(|hook| {
                        name.strip_prefix(hook)
                            .is_some_and(|name| scripts.contains_key(name) && name == pattern)
                    })
            })
            .map(|(name, script)| (name.clone(), script.clone()))
            .collect();
        found.sort_unstable();
        let any = !found.is_empty();
        for (name, script) in found {
            let arguments = if script_pattern_matches(pattern, &name) {
                arguments
            } else {
                &[]
            };
            let call = std::iter::once(name)
                .chain(arguments.iter().cloned())
                .collect();
            if self.depth < MAX_SCRIPT_DEPTH
                && self.visited.len() < MAX_SCRIPTS
                && self.visited.insert((directory.to_path_buf(), call))
            {
                self.depth += 1;
                self.command_with(&script, arguments, directory, project_dir);
                self.depth -= 1;
            }
        }
        any
    }

    /// `node node_modules/vite/bin/vite.js build` starts the tool too; a
    /// script of the project's own that shares its name doesn't.
    fn script_file(&mut self, rest: &[String], cwd: &Path, project_dir: &Path) {
        let rest = after_options(rest);
        if let [file, arguments @ ..] = rest
            && file.split(['/', '\\']).any(|part| part == "node_modules")
        {
            self.known_program(program_name(file), arguments, cwd, project_dir);
        }
    }

    fn load(&mut self, tool: &Tool, arguments: &[String], cwd: &Path) -> Load {
        let positional = positionals(arguments);
        let subcommand = positional.first().copied().filter(|word| {
            matches!(*word, "dev" | "serve") || tool.modes.iter().any(|(name, _)| name == word)
        });
        let folder = option_value(arguments, &["--root", "--cwd"]).or_else(|| {
            let after_subcommand = usize::from(subcommand.is_some());
            TAKE_A_FOLDER
                .contains(&tool.name)
                .then(|| positional.get(after_subcommand).copied())
                .flatten()
                .filter(|word| cwd.join(word).is_dir())
                .map(str::to_string)
        });
        let mut directory = folder.map_or_else(|| cwd.to_path_buf(), |folder| cwd.join(folder));
        let mode = option_value(arguments, &["--mode", "-m"])
            .or_else(|| {
                // Expo takes any mode the environment has, and the others
                // like it only the test mode.
                (tool.files == Files::LocalOverMode)
                    .then(|| self.node_env.clone())
                    .flatten()
                    .filter(|mode| tool.name == "expo" || mode == "test")
            })
            .unwrap_or_else(|| {
                subcommand
                    .and_then(|subcommand| {
                        tool.modes
                            .iter()
                            .find(|(name, _)| *name == subcommand)
                            .map(|(_, mode)| *mode)
                    })
                    .unwrap_or(tool.otherwise)
                    .to_string()
            });
        let by_mode = format!(".env.{mode}");
        let by_mode_local = format!(".env.{mode}.local");
        let (base, local) = (".env".to_string(), ".env.local".to_string());
        let mut files = match tool.files {
            Files::ModeOverLocal => vec![base, local, by_mode, by_mode_local],
            Files::LocalOverMode if mode == "test" => vec![base, by_mode, by_mode_local],
            Files::LocalOverMode => vec![base, by_mode, local, by_mode_local],
            Files::ModeOnly => vec![by_mode],
            Files::Base => vec![base],
            Files::AnyMode => vec![base, local],
        };
        let mut prefixes = match tool.exposes {
            Exposes::Everything => None,
            Exposes::Prefixed(prefixes) => Some(
                prefixes
                    .iter()
                    .map(|prefix| (*prefix).to_string())
                    .collect(),
            ),
        };
        if prefixes.is_some()
            && let Some(config) =
                vite_config(tool.name, arguments, cwd, &directory, &mut self.configs)
        {
            if LOAD_EVERY_NAME.iter().any(|name| config.contains(name)) {
                prefixes = None;
            } else if config.contains("envPrefix") {
                prefixes = literal_strings(&config, "envPrefix");
            }
            if let Some(Setting::Text(root)) = literal_setting(&config, "root") {
                directory = directory.join(root);
            }
            match literal_setting(&config, "envDir") {
                Some(Setting::Text(folder)) => directory = directory.join(folder),
                Some(Setting::Off) => files.clear(),
                None => {}
            }
        }
        Load {
            prefixes,
            any_mode: tool.files == Files::AnyMode,
            under_env_local: tool.files == Files::Base,
            directory,
            files,
        }
    }

    /// Bun loads these for whatever it runs.
    fn bun(&mut self, arguments: &[String], cwd: &Path) {
        let mode = match arguments.iter().find(|word| !word.starts_with('-')) {
            Some(subcommand) if subcommand == "test" => "test",
            _ => self.node_env.as_deref().unwrap_or("development"),
        };
        let mut files = vec![".env".to_string(), format!(".env.{mode}")];
        if mode != "test" {
            files.push(".env.local".into());
        }
        files.push(format!(".env.{mode}.local"));
        self.loads.push(Load {
            directory: cwd.to_path_buf(),
            files,
            any_mode: false,
            under_env_local: false,
            prefixes: None,
        });
    }

    fn named(&mut self, files: Vec<String>, cwd: &Path) {
        if !files.is_empty() {
            self.loads.push(Load {
                directory: cwd.to_path_buf(),
                files,
                any_mode: false,
                under_env_local: false,
                prefixes: None,
            });
        }
    }

    /// Loads files the way dotenv does, whose first file that sets a name
    /// decides it: `named`, or `.env`. A `cascade` adds the files beside each
    /// for this computer, and for the mode it names.
    fn first_of(&mut self, named: Vec<String>, cascade: Option<Option<&String>>, cwd: &Path) {
        let by_default = named.is_empty();
        let named = if by_default {
            vec![".env".to_string()]
        } else {
            named
        };
        let files = named
            .into_iter()
            .rev()
            .flat_map(|file| match cascade {
                None => vec![file],
                Some(None) => vec![file.clone(), format!("{file}.local")],
                Some(Some(mode)) => vec![
                    file.clone(),
                    format!("{file}.{mode}"),
                    format!("{file}.local"),
                    format!("{file}.{mode}.local"),
                ],
            })
            .collect();
        self.loads.push(Load {
            directory: cwd.to_path_buf(),
            files,
            any_mode: false,
            under_env_local: by_default && cascade.is_none(),
            prefixes: None,
        });
    }
}

/// The text of the config a Vite tool, started in `cwd` with `arguments`,
/// takes from `directory`, without its comments. Adds the files it is in to
/// `files`.
fn vite_config(
    tool: &str,
    arguments: &[String],
    cwd: &Path,
    directory: &Path,
    files: &mut Vec<PathBuf>,
) -> Option<String> {
    let mut read = |path: PathBuf| {
        let config =
            lpm_common::read_text_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
                .ok()?;
        files.push(path);
        Some(without_comments(&config))
    };
    if let Some(named) = option_value(arguments, &["--config", "-c"])
        && tool != "storybook"
    {
        return read(cwd.join(named));
    }
    let extensions = if tool == "vitest" {
        ["ts", "mts", "cts", "js", "mjs", "cjs"]
    } else {
        ["js", "mjs", "ts", "cjs", "mts", "cts"]
    };
    let mut of = |name: &str| {
        extensions
            .iter()
            .find_map(|extension| read(directory.join(format!("{name}.config.{extension}"))))
    };
    if tool != "vitest" {
        return of("vite");
    }
    match of("vitest") {
        Some(mut config) if config.contains("vite.config") => {
            config.extend(of("vite"));
            Some(config)
        }
        None => of("vite"),
        config => config,
    }
}

fn without_comments(code: &str) -> String {
    let mut kept = String::with_capacity(code.len());
    let mut chars = code.chars().peekable();
    let mut quote = None;
    while let Some(char) = chars.next() {
        match (quote, char, chars.peek()) {
            (None, '/', Some('/')) => while chars.next_if(|next| *next != '\n').is_some() {},
            (None, '/', Some('*')) => {
                chars.next();
                let mut last = ' ';
                for next in chars.by_ref() {
                    if last == '*' && next == '/' {
                        break;
                    }
                    last = next;
                }
            }
            (Some(_), '\\', Some(_)) => {
                kept.push(char);
                kept.extend(chars.next());
            }
            _ => {
                match quote {
                    None if matches!(char, '\'' | '"' | '`') => quote = Some(char),
                    Some(open) if char == open || (char == '\n' && open != '`') => quote = None,
                    _ => {}
                }
                kept.push(char);
            }
        }
    }
    kept
}

/// What a Vite config names when it, or a plugin of its framework, takes every
/// name from the files.
const LOAD_EVERY_NAME: &[&str] = &["loadEnv", "@sveltejs/kit", "@remix-run/dev"];

/// The strings a config gives `key`, one or a list of them, where they are
/// written out.
fn literal_strings(config: &str, key: &str) -> Option<Vec<String>> {
    if let Some(Setting::Text(text)) = literal_setting(config, key) {
        return Some(vec![text.to_string()]);
    }
    let after = config.split_once(key)?.1.trim_start().strip_prefix(':')?;
    let (list, _) = after.trim_start().strip_prefix('[')?.split_once(']')?;
    list.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| {
            let quote = item.chars().next()?;
            matches!(quote, '\'' | '"' | '`')
                .then(|| item[1..].strip_suffix(quote).map(str::to_string))
                .flatten()
        })
        .collect()
}

enum Setting<'a> {
    Text(&'a str),
    Off,
}

/// The value a config gives `key` where it is written out: a string or
/// `false`.
fn literal_setting<'a>(config: &'a str, key: &str) -> Option<Setting<'a>> {
    config.match_indices(key).find_map(|(at, _)| {
        let is_inside_a_name = config[..at].ends_with(|char: char| {
            char.is_ascii_alphanumeric() || matches!(char, '_' | '$' | '.')
        });
        let value = config[at + key.len()..]
            .trim_start_matches(['\'', '"'])
            .trim_start()
            .strip_prefix(':')?
            .trim_start();
        if is_inside_a_name {
            return None;
        }
        if value.starts_with("false") {
            return Some(Setting::Off);
        }
        let quote = value
            .chars()
            .next()
            .filter(|char| matches!(char, '\'' | '"' | '`'))?;
        let text = &value[1..];
        text.find(quote).map(|end| Setting::Text(&text[..end]))
    })
}

/// The words of a tool's arguments that are neither options nor the values of
/// options.
fn positionals(arguments: &[String]) -> Vec<&str> {
    let mut found = Vec::new();
    let mut is_value = false;
    for word in arguments {
        if word.starts_with('-') {
            is_value = !(word == "--"
                || word.contains('=')
                || word.starts_with("--no-")
                || SWITCHES.contains(&word.as_str()));
        } else if !std::mem::take(&mut is_value) {
            found.push(word.as_str());
        }
    }
    found
}

/// The words from the program a wrapper runs, past the wrapper's own options.
fn after_options(words: &[String]) -> &[String] {
    let options = words
        .iter()
        .take_while(|word| word.starts_with('-') && *word != "--")
        .count();
    let rest = &words[options..];
    rest.strip_prefix(&["--".to_string()]).unwrap_or(rest)
}

/// The files `options` name before the wrapped program, and the words left.
/// `operands` are other options that take the word after them.
fn take_files<'a>(
    words: &'a [String],
    options: &[&str],
    operands: &[&str],
) -> (Vec<String>, &'a [String]) {
    let mut files = Vec::new();
    let mut index = 0;
    while let Some(word) = words.get(index) {
        if word == "--" || !word.starts_with('-') {
            break;
        }
        match word.split_once('=') {
            Some((option, value)) if options.contains(&option) => files.push(value.to_string()),
            None if options.contains(&word.as_str()) => {
                index += 1;
                files.extend(words.get(index).cloned());
            }
            None if operands.contains(&word.as_str())
                && words
                    .get(index + 1)
                    .is_some_and(|next| !next.starts_with('-')) =>
            {
                index += 1;
            }
            _ => {}
        }
        index += 1;
    }
    (files, &words[index.min(words.len())..])
}

fn option_value(words: &[String], options: &[&str]) -> Option<String> {
    words
        .iter()
        .enumerate()
        .find_map(|(index, word)| match word.split_once('=') {
            Some((option, value)) => options.contains(&option).then(|| value.to_string()),
            None => options
                .contains(&word.as_str())
                .then(|| words.get(index + 1).cloned())
                .flatten(),
        })
}

/// Whether npm-run-all's `pattern` names `script`: `*` stands for one part
/// between colons, and `**` for any number.
fn script_pattern_matches(pattern: &str, script: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == script;
    }
    let pattern: Vec<&str> = pattern.split(':').collect();
    let script: Vec<&str> = script.split(':').collect();
    fn matches(pattern: &[&str], script: &[&str]) -> bool {
        match pattern {
            [] => script.is_empty(),
            ["**", rest @ ..] => (0..=script.len()).any(|skip| matches(rest, &script[skip..])),
            [part, rest @ ..] => script.split_first().is_some_and(|(first, others)| {
                (*part == "*" || part == first) && matches(rest, others)
            }),
        }
    }
    matches(&pattern, &script)
}

/// The program a word names: `node_modules/.bin/vite` and `vite.cmd` are both
/// `vite`.
fn program_name(word: &str) -> &str {
    let name = word.rsplit(['/', '\\']).next().unwrap_or(word);
    [".cmd", ".exe", ".js", ".mjs", ".cjs"]
        .iter()
        .find_map(|extension| name.strip_suffix(extension))
        .unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names left out of what LPM would pass `command` in a project with
    /// these files, having read its `.env` and `.env.local`.
    fn left(files: &[(&str, &str)], command: &str) -> Vec<String> {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        for (path, content) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        let mut own = read(&root.join(".env"));
        own.extend(read(&root.join(".env.local")));
        let candidates = own
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        names_left_to_tools(&candidates, root, root, command)
            .into_iter()
            .collect()
    }

    const MODES: &[(&str, &str)] = &[
        (".env", "VITE_A=base\nB=base"),
        (".env.production", "VITE_A=production\nB=production"),
        (".env.test", "VITE_A=test"),
        (".env.staging", "VITE_A=staging"),
    ];

    #[test]
    fn a_tool_gets_the_names_its_own_mode_sets_to_another_value() {
        for (command, names) in [
            ("next build", vec!["B", "VITE_A"]),
            ("NODE_ENV=test next build", vec!["VITE_A"]),
            ("next dev", vec![]),
            ("vite build", vec!["VITE_A"]),
            ("vite", vec![]),
            ("vite build --mode staging", vec!["VITE_A"]),
            ("vitest run", vec!["VITE_A"]),
            ("react-scripts test", vec!["VITE_A"]),
            ("nuxt build", vec![]),
            ("nx build web", vec!["B", "VITE_A"]),
            ("remix vite:build", vec!["B", "VITE_A"]),
            ("remix vite:dev", vec![]),
            ("NODE_ENV=production expo start", vec!["B", "VITE_A"]),
            ("expo start", vec![]),
            ("bun test", vec!["VITE_A"]),
        ] {
            assert_eq!(left(MODES, command), names, "{command}");
        }
    }

    #[test]
    fn a_name_vite_does_not_expose_stays() {
        let mut files = MODES.to_vec();
        files.push(("vite.config.ts", "export default {}"));
        for command in ["vite build", "prisma migrate deploy && vite build"] {
            assert_eq!(left(&files, command), ["VITE_A"], "{command}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_path_back_out_of_a_link_starts_where_the_link_leads() {
        let holder = tempfile::tempdir().unwrap();
        let root = holder.path().canonicalize().unwrap();
        let project = root.join("app");
        for folder in ["app/own/x", "elsewhere/x"] {
            std::fs::create_dir_all(root.join(folder)).unwrap();
        }
        std::os::unix::fs::symlink("../elsewhere/x", project.join("out")).unwrap();
        std::os::unix::fs::symlink("own/x", project.join("in")).unwrap();
        for (path, expected) in [
            ("out/../prod.env", root.join("elsewhere/prod.env")),
            ("in/../prod.env", "own/prod.env".into()),
            ("own/../prod.env", "prod.env".into()),
            ("out/prod.env", "out/prod.env".into()),
        ] {
            assert_eq!(
                without_dots(&project.join(path), &project),
                expected,
                "{path}"
            );
        }
    }

    #[test]
    fn only_the_config_a_tool_reads_decides_for_it() {
        let every_name = "export default { envPrefix: 'B' }";
        let merged = "import base from './vite.config'\nexport default mergeConfig(base, {})";
        for (configs, command, names) in [
            (
                vec![("vitest.config.ts", every_name)],
                "vite build",
                vec!["VITE_A"],
            ),
            (
                vec![("vitest.config.ts", every_name)],
                "vitest run",
                vec!["B"],
            ),
            (
                vec![("vite.config.ts", every_name)],
                "vitest run",
                vec!["B"],
            ),
            (
                vec![
                    ("vite.config.ts", every_name),
                    ("vitest.config.ts", "export default {}"),
                ],
                "vitest run",
                vec!["VITE_A"],
            ),
            (
                vec![("vite.config.ts", every_name), ("vitest.config.ts", merged)],
                "vitest run",
                vec!["B"],
            ),
            (
                vec![
                    ("vite.config.ts", "export default {}"),
                    ("custom.ts", every_name),
                ],
                "vite build --config custom.ts",
                vec!["B"],
            ),
            (
                vec![
                    ("vitest.config.js", every_name),
                    ("vitest.config.ts", "export default {}"),
                ],
                "vitest run",
                vec!["VITE_A"],
            ),
            (
                vec![
                    ("vite.config.js", every_name),
                    ("vite.config.ts", "export default {}"),
                ],
                "vite build",
                vec!["B"],
            ),
            (
                vec![(
                    "vite.config.ts",
                    "// envPrefix: 'B'\nexport default { base: 'https://x' /* loadEnv */ }",
                )],
                "vite build",
                vec!["VITE_A"],
            ),
        ] {
            let mut files = MODES.to_vec();
            files.push((".env.test", "VITE_A=test\nB=test"));
            files.extend(configs);
            assert_eq!(left(&files, command), names, "{command}: {files:?}");
        }
    }

    #[test]
    fn the_files_that_decide_a_tools_variables_are_found() {
        for (command, expected) in [
            ("vite build", vec![]),
            (
                "node --env-file=prod.conf --env-file=.env app.js",
                vec!["prod.conf"],
            ),
            ("dotenv -e ../../.env -- next build", vec!["../../.env"]),
            (
                "cd web/../api && vite",
                vec![
                    "api/.env",
                    "api/.env.development",
                    "api/.env.development.local",
                    "api/.env.local",
                ],
            ),
            ("tsc -b", vec![]),
            ("vite --config ../shared/vite.js", vec!["../shared/vite.js"]),
            ("vite --config conf/vite.js", vec!["conf/vite.js"]),
        ] {
            let holder = tempfile::tempdir().unwrap();
            let directory = holder.path().join("app");
            for config in [
                directory.join("conf/vite.js"),
                holder.path().join("shared/vite.js"),
            ] {
                std::fs::create_dir_all(config.parent().unwrap()).unwrap();
                std::fs::write(config, "export default {}").unwrap();
            }
            let found: Vec<String> = variable_sources(&[(command, &[])], &directory, None)
                .iter()
                .map(|path| path.to_string_lossy().replace('\\', "/"))
                .collect();
            assert_eq!(found, expected, "{command}");
        }
    }

    #[test]
    fn a_vite_config_may_take_more_names_from_the_files() {
        for (config, names) in [
            (
                "export default ({ mode }) => ({ define: loadEnv(mode, '.', '') })",
                vec!["B", "VITE_A"],
            ),
            (
                "import { sveltekit } from '@sveltejs/kit/vite'",
                vec!["B", "VITE_A"],
            ),
            ("export default { envPrefix: 'B' }", vec!["B"]),
            (
                "export default { envPrefix: ['VITE_', \"TAURI_\"] }",
                vec!["VITE_A"],
            ),
            (
                "export default { envPrefix: prefixes }",
                vec!["B", "VITE_A"],
            ),
        ] {
            let mut files = MODES.to_vec();
            files.push(("vite.config.ts", config));
            assert_eq!(left(&files, "vite build"), names, "{config}");
        }
    }

    #[test]
    fn a_name_that_an_exposed_value_refers_to_is_left_too() {
        let files = [
            (
                ".env",
                "HOST=dev\nPORT=1\nOTHER=1\nVITE_API=https://${HOST}/$PATH_ID\nPATH_ID=a-$PORT",
            ),
            (
                ".env.production",
                "HOST=prod\nPORT=2\nOTHER=2\nPATH_ID=b-$PORT",
            ),
        ];
        assert_eq!(
            left(&files, "vite build"),
            ["HOST", "PATH_ID", "PORT", "VITE_API"]
        );
        assert_eq!(left(&files, "vite"), ["PATH_ID", "VITE_API"]);
    }

    #[test]
    fn a_value_both_read_alike_stays() {
        let same = [(".env", "A=1\nB=$A\nC=a#b"), (".env.production", "A=1")];
        assert_eq!(left(&same, "next build"), ["B", "C"], "expanded or cut");

        let local = [
            (".env", "A=base"),
            (".env.local", "A=local"),
            (".env.production", "A=production"),
        ];
        assert!(
            left(&local, "next build").is_empty(),
            "Next prefers .env.local"
        );
        assert_eq!(left(&local, "vite-plugin build"), Vec::<String>::new());
        assert_eq!(left(&local, "vue-cli-service build"), ["A"]);
    }

    #[test]
    fn env_local_stays_over_a_tool_that_does_not_know_it() {
        let files = [(".env", "A=base"), (".env.local", "A=local")];
        for command in [
            "nuxt build",
            "remix dev",
            "dotenv -- node app.js",
            "next build",
        ] {
            assert!(left(&files, command).is_empty(), "{command}");
        }
        for command in [
            "node --env-file=.env app.js",
            "dotenv -e .env -- node app.js",
            "NODE_ENV=test next build",
            "bun test",
        ] {
            assert_eq!(left(&files, command), ["A"], "{command}");
        }
    }

    #[test]
    fn a_tool_is_found_where_a_command_starts_it() {
        for command in [
            "tsc -b && next build",
            "cross-env CI=1 next build",
            "npx next build",
            "pnpm exec next build",
            "pnpm next build",
            "node node_modules/next/dist/bin/next.js build",
            "sh -c 'next build'",
            "concurrently \"next build\" \"node worker.js\"",
            "(cd . ; next build)",
            "NODE_OPTIONS='--max-old-space-size=4096' next build",
            "(cd web && node x.js) && next build",
            "if [ -n \"$CI\" ]; then next build; fi",
            "! next build",
            "npx next build -- --debug",
            "npx -p next next build",
            "start-server-and-test 'next start' 3000 test",
        ] {
            assert_eq!(left(MODES, command), ["B", "VITE_A"], "{command}");
        }
        for command in [
            "node scripts/next.js",
            "node print.js next",
            "mytool --filter next build",
            "echo 'next build'",
            "rm -rf .next && tsc -p .",
            "node print.js # && next build",
        ] {
            assert!(left(MODES, command).is_empty(), "{command}");
        }
    }

    #[test]
    fn a_tool_is_found_through_the_scripts_a_command_runs() {
        let mut files = MODES.to_vec();
        files.push((
            "package.json",
            r#"{"scripts":{"build":"npm run build:web && npm run build","build:web":"next build","serve":"node server.js","postpack":"next build","pack":"tsc"}}"#,
        ));
        for command in [
            "npm run build",
            "run-s serve build",
            "run-p 'build:*'",
            "concurrently npm:build:web",
            "npm run pack",
            "yarn build:web",
        ] {
            assert_eq!(left(&files, command), ["B", "VITE_A"], "{command}");
        }
        for command in ["npm run serve", "echo build", "npm install"] {
            assert!(left(&files, command).is_empty(), "{command}");
        }
    }

    #[test]
    fn a_script_is_read_with_the_arguments_it_is_given() {
        let mut files = MODES.to_vec();
        files.extend([
            (".env.staging", "VITE_A=staging\nB=staging"),
            (
                "package.json",
                r#"{"scripts":{"build":"tsc && next build","dev":"vite","all":"npm run dev -- --mode staging","again":"npm run all || npm run again -- x"}}"#,
            ),
        ]);
        for command in [
            "npm run dev -- --mode staging",
            "pnpm dev --mode staging",
            "yarn run dev --mode staging",
            "npm run all",
            "npm run again",
        ] {
            assert_eq!(left(&files, command), ["VITE_A"], "{command}");
        }
        for command in ["npm run dev", "npm run dev --mode staging"] {
            assert!(left(&files, command).is_empty(), "{command}");
        }
    }

    #[test]
    fn a_tool_reads_the_files_of_the_folder_it_runs_in() {
        let files = [
            (".env", "VITE_A=root"),
            (".env.production", "VITE_A=root-production"),
            ("web/.env.production", "VITE_A=web"),
            ("web/package.json", r#"{"scripts":{"build":"vite build"}}"#),
            ("empty/index.html", ""),
        ];
        for command in [
            "vite build web",
            "cd web && vite build",
            "npm --prefix web run build",
            "npm --prefix=web run build",
            "vite build --root web",
            "vite build --force web",
        ] {
            assert_eq!(left(&files, command), ["VITE_A"], "{command}");
        }
        assert!(left(&files, "cd empty && vite build").is_empty());
        assert!(left(&files, "cd web && vite dev").is_empty());
    }

    #[test]
    fn a_folder_that_an_option_names_for_something_else_is_not_the_tools() {
        let files = [
            (".env", "VITE_A=base"),
            (".env.staging", "VITE_A=staging"),
            ("staging/.env", "VITE_A=other"),
            ("out/.env.production", "VITE_A=other"),
        ];
        assert_eq!(left(&files, "vite build --mode staging"), ["VITE_A"]);
        assert!(left(&files, "vite build --outDir out").is_empty());
    }

    #[test]
    fn a_vite_config_names_the_folder_of_its_env_files() {
        for (config, names) in [
            ("export default { envDir: 'web' }", vec!["VITE_A"]),
            ("export default { root: \"./web\" }", vec!["VITE_A"]),
            ("export default { root: 'web', envDir: '..' }", vec![]),
            ("export default { envDir: false }", vec![]),
            ("export default { envDir: dir, plugins: [] }", vec![]),
        ] {
            let files = [
                (".env", "VITE_A=base"),
                ("web/.env.production", "VITE_A=web"),
                ("vite.config.ts", config),
            ];
            assert_eq!(left(&files, "vite build"), names, "{config}");
        }
    }

    #[test]
    fn a_commands_own_env_files_decide_their_names_only() {
        let files = [
            (".env", "A=base\nB=base"),
            (".env.production", "A=production\nB=production"),
            ("prod.conf", "A=named"),
            ("my env", "B=named"),
        ];
        for (command, names) in [
            ("node --env-file=prod.conf app.js", vec!["A"]),
            ("node --env-file-if-exists 'my env' app.js", vec!["B"]),
            ("dotenv -e prod.conf -- node app.js", vec!["A"]),
            ("env-cmd -f prod.conf node app.js", vec!["A"]),
            ("dotenvx run -f prod.conf -- node app.js", vec!["A"]),
            ("tsx watch --env-file=prod.conf app.ts", vec!["A"]),
            (
                "node -r ./setup.cjs --import=x --env-file=prod.conf app.js",
                vec!["A"],
            ),
            ("dotenv run -f prod.conf -- node app.js", vec!["A"]),
            ("dotenv -e prod.conf -e .env -- node app.js", vec!["A"]),
            ("dotenv -e .env -e prod.conf -- node app.js", vec![]),
            ("node --env-file=prod.conf --env-file=.env app.js", vec![]),
            ("dotenv -c production -- node app.js", vec!["A", "B"]),
            ("node -e prod.conf", vec![]),
            ("grep -e prod.conf src", vec![]),
            ("node app.js --env-file=prod.conf", vec![]),
        ] {
            assert_eq!(left(&files, command), names, "{command}");
        }
    }

    #[test]
    fn a_file_that_cannot_be_read_leaves_every_name() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join(".env.production"), [0xff, 0xfe]).unwrap();
        std::fs::write(directory.path().join(".env.production.gpg"), [0xff]).unwrap();
        let candidates = HashMap::from([("A", "1")]);

        for command in ["next build", "nx build web"] {
            let left =
                names_left_to_tools(&candidates, directory.path(), directory.path(), command);
            assert!(left.is_empty(), "{command}");
        }
    }

    #[test]
    fn a_script_pattern_matches_parts_between_colons() {
        for (pattern, script, matches) in [
            ("build", "build", true),
            ("build:*", "build:web", true),
            ("build:*", "build:web:min", false),
            ("build:**", "build:web:min", true),
            ("build:*", "build", false),
            ("*", "test", true),
        ] {
            assert_eq!(
                script_pattern_matches(pattern, script),
                matches,
                "{pattern} {script}"
            );
        }
    }
}
