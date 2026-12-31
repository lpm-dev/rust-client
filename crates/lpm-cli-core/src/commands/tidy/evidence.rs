//! What shows that a dependency is used where the import scan can't see it.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use aho_corasick::AhoCorasick;
use lpm_common::LpmError;
use serde_json::Value;

use crate::commands::publish_common::normalize_relative_link_target;

const MAX_EVIDENCE_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// `package.json` fields that name packages for another reason than using
/// them, or can't name any. Tools keep their settings in the rest.
const MANIFEST_FIELDS: &[&str] = &[
    "author",
    "bin",
    "browser",
    "bugs",
    "bundleDependencies",
    "bundledDependencies",
    "catalog",
    "catalogs",
    "contributors",
    "cpu",
    "dependencies",
    "dependenciesMeta",
    "description",
    "devDependencies",
    "devEngines",
    "engines",
    "exports",
    "files",
    "funding",
    "homepage",
    "keywords",
    "license",
    "lpm",
    "main",
    "module",
    "name",
    "optionalDependencies",
    "os",
    "overrides",
    "packageManager",
    "peerDependencies",
    "peerDependenciesMeta",
    "pnpm",
    "private",
    "publishConfig",
    "repository",
    "resolutions",
    "scripts",
    "sideEffects",
    "type",
    "types",
    "typings",
    "version",
    "workspaces",
];

/// The tool settings `manifest` holds, as text. A tool usually keeps them
/// under its own name.
pub(super) fn manifest_tool_settings(manifest: &Value) -> String {
    let mut text = String::new();
    for (key, value) in manifest.as_object().into_iter().flatten() {
        if !MANIFEST_FIELDS.contains(&key.as_str()) {
            text.push_str(key);
            text.push('\n');
            text.push_str(&value.to_string());
            text.push('\n');
        }
    }
    // Bundlers load a file's replacement, which can be a package.
    let replacements = manifest.get("browser").and_then(Value::as_object);
    for replacement in replacements.into_iter().flatten().map(|(_, to)| to) {
        text.push_str(&replacement.to_string());
        text.push('\n');
    }
    text
}

/// How a file names a package it uses.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mention {
    /// Code and styles name it at the start of a string, or of a `url()`.
    StartsAString,
    /// Settings may name it anywhere.
    Anywhere,
}

/// Which of `names` a text names, in full. A name inside a longer one, such
/// as `node` in `node_modules`, isn't one.
pub(super) struct NameFinder {
    matcher: AhoCorasick,
}

impl NameFinder {
    pub(super) fn new<'a>(names: impl Iterator<Item = &'a str>) -> Result<Self, LpmError> {
        AhoCorasick::new(names)
            .map(|matcher| Self { matcher })
            .map_err(|error| {
                LpmError::Tidy(format!(
                    "failed to prepare dependency name matching: {error}"
                ))
            })
    }

    /// Calls `found` with the index of each name `text` holds anywhere.
    pub(super) fn find(&self, text: &str, found: impl FnMut(usize)) {
        self.find_as(text.as_bytes(), Mention::Anywhere, found);
    }

    fn find_as(&self, bytes: &[u8], mention: Mention, mut found: impl FnMut(usize)) {
        for matched in self.matcher.find_overlapping_iter(bytes) {
            let before = &bytes[..matched.start()];
            let after = &bytes[matched.end()..];
            let begins = match mention {
                Mention::StartsAString => starts_a_string(before),
                Mention::Anywhere => begins_a_name(before),
            };
            if begins && ends_a_name(after) {
                found(matched.pattern().as_usize());
            }
        }
    }
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'$')
}

fn begins_a_name(before: &[u8]) -> bool {
    match before {
        [.., b'/'] => {
            // `node_modules/name` names it; `@scope/name` is another package.
            let segment = before[..before.len() - 1]
                .rsplit(|byte| !is_name_byte(*byte) && *byte != b'@')
                .next()
                .unwrap_or_default();
            !segment.starts_with(b"@")
        }
        [.., byte] => !is_name_byte(*byte) && !matches!(byte, b'.' | b'@'),
        [] => true,
    }
}

fn starts_a_string(before: &[u8]) -> bool {
    // `~name` and `pkg:name` are how webpack and Sass spell a package in a
    // stylesheet.
    let before = before
        .strip_suffix(b"~")
        .or_else(|| before.strip_suffix(b"pkg:"))
        .unwrap_or(before);
    before
        .last()
        .is_some_and(|byte| matches!(byte, b'"' | b'\'' | b'`' | b'('))
}

fn ends_a_name(after: &[u8]) -> bool {
    match after {
        [byte, ..] if is_name_byte(*byte) => false,
        // `chart.js` is another package than `chart`.
        [b'.', next, ..] => !next.is_ascii_alphanumeric(),
        _ => true,
    }
}

/// A dependency and the commands it is known to provide.
pub(super) struct Candidate<'a> {
    pub(super) name: &'a str,
    pub(super) commands: Vec<&'a str>,
}

/// Which files of a package to read, beyond the ones the import scan covers.
#[derive(Clone, Copy)]
pub(super) enum Scope<'a> {
    /// The scan read this package's sources but for these, whose syntax its
    /// parser rejects.
    Unscanned { unparsed: &'a HashSet<PathBuf> },
    /// Nothing read this package's sources.
    EveryFile,
}

/// What a package's files show about each candidate.
pub(super) struct Evidence {
    pub(super) used: Vec<bool>,
    /// Files too large to read, which may use any of the others.
    pub(super) unread: Vec<PathBuf>,
}

/// With fewer files than this, one thread reads them.
const SEVERAL_THREADS_FILES: usize = 64;

/// A file that may name a candidate, and how.
struct EvidenceFile {
    relative: PathBuf,
    mention: Mention,
    is_tsconfig: bool,
    is_component: bool,
    runs_commands: bool,
    strip_shell_comments: bool,
}

/// Finds candidates in the files of a package, or of several in turn.
pub(super) struct CandidateScanner<'a> {
    candidates: Vec<Candidate<'a>>,
    finder: NameFinder,
    owners: Vec<(usize, bool)>,
    embedded_languages: Vec<(&'static [&'static [u8]], Vec<usize>)>,
}

impl<'a> CandidateScanner<'a> {
    pub(super) fn new(candidates: Vec<Candidate<'a>>) -> Result<Self, LpmError> {
        let mut patterns = Vec::new();
        let mut owners = Vec::new();
        for (index, candidate) in candidates.iter().enumerate() {
            patterns.push(candidate.name);
            owners.push((index, false));
            for command in &candidate.commands {
                patterns.push(command);
                owners.push((index, true));
            }
        }
        let finder = NameFinder::new(patterns.into_iter())?;
        let embedded_languages = EMBEDDED_LANGUAGES
            .iter()
            .filter_map(|(attributes, language)| {
                let compilers = compilers_of(language);
                let indices: Vec<usize> = candidates
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| compilers.contains(&c.name))
                    .map(|(i, _)| i)
                    .collect();
                (!indices.is_empty()).then_some((*attributes, indices))
            })
            .collect();
        Ok(Self {
            candidates,
            finder,
            owners,
            embedded_languages,
        })
    }

    /// Marks in `used` the candidates that the package's own files use, of
    /// the ones `wanted`. Returns how many files it read, and the ones too
    /// large to read.
    pub(super) fn scan(
        &self,
        project_dir: &Path,
        wanted: &[bool],
        scope: Scope<'_>,
        skip: &dyn Fn(&Path) -> bool,
        used: &[AtomicBool],
    ) -> Result<(usize, Vec<PathBuf>), LpmError> {
        let open = |index: usize| wanted[index] && !used[index].load(Ordering::Relaxed);
        if !(0..self.candidates.len()).any(open) {
            return Ok((0, Vec::new()));
        }
        let mut files = lpm_task::package_files::own_files(project_dir)?;
        files.retain(|relative| !skip(relative));
        if let Scope::Unscanned { unparsed } = scope
            && !unparsed.is_empty()
        {
            let missing: Vec<PathBuf> = {
                let present: HashSet<&Path> = files.iter().map(PathBuf::as_path).collect();
                unparsed
                    .iter()
                    .filter(|path| !skip(path) && !present.contains(path.as_path()))
                    .cloned()
                    .collect()
            };
            files.extend(missing);
        }
        let tsconfigs = tsconfigs_in_use(project_dir, &files);
        files.extend(tsconfigs.elsewhere);
        let files: Vec<EvidenceFile> = files
            .into_iter()
            .filter_map(|relative| {
                let extension = relative
                    .extension()
                    .and_then(|extension| extension.to_str())
                    .unwrap_or_default();
                self.mark(compilers_of(extension), wanted, used);
                let is_tsconfig = is_tsconfig(&relative)
                    || relative.is_absolute()
                    || tsconfigs.of_other_names.contains(&relative);
                let has_unseen_imports = || match scope {
                    Scope::Unscanned { unparsed } => unparsed.contains(&relative),
                    Scope::EveryFile => is_source_extension(extension),
                };
                let mention = if is_tsconfig {
                    Mention::Anywhere
                } else {
                    mention_in(&relative, extension)
                        .or_else(|| has_unseen_imports().then_some(Mention::StartsAString))?
                };
                Some(EvidenceFile {
                    mention,
                    is_tsconfig,
                    is_component: matches!(extension, "vue" | "svelte" | "astro"),
                    runs_commands: runs_commands(&relative, extension),
                    strip_shell_comments: is_git_hook(&relative)
                        || matches!(extension, "sh" | "bash" | "zsh"),
                    relative,
                })
            })
            .collect();
        let count = files.len();
        let read = |file: EvidenceFile| {
            let is_read = self.read(project_dir, &file, wanted, used)?;
            Ok::<_, LpmError>((!is_read).then_some(file.relative))
        };
        let unread: Vec<Option<PathBuf>> = if count < SEVERAL_THREADS_FILES {
            files.into_iter().map(read).collect::<Result<_, _>>()?
        } else {
            lpm_common::file_pool::map_files(files, |_| 0, || (), |(), file| read(file))?
        };
        Ok((count, unread.into_iter().flatten().collect()))
    }

    fn mark(&self, packages: &[&str], wanted: &[bool], used: &[AtomicBool]) {
        if packages.is_empty() {
            return;
        }
        for (index, candidate) in self.candidates.iter().enumerate() {
            if wanted[index] && packages.contains(&candidate.name) {
                used[index].store(true, Ordering::Relaxed);
            }
        }
    }

    /// Marks the candidates `file` uses, unless it is too large to read.
    fn read(
        &self,
        project_dir: &Path,
        file: &EvidenceFile,
        wanted: &[bool],
        used: &[AtomicBool],
    ) -> Result<bool, LpmError> {
        let path = project_dir.join(&file.relative);
        let content = match lpm_common::read_file_capped(&path, MAX_EVIDENCE_FILE_BYTES) {
            Ok(content) => content,
            Err(lpm_common::BoundedReadError::TooLarge { .. }) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        if file.is_component {
            for (attributes, compilers) in &self.embedded_languages {
                if compilers
                    .iter()
                    .any(|index| wanted[*index] && !used[*index].load(Ordering::Relaxed))
                    && attributes
                        .iter()
                        .any(|attribute| memchr::memmem::find(&content, attribute).is_some())
                {
                    for index in compilers.iter().filter(|index| wanted[**index]) {
                        used[*index].store(true, Ordering::Relaxed);
                    }
                }
            }
        }
        if file.is_tsconfig {
            for types in listed_types(&String::from_utf8_lossy(&content)) {
                self.mark(&[&types], wanted, used);
            }
        }
        let scan_bytes: std::borrow::Cow<'_, [u8]> = if file.strip_shell_comments {
            std::borrow::Cow::Owned(strip_shell_comment_lines(&content))
        } else {
            std::borrow::Cow::Borrowed(&content)
        };
        self.finder.find_as(&scan_bytes, file.mention, |pattern| {
            let (index, is_command) = self.owners[pattern];
            if wanted[index] && (!is_command || file.runs_commands) {
                used[index].store(true, Ordering::Relaxed);
            }
        });
        Ok(true)
    }
}

/// Which of `candidates` the package's own files use where the import scan
/// doesn't look: component files, stylesheets, tool settings, hidden
/// directories such as `.storybook`, and Git hooks.
pub(super) fn used_in_files(
    project_dir: &Path,
    candidates: Vec<Candidate<'_>>,
    scope: Scope<'_>,
    skip: &dyn Fn(&Path) -> bool,
) -> Result<Evidence, LpmError> {
    let used: Vec<AtomicBool> = candidates.iter().map(|_| AtomicBool::new(false)).collect();
    let wanted = vec![true; candidates.len()];
    let (_, unread) =
        CandidateScanner::new(candidates)?.scan(project_dir, &wanted, scope, skip, &used)?;
    Ok(Evidence {
        used: used.into_iter().map(AtomicBool::into_inner).collect(),
        unread,
    })
}

/// The languages a component file can hold a block of, by the attribute that
/// says so.
const EMBEDDED_LANGUAGES: &[(&[&[u8]], &str)] = &[
    (&[b"lang=\"scss\"", b"lang='scss'"], "scss"),
    (&[b"lang=\"sass\"", b"lang='sass'"], "sass"),
    (&[b"lang=\"less\"", b"lang='less'"], "less"),
    (&[b"lang=\"stylus\"", b"lang='stylus'"], "stylus"),
    (&[b"lang=\"pug\"", b"lang='pug'"], "pug"),
];

fn is_source_extension(extension: &str) -> bool {
    matches!(
        extension,
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts"
    )
}

fn is_tsconfig(relative: &Path) -> bool {
    relative
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            (name.starts_with("tsconfig") || name.starts_with("jsconfig"))
                && name.ends_with(".json")
        })
}

/// The TypeScript configs of a package beyond the files named like one.
#[derive(Default)]
struct Tsconfigs {
    of_other_names: HashSet<PathBuf>,
    /// The ones outside the package, in the same workspace, by their full
    /// path.
    elsewhere: Vec<PathBuf>,
}

/// The configs that a tsconfig among `files` references or extends, directly
/// or through another.
fn tsconfigs_in_use(project_dir: &Path, files: &[PathBuf]) -> Tsconfigs {
    let mut pending: Vec<PathBuf> = files
        .iter()
        .filter(|relative| is_tsconfig(relative))
        .cloned()
        .collect();
    let mut found = Tsconfigs::default();
    if pending.is_empty() {
        return found;
    }
    let known: HashSet<&PathBuf> = files.iter().collect();
    let mut seen: HashSet<PathBuf> = pending.iter().cloned().collect();
    let workspace_root = std::cell::LazyCell::new(|| {
        crate::workspace_discovery_cache::find_workspace_root(project_dir)
            .ok()
            .flatten()
            .and_then(|root| root.canonicalize().ok())
    });
    let elsewhere = |path: &Path| -> Option<PathBuf> {
        let path = path.canonicalize().ok().filter(|path| path.is_file())?;
        path.starts_with(workspace_root.as_ref()?).then_some(path)
    };
    while let Some(config_path) = pending.pop() {
        let Some(config) = lpm_common::read_text_file_capped(
            &project_dir.join(&config_path),
            MAX_EVIDENCE_FILE_BYTES,
        )
        .ok()
        .and_then(|text| crate::intelligence::parse_jsonc(&text)) else {
            continue;
        };
        let extends = match &config["extends"] {
            Value::Array(several) => several.iter().filter_map(Value::as_str).collect(),
            one => Vec::from_iter(one.as_str()),
        };
        let references = config["references"].as_array().into_iter().flatten();
        let folder = config_path.parent().unwrap_or(Path::new(""));
        for named in references
            .filter_map(|reference| reference["path"].as_str())
            .chain(extends.into_iter().filter(|path| path.starts_with('.')))
        {
            let spellings = |target: PathBuf| {
                let mut with_extension = target.clone().into_os_string();
                with_extension.push(".json");
                [
                    target.join("tsconfig.json"),
                    PathBuf::from(with_extension),
                    target,
                ]
            };
            let inside = normalize_relative_link_target(folder, Path::new(named))
                .filter(|_| folder.is_relative())
                .and_then(|target| {
                    spellings(target)
                        .into_iter()
                        .find(|candidate| known.contains(candidate))
                });
            let target = inside.or_else(|| {
                spellings(project_dir.join(folder).join(named))
                    .iter()
                    .find_map(|candidate| elsewhere(candidate))
            });
            let Some(target) = target else {
                continue;
            };
            if seen.insert(target.clone()) {
                if target.is_absolute() {
                    found.elsewhere.push(target.clone());
                } else if !is_tsconfig(&target) {
                    found.of_other_names.insert(target.clone());
                }
                pending.push(target);
            }
        }
    }
    found
}

/// The `@types` packages a tsconfig asks for in `compilerOptions.types`.
fn listed_types(tsconfig: &str) -> Vec<String> {
    crate::intelligence::parse_jsonc(tsconfig)
        .as_ref()
        .and_then(|config| config.pointer("/compilerOptions/types"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(|entry| match entry.strip_prefix('@') {
            Some(scoped) => {
                let mut parts = scoped.split('/');
                Some(format!("@types/{}__{}", parts.next()?, parts.next()?))
            }
            None => entry
                .split('/')
                .next()
                .map(|package| format!("@types/{package}")),
        })
        .collect()
}

fn strip_shell_comment_lines(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for (line_index, line) in bytes.split_inclusive(|&b| b == b'\n').enumerate() {
        if line_index == 0 && line.starts_with(b"#!") {
            out.extend_from_slice(line);
            continue;
        }
        let trimmed = line.iter().copied().find(|b| !matches!(b, b' ' | b'\t'));
        if trimmed == Some(b'#') {
            out.push(b'\n');
            continue;
        }
        // Strip unquoted trailing `# comment` (preceded by whitespace) so
        // comments like `# enable debug output` do not mark `debug` as used.
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        let mut cut = line.len();
        for (i, &b) in line.iter().enumerate() {
            if escaped {
                escaped = false;
                continue;
            }
            match b {
                b'\\' if !in_single => escaped = true,
                b'\'' if !in_double => in_single = !in_single,
                b'"' if !in_single => in_double = !in_double,
                b'#' if !in_single
                    && !in_double
                    && (i == 0 || matches!(line[i - 1], b' ' | b'\t')) =>
                {
                    cut = i;
                    break;
                }
                _ => {}
            }
        }
        out.extend_from_slice(&line[..cut]);
        if cut < line.len() && line.ends_with(b"\n") {
            out.push(b'\n');
        }
    }
    out
}

/// Whether a file mostly lists commands to run, so a package's command in it
/// is a use of the package.
fn runs_commands(relative: &Path, extension: &str) -> bool {
    is_git_hook(relative)
        || matches!(
            extension,
            "yaml" | "yml" | "sh" | "bash" | "zsh" | "ps1" | "cmd" | "bat"
        )
        || relative
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(is_command_file)
}

fn is_git_hook(relative: &Path) -> bool {
    relative.starts_with(".husky") && !relative.starts_with(".husky/_")
}

fn is_command_file(name: &str) -> bool {
    matches!(
        name,
        "Dockerfile" | "Containerfile" | "Makefile" | "Procfile" | "justfile" | "Justfile"
    )
}

/// Packages that another declared package loads by itself, with those that do.
/// Nothing in a project has to name them.
const COMPANIONS: &[(&str, &[&str])] = &[
    ("@jest/globals", &["jest"]),
    ("@vitest/coverage-istanbul", &["vitest"]),
    ("@vitest/coverage-v8", &["vitest"]),
    ("@vitest/ui", &["vitest"]),
    ("better-sqlite3", DATABASE_LIBRARIES),
    ("happy-dom", &["vitest"]),
    ("jest-environment-jsdom", &["jest"]),
    ("jsdom", &["vitest"]),
    ("lightningcss", &["vite"]),
    ("mysql", DATABASE_LIBRARIES),
    ("mysql2", DATABASE_LIBRARIES),
    ("oracledb", DATABASE_LIBRARIES),
    ("pg", DATABASE_LIBRARIES),
    ("pg-hstore", DATABASE_LIBRARIES),
    ("pg-query-stream", DATABASE_LIBRARIES),
    ("react", &["next", "expo", "react-scripts"]),
    ("react-dom", &["next", "react-scripts", "@storybook/react"]),
    ("sharp", &["next", "astro"]),
    ("sqlite3", DATABASE_LIBRARIES),
    ("tedious", DATABASE_LIBRARIES),
    ("terser", &["vite"]),
    ("tslib", &["typescript"]),
    ("webpack-dev-server", &["webpack", "webpack-cli"]),
];

/// Libraries that load the driver of the database they are configured for.
const DATABASE_LIBRARIES: &[&str] = &[
    "@mikro-orm/core",
    "drizzle-orm",
    "knex",
    "kysely",
    "objection",
    "sequelize",
    "typeorm",
];

/// Whether one of the `declared` packages loads `name` by itself.
pub(super) fn is_loaded_by_another(name: &str, declared: &HashSet<&str>) -> bool {
    COMPANIONS
        .binary_search_by_key(&name, |(companion, _)| companion)
        .is_ok_and(|index| {
            COMPANIONS[index]
                .1
                .iter()
                .any(|host| declared.contains(host))
        })
}

/// The packages that build tools load by themselves for a kind of file.
fn compilers_of(extension: &str) -> &'static [&'static str] {
    match extension {
        "scss" | "sass" => &["sass", "sass-embedded", "node-sass"],
        "less" => &["less"],
        "styl" | "stylus" => &["stylus"],
        "pug" | "jade" => &["pug"],
        "vue" => &["vue"],
        "svelte" => &["svelte"],
        "astro" => &["astro"],
        _ => &[],
    }
}

fn mention_in(relative: &Path, extension: &str) -> Option<Mention> {
    let name = relative.file_name()?.to_str()?;
    match extension {
        "vue" | "svelte" | "astro" | "mdx" | "html" | "htm" | "css" | "scss" | "sass" | "less"
        | "styl" | "stylus" | "pcss" | "postcss" => return Some(Mention::StartsAString),
        _ => {}
    }
    let mut depth = 0usize;
    let mut hidden = false;
    for part in relative.components() {
        depth += 1;
        if !hidden && part.as_os_str().as_encoded_bytes().first().copied() == Some(b'.') {
            hidden = true;
        }
    }
    match extension {
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts" => {
            // The scan covers their imports, but doesn't enter hidden folders.
            // A tool's own settings also name plugins as strings or keys.
            if name.contains(".config.") || name.contains("rc.") {
                Some(Mention::Anywhere)
            } else {
                hidden.then_some(Mention::StartsAString)
            }
        }
        "json" | "jsonc" | "json5" | "yaml" | "yml" | "toml" => {
            let is_settings =
                depth == 1 || hidden || name.contains("config") || name.contains("rc.");
            (is_settings && !names_packages_without_using_them(name)).then_some(Mention::Anywhere)
        }
        "sh" | "bash" | "zsh" | "ps1" | "cmd" | "bat" => Some(Mention::Anywhere),
        _ => (is_command_file(name)
            || is_git_hook(relative)
            || (depth == 1 && name.starts_with('.') && name.ends_with("rc")))
        .then_some(Mention::Anywhere),
    }
}

/// Manifests, lockfiles and lists of findings to ignore.
fn names_packages_without_using_them(name: &str) -> bool {
    matches!(
        name,
        "package.json"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "pnpm-lock.yaml"
            | "pnpm-workspace.yaml"
            | "lpm.json"
            | "lpm.toml"
            | "lpm-sources.json"
            | "deno.lock"
            | "renovate.json"
            | "renovate.json5"
            | ".renovaterc.json"
            | "dependabot.yml"
            | "dependabot.yaml"
    )
}

/// Commands that packages are known to provide, with those packages, any one
/// of which is enough.
const KNOWN_COMMANDS: &[(&str, &[&str])] = &[
    ("astro", &["astro"]),
    ("biome", &["@biomejs/biome"]),
    ("c8", &["c8"]),
    ("changeset", &["@changesets/cli"]),
    ("commitlint", &["@commitlint/cli"]),
    ("concurrently", &["concurrently"]),
    ("cross-env", &["cross-env"]),
    ("cypress", &["cypress"]),
    ("dotenv", &["dotenv-cli"]),
    ("drizzle-kit", &["drizzle-kit"]),
    ("esbuild", &["esbuild"]),
    ("eslint", &["eslint"]),
    ("expo", &["expo"]),
    ("husky", &["husky"]),
    ("jest", &["jest", "jest-cli"]),
    ("lint-staged", &["lint-staged"]),
    ("mocha", &["mocha"]),
    ("nest", &["@nestjs/cli"]),
    ("next", &["next"]),
    ("nodemon", &["nodemon"]),
    ("npm-run-all", &["npm-run-all", "npm-run-all2"]),
    ("nuxi", &["nuxi", "nuxt"]),
    ("nuxt", &["nuxt"]),
    ("nx", &["nx"]),
    ("nyc", &["nyc"]),
    ("oxlint", &["oxlint"]),
    ("parcel", &["parcel"]),
    ("patch-package", &["patch-package"]),
    ("playwright", &["@playwright/test", "playwright"]),
    ("postcss", &["postcss-cli"]),
    ("prettier", &["prettier"]),
    ("prisma", &["prisma"]),
    ("publint", &["publint"]),
    ("react-router", &["@react-router/dev"]),
    ("react-scripts", &["react-scripts"]),
    ("remix", &["@remix-run/dev"]),
    ("rimraf", &["rimraf"]),
    ("rollup", &["rollup"]),
    ("run-p", &["npm-run-all", "npm-run-all2"]),
    ("run-s", &["npm-run-all", "npm-run-all2"]),
    ("size-limit", &["size-limit"]),
    ("start-server-and-test", &["start-server-and-test"]),
    ("storybook", &["storybook"]),
    ("stylelint", &["stylelint"]),
    ("svelte-check", &["svelte-check"]),
    ("svelte-kit", &["@sveltejs/kit"]),
    ("ts-node", &["ts-node"]),
    ("tsc", &["typescript"]),
    ("tsdown", &["tsdown"]),
    ("tsup", &["tsup"]),
    ("tsx", &["tsx"]),
    ("turbo", &["turbo"]),
    ("vite", &["vite", "vite-plus", "rolldown-vite"]),
    ("vitest", &["vitest"]),
    ("vue-tsc", &["vue-tsc"]),
    ("wait-on", &["wait-on"]),
    ("webpack", &["webpack-cli", "webpack"]),
    ("wrangler", &["wrangler"]),
];

/// The packages that provide `command`, the usual one first.
pub(super) fn providers_of_command(command: &str) -> Option<&'static [&'static str]> {
    KNOWN_COMMANDS
        .binary_search_by_key(&command, |(name, _)| name)
        .ok()
        .map(|index| KNOWN_COMMANDS[index].1)
}

/// The commands `package` is known to provide.
pub(super) fn commands_of(package: &str) -> Vec<&'static str> {
    KNOWN_COMMANDS
        .iter()
        .filter(|(_, providers)| providers.contains(&package))
        .map(|(command, _)| *command)
        .collect()
}

/// The programs a script starts itself. What a package runner, such as `npx`,
/// is asked to run isn't among them: it fetches its own.
pub(super) fn started_programs(script: &str) -> Vec<String> {
    let mut programs = Vec::new();
    for command in lpm_runner::shell_words::all_commands(script) {
        for word in command {
            if lpm_runner::shell_words::is_assignment(&word) {
                continue;
            }
            // It starts the program after its assignments.
            let goes_on = word == "cross-env";
            programs.push(word);
            if !goes_on {
                break;
            }
        }
    }
    programs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(names: &[&str], text: &str, mention: Mention) -> Vec<String> {
        let mut found = Vec::new();
        NameFinder::new(names.iter().copied()).unwrap().find_as(
            text.as_bytes(),
            mention,
            |index| {
                found.push(names[index].to_string());
            },
        );
        found.sort_unstable();
        found.dedup();
        found
    }

    #[test]
    fn a_name_inside_a_longer_name_is_not_that_name() {
        for text in [
            "node_modules",
            "foo-node",
            "node-fetch",
            "@acme/node",
            "node.js",
            "$node",
        ] {
            assert!(
                found(&["node"], text, Mention::Anywhere).is_empty(),
                "{text}"
            );
        }
        for text in [
            "node",
            "\"node\"",
            "[node, x]",
            "node/register",
            "node_modules/node/x",
            "- node\n",
            "node.",
        ] {
            assert_eq!(
                found(&["node"], text, Mention::Anywhere),
                ["node"],
                "{text}"
            );
        }
    }

    #[test]
    fn code_names_a_package_only_at_the_start_of_a_string() {
        for text in [
            "import x from \"dayjs\"",
            "import('dayjs/plugin/utc')",
            "@import '~dayjs/x.css'",
            "url(dayjs/x.css)",
            "`dayjs`",
        ] {
            assert_eq!(
                found(&["dayjs"], text, Mention::StartsAString),
                ["dayjs"],
                "{text}"
            );
        }
        for text in ["<p>dayjs is small</p>", "const dayjs = 1", "'./dayjs'"] {
            assert!(
                found(&["dayjs"], text, Mention::StartsAString).is_empty(),
                "{text}"
            );
        }
    }

    #[test]
    fn manifest_settings_leave_out_fields_that_only_list_packages() {
        let settings = manifest_tool_settings(&serde_json::json!({
            "dependencies": {"listed": "1"},
            "overrides": {"pinned": "1"},
            "prettier": "@company/prettier-config",
            "jest": {"preset": "ts-jest"},
        }));

        assert!(settings.contains("@company/prettier-config") && settings.contains("ts-jest"));
        assert!(!settings.contains("listed") && !settings.contains("pinned"));
    }

    #[test]
    fn known_names_are_sorted_for_the_search() {
        assert!(KNOWN_COMMANDS.is_sorted_by_key(|(name, _)| name));
        assert!(COMPANIONS.is_sorted_by_key(|(name, _)| name));
        assert_eq!(providers_of_command("tsc"), Some(["typescript"].as_slice()));
    }

    #[test]
    fn started_programs_are_the_first_word_of_each_command() {
        for (script, programs) in [
            ("eslint . && tsc -p .", vec!["eslint", "tsc"]),
            ("NODE_ENV=test jest | tee log", vec!["jest", "tee"]),
            (
                "cross-env A=1 B=2 webpack --config eslint",
                vec!["cross-env", "webpack"],
            ),
            ("npx eslint .", vec!["npx"]),
        ] {
            assert_eq!(started_programs(script), programs, "{script}");
        }
    }

    #[test]
    fn evidence_detects_shell_scripts_ignores_comments_and_ast_detects_runtime_plugin_hooks() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("scripts")).unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("scripts/build.sh"),
            "#!/usr/bin/env bash\n# enable debug output\nesbuild src/index.ts --bundle # unused-pkg\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/server.js"),
            "import { createRequire as cr } from 'node:module';\nlet req; req = cr(import.meta.url);\nreq('lodash');\nrequire['resolve']('chalk');\napp.set('view engine', 'ejs');\nconst logger = pino({ transport: { target: 'pino-pretty' } });\n",
        )
        .unwrap();

        let candidates = vec![
            Candidate {
                name: "esbuild",
                commands: vec!["esbuild"],
            },
            Candidate {
                name: "debug",
                commands: vec![],
            },
            Candidate {
                name: "unused-pkg",
                commands: vec![],
            },
        ];
        let unparsed = HashSet::new();
        let evidence = used_in_files(
            dir.path(),
            candidates,
            Scope::Unscanned {
                unparsed: &unparsed,
            },
            &|_| false,
        )
        .unwrap();
        assert_eq!(evidence.used, vec![true, false, false]);

        let (ast_imports, _) =
            lpm_ast::scan_dependency_imports_checked(dir.path(), None, &[], None).unwrap();
        let ast_pkgs: HashSet<&str> = ast_imports
            .iter()
            .filter_map(|imp| imp.package_name.as_deref())
            .collect();
        assert!(ast_pkgs.contains("ejs"), "expected ejs in {ast_pkgs:?}");
        assert!(
            ast_pkgs.contains("pino-pretty"),
            "expected pino-pretty in {ast_pkgs:?}"
        );
        assert!(
            ast_pkgs.contains("lodash"),
            "expected lodash in {ast_pkgs:?}"
        );
        assert!(ast_pkgs.contains("chalk"), "expected chalk in {ast_pkgs:?}");
    }

    #[test]
    fn shell_evidence_preserves_shebang_executables_while_stripping_comments() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("scripts")).unwrap();
        std::fs::write(
            dir.path().join("scripts/run.sh"),
            "#!/usr/bin/env -S dotenv -e .env -- bash\n# debug comment\n#!tsx-on-line-3\necho ok\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("scripts/exec.sh"),
            "#!/usr/bin/env tsx\n# comment mentioning prettier\n",
        )
        .unwrap();

        let candidates = vec![
            Candidate {
                name: "dotenv-cli",
                commands: vec!["dotenv"],
            },
            Candidate {
                name: "tsx",
                commands: vec!["tsx"],
            },
            Candidate {
                name: "debug",
                commands: vec![],
            },
            Candidate {
                name: "prettier",
                commands: vec!["prettier"],
            },
        ];
        let unparsed = HashSet::new();
        let evidence = used_in_files(
            dir.path(),
            candidates,
            Scope::Unscanned {
                unparsed: &unparsed,
            },
            &|_| false,
        )
        .unwrap();
        assert_eq!(evidence.used, vec![true, true, false, false]);
    }
}
