//! The checks that stand in for the entry-point checks when `lpm add`
//! copies a JavaScript package's files into a project: they read its
//! lpm.config.json and the files its rules copy for any answers.

use super::{JS_LANGUAGES, Package, SourceScope, TS_LANGUAGES, is_javascript, lean_install_points};
use crate::quality::{Context, Results, SourceConfigFile, js_api, markdown, npm};
use lpm_source_config::{
    DependencyKind, Selection, Severity, SourceConfig, TemplateFile, destination, fallback_copies,
    import_alias_prefix, rule_sources,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// The most files the rules may select in all, a file once for each rule
/// that selects it, before the checks stop reading the package.
const MAX_SELECTED: usize = 1_000_000;

pub(super) fn run(context: &Context<'_>, json: &Value, results: &mut Results) {
    let copied = Copied::read(context, json);
    let package = Package::new(context, json).within(SourceScope {
        alias: copied.alias.clone(),
        copied: copied.files.keys().cloned().collect(),
    });
    source_config(context, &copied, results);
    readme_example(&package, &copied, results);
    api_docs(&package, &copied, results);
    typed_sources(&copied, results);
    declared_imports(&package, &copied, results);
    delivered_tests(&copied, results);
    lean_install(json, &copied, results);
}

/// What `lpm add` copies of the package, for any answers.
struct Copied {
    /// The lpm.config.json; `None` without one, or when `lpm add` refuses
    /// the package's sources.
    config: Option<SourceConfig>,
    /// Why `lpm add` refuses the package's sources, when it does.
    refused: Option<String>,
    /// Each file it copies for some answers, by its path in the package,
    /// with every place it lands in the install folder.
    files: BTreeMap<String, Vec<String>>,
    /// The files each rule copies, by the rule's index.
    rule_sources: Vec<Vec<String>>,
    /// The archive's files, as the config's rules select them.
    paths: BTreeSet<String>,
    /// The prefix the package's imports of its own files start with.
    alias: Option<String>,
}

impl Copied {
    fn read(context: &Context<'_>, json: &Value) -> Self {
        let mut copied = Self {
            config: None,
            refused: None,
            files: BTreeMap::new(),
            rule_sources: Vec::new(),
            paths: context.archive.paths().map(str::to_string).collect(),
            alias: None,
        };
        match context.source_config {
            Some(SourceConfigFile::Unreadable(reason)) => {
                copied.refused = Some(reason.clone());
                return copied;
            }
            Some(SourceConfigFile::Json(document)) => {
                let read = lpm_source_config::validate(document)
                    .map_err(|error| format!("it isn't a valid lpm.config.json: {error}"))
                    .and_then(|()| {
                        SourceConfig::from_validated(document.clone())
                            .map_err(|error| error.to_string())
                    });
                match read {
                    Ok(config) => copied.config = Some(config),
                    Err(reason) => {
                        copied.refused = Some(reason);
                        return copied;
                    }
                }
            }
            None => {}
        }
        copied.alias = copied
            .config
            .as_ref()
            .and_then(|config| config.import_alias.as_deref())
            .and_then(import_alias_prefix);
        if let Some(rules) = copied
            .config
            .as_ref()
            .and_then(|config| config.files.as_deref())
        {
            let mut selected = 0usize;
            let mut rule_sources_by_index = Vec::with_capacity(rules.len());
            for rule in rules {
                let sources = rule_sources(rule, &copied.paths);
                selected += sources.len();
                if selected > MAX_SELECTED {
                    copied.refused = Some(format!(
                        "its rules select more than {MAX_SELECTED} files in all, more than the \
                         checks read"
                    ));
                    copied.files.clear();
                    copied.config = None;
                    return copied;
                }
                for source in &sources {
                    let target = destination(&rule.src, rule.dest.as_deref(), source);
                    let targets = copied.files.entry(normal_path(source)).or_default();
                    if !targets.contains(&target) {
                        targets.push(target);
                    }
                }
                rule_sources_by_index.push(sources);
            }
            copied.rule_sources = rule_sources_by_index;
            return copied;
        }
        match json
            .get("lpm")
            .and_then(|lpm| lpm.get("source"))
            .and_then(Value::as_str)
        {
            Some(source) => copied.read_legacy_source(source),
            None => {
                for path in &copied.paths {
                    if fallback_copies(path) {
                        copied.files.insert(path.clone(), vec![path.clone()]);
                    }
                }
            }
        }
        copied
    }

    /// What `lpm.source` names: the whole package for `.`, a file, or a
    /// folder's files, without the fallback's exclusions.
    fn read_legacy_source(&mut self, source: &str) {
        let source = normal_path(&source.replace('\\', "/"));
        if source.split('/').any(|segment| segment == "..") {
            self.refused = Some(format!("lpm.source '{source}' leaves the package"));
            return;
        }
        if self.paths.contains(&source) {
            let name = source.rsplit('/').next().unwrap_or(&source).to_string();
            self.files.insert(source, vec![name]);
            return;
        }
        let prefix = if source.is_empty() {
            String::new()
        } else {
            format!("{source}/")
        };
        for path in self
            .paths
            .range(prefix.clone()..)
            .take_while(|path| path.starts_with(&prefix))
        {
            self.files
                .insert(path.clone(), vec![path[prefix.len()..].to_string()]);
        }
        if self.files.is_empty() {
            self.refused = Some(format!(
                "lpm.source '{source}' names no file or folder in the package"
            ));
        }
    }

    /// The JavaScript and TypeScript files it copies, tests and
    /// declarations aside.
    fn code(&self) -> impl Iterator<Item = &str> {
        self.files
            .keys()
            .map(String::as_str)
            .filter(|path| is_code(path) && !crate::behavioral::roles::is_test_path(path))
    }
}

fn normal_path(path: &str) -> String {
    path.split('/')
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn is_code(path: &str) -> bool {
    npm::is_typescript_source(path) || is_javascript(path)
}

/// Whether `name` is a package name npm accepts today: `name` or
/// `@scope/name`, each part starting with a letter or digit, then letters,
/// digits, `-`, `.` and `_`.
fn is_package_name(name: &str) -> bool {
    let part = |part: &str| {
        part.bytes()
            .next()
            .is_some_and(|first| first.is_ascii_alphanumeric())
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
    };
    name.len() <= 214
        && match name.strip_prefix('@') {
            Some(scoped) => scoped
                .split_once('/')
                .is_some_and(|(scope, rest)| part(scope) && part(rest)),
            None => part(name),
        }
}

/// The package a dependency specification names, read as `lpm add` reads
/// it, or why it refuses the specification: a name that isn't a package's,
/// or a version token that is a catalog reference or a source other than a
/// registry.
fn dependency_name(spec: &str) -> Result<String, String> {
    let at = match spec.strip_prefix('@') {
        Some(rest) => rest.find('@').map(|at| at + 1),
        None => spec.find('@'),
    };
    let (name, token) = match at {
        Some(at) => (&spec[..at], Some(&spec[at + 1..])),
        None => (spec, None),
    };
    if !is_package_name(name) {
        return Err(format!("'{spec}' names no package"));
    }
    let Some(token) = token.filter(|token| !token.is_empty() && *token != "*") else {
        return Ok(name.to_string());
    };
    if lpm_semver::Version::parse(token).is_ok() || lpm_semver::VersionReq::parse(token).is_ok() {
        return Ok(name.to_string());
    }
    if token.starts_with("workspace:")
        || token.trim().starts_with("catalog:")
        || token.contains([':', '/', '\\'])
        || matches!(token, "." | "..")
    {
        return Err(format!("'{spec}' must come from a registry"));
    }
    Ok(name.to_string())
}

fn source_config(context: &Context<'_>, copied: &Copied, results: &mut Results) {
    if let Some(reason) = &copied.refused {
        results.fail("source-config", format!("lpm add refuses it: {reason}"));
        return;
    }
    let Some(config) = &copied.config else {
        results.fail(
            "source-config",
            "No lpm.config.json: lpm add copies the package's files with no questions or dependencies",
        );
        return;
    };
    let archive = &context.archive;
    let problems = lpm_source_config::check(
        config,
        &copied.paths,
        dependency_name,
        |path| {
            archive
                .retained(path)
                .map_or(TemplateFile::Binary, TemplateFile::Text)
        },
        true,
    );
    let errors: Vec<&str> = problems
        .iter()
        .filter(|problem| problem.severity == Severity::Error)
        .map(|problem| problem.message.as_str())
        .collect();
    match errors.as_slice() {
        [] => results.pass(
            "source-config",
            "lpm.config.json passes the checks lpm publish runs",
        ),
        [only] => results.fail("source-config", format!("lpm publish refuses it: {only}")),
        [first, rest @ ..] => results.fail(
            "source-config",
            format!(
                "lpm publish refuses it: {first}, and {} more problem{}",
                rest.len(),
                if rest.len() == 1 { "" } else { "s" }
            ),
        ),
    }
}

/// A path without its JavaScript or TypeScript extension: how an import
/// names a module.
fn import_path(path: &str) -> &str {
    [".tsx", ".mts", ".cts", ".ts", ".jsx", ".mjs", ".cjs", ".js"]
        .iter()
        .find_map(|extension| path.strip_suffix(extension))
        .unwrap_or(path)
}

/// The copied modules by the paths an import can end with: each
/// destination without its extension, and a folder for its index file. A
/// path a template fills can't be named before it's filled.
fn modules_by_import_path(copied: &Copied) -> HashMap<&str, Vec<&str>> {
    let mut modules: HashMap<&str, Vec<&str>> = HashMap::new();
    for (source, targets) in &copied.files {
        if !is_code(source) {
            continue;
        }
        for target in targets {
            if target.contains("__lpm_") {
                continue;
            }
            let named = import_path(target);
            let folder = named.strip_suffix("/index");
            for key in std::iter::once(named).chain(folder) {
                let sources = modules.entry(key).or_default();
                if !sources.contains(&source.as_str()) {
                    sources.push(source);
                }
            }
        }
    }
    modules
}

/// The copied modules a README import names, by the longest match of the
/// end of its path, or none for an import of another package.
fn named_modules<'m>(
    specifier: &str,
    alias: Option<&str>,
    modules: &'m HashMap<&str, Vec<&str>>,
) -> Option<&'m [&'m str]> {
    let mut path = specifier;
    if let Some(rest) = alias.and_then(|alias| path.strip_prefix(alias)) {
        path = rest;
    } else if path.starts_with("./") || path.starts_with("../") {
        while let Some(rest) = path.strip_prefix("./").or_else(|| path.strip_prefix("../")) {
            path = rest;
        }
    } else if imported_package(path, None).is_some() {
        return None;
    }
    let mut path = import_path(path);
    loop {
        if let Some(found) = modules.get(path) {
            return Some(found.as_slice());
        }
        path = path.split_once('/')?.1;
    }
}

fn readme_example(package: &Package<'_>, copied: &Copied, results: &mut Results) {
    let Some(text) = package.context.readme_text() else {
        results.fail("readme-example", "No README");
        return;
    };
    let modules = modules_by_import_path(copied);
    let alias = copied.alias.as_deref();
    let readme = markdown::Readme::parse(text);
    let imports: Vec<(js_api::ExampleImport, &[&str])> = readme
        .blocks
        .iter()
        .filter_map(|block| {
            let typescript = TS_LANGUAGES.contains(&block.language.as_str());
            (typescript || JS_LANGUAGES.contains(&block.language.as_str())).then(|| {
                js_api::example_imports_where(block.body, typescript, |specifier| {
                    named_modules(specifier, alias, &modules).is_some()
                })
            })
        })
        .flatten()
        .filter_map(|import| {
            named_modules(&import.specifier, alias, &modules).map(|sources| (import, sources))
        })
        .collect();
    if imports.is_empty() {
        results.fail(
            "readme-example",
            "No js or ts code block in the README imports a file lpm add copies",
        );
        return;
    }
    for (import, sources) in &imports {
        let sets: Vec<_> = sources
            .iter()
            .map(|source| package.export_set(source))
            .collect();
        let exported = |name: &str| sets.iter().any(|set| set.names.contains_key(name));
        let problem = match &import.names {
            None if sets.iter().all(|set| set.names.is_empty()) => Some(format!(
                "{} exports nothing the example could use",
                import.specifier
            )),
            None => None,
            Some(names) => names.iter().find(|name| !exported(name)).map(|missing| {
                if sets.iter().any(|set| set.incomplete) {
                    format!(
                        "The example imports {missing} from {}, which couldn't be confirmed",
                        import.specifier
                    )
                } else {
                    format!(
                        "The example imports {missing}, which {} doesn't export",
                        import.specifier
                    )
                }
            }),
        };
        if let Some(problem) = problem {
            results.score("readme-example", 2, problem);
            return;
        }
    }
    results.pass(
        "readme-example",
        "The README imports files lpm add copies, using names they export",
    );
}

fn api_docs(package: &Package<'_>, copied: &Copied, results: &mut Results) {
    if let Some(reason) = &copied.refused {
        results.fail("api-docs", format!("lpm add refuses the package: {reason}"));
        return;
    }
    let files: Vec<String> = copied.code().map(str::to_string).collect();
    if files.is_empty() {
        results.fail(
            "api-docs",
            "lpm add copies no JavaScript or TypeScript to read the exports of",
        );
        return;
    }
    super::score_api_docs(package, &files, "files lpm add copies", results);
}

fn typed_sources(copied: &Copied, results: &mut Results) {
    if let Some(reason) = &copied.refused {
        results.fail(
            "typed-sources",
            format!("lpm add refuses the package: {reason}"),
        );
        return;
    }
    let code: Vec<&str> = copied.code().collect();
    if code.is_empty() {
        results.pass("typed-sources", "lpm add copies no JavaScript to type");
        return;
    }
    // A declaration types a JavaScript file where both land in the project.
    let landed: HashSet<&str> = copied
        .files
        .values()
        .flatten()
        .map(String::as_str)
        .collect();
    let typed = code
        .iter()
        .filter(|path| {
            npm::is_typescript_source(path)
                || copied.files[**path].iter().any(|target| {
                    npm::declaration_candidates(target)
                        .iter()
                        .any(|declaration| {
                            npm::is_declaration(declaration)
                                && landed.contains(declaration.as_str())
                        })
                })
        })
        .count();
    let total = code.len();
    let points = if typed == total {
        10
    } else if typed * 2 >= total {
        5
    } else {
        0
    };
    results.score(
        "typed-sources",
        points,
        format!("{typed} of {total} copied files are TypeScript or come with declarations"),
    );
}

/// The package an import names, or `None` for one that names a file, a
/// Node.js built-in, a subpath import, a URL, or a path through an alias
/// such as `@/` or `~/`, which no package name can be.
fn imported_package<'s>(specifier: &'s str, alias: Option<&str>) -> Option<&'s str> {
    if specifier.starts_with(['.', '/', '#'])
        || specifier.contains(':')
        || alias.is_some_and(|alias| specifier.starts_with(alias))
        || lpm_common::node_builtins::is_node_builtin(specifier)
    {
        return None;
    }
    let mut segments = specifier.splitn(3, '/');
    let first = segments.next()?;
    let end = if first.starts_with('@') {
        first.len() + 1 + segments.next()?.len()
    } else {
        first.len()
    };
    let name = &specifier[..end];
    is_package_name(name).then_some(name)
}

/// The packages `lpm add` can install from a config for some answers: its
/// `dependencies` and `devDependencies` maps, and the lists of rules that
/// copy a file; or, when it declares none, the package.json dependencies
/// and peers it falls back to.
fn installable_packages(config: &SourceConfig, json: &Value, copied: &Copied) -> HashSet<String> {
    if !config.declares_dependencies() {
        return ["dependencies", "peerDependencies"]
            .into_iter()
            .filter_map(|field| npm::object(json, field))
            .flat_map(|entries| entries.keys().cloned())
            .collect();
    }
    let maps = [&config.dependencies, &config.dev_dependencies]
        .into_iter()
        .flatten()
        .flat_map(|map| map.values())
        .flat_map(|branches| branches.values())
        .flatten();
    let rules = config
        .files
        .iter()
        .flatten()
        .zip(&copied.rule_sources)
        .filter(|(_, sources)| !sources.is_empty())
        .flat_map(|(rule, _)| {
            rule.dependencies
                .iter()
                .chain(rule.dev_dependencies.iter())
                .flatten()
        });
    maps.chain(rules)
        .filter_map(|spec| dependency_name(spec).ok())
        .collect()
}

fn declared_imports(package: &Package<'_>, copied: &Copied, results: &mut Results) {
    if let Some(reason) = &copied.refused {
        results.fail(
            "declared-imports",
            format!(
                "lpm add refuses the package, so it installs nothing the files import: {reason}"
            ),
        );
        return;
    }
    let mut imported = BTreeSet::new();
    let mut unread = 0usize;
    for path in copied.code() {
        let Some(facts) = package.facts(path) else {
            if package.context.archive.over_read_limit(path) {
                unread += 1;
            }
            continue;
        };
        imported.extend(
            facts
                .imports
                .iter()
                .filter_map(|specifier| imported_package(specifier, copied.alias.as_deref()))
                .map(str::to_string),
        );
    }
    let installable = copied.config.as_ref().map_or_else(HashSet::new, |config| {
        installable_packages(config, package.json, copied)
    });
    let undeclared: Vec<&String> = imported
        .iter()
        .filter(|name| !installable.contains(*name))
        .collect();
    let unread_note = if unread > 0 {
        format!(
            "; {unread} file{} over the read limit unchecked",
            if unread == 1 { "" } else { "s" }
        )
    } else {
        String::new()
    };
    match undeclared.as_slice() {
        [] => results.pass(
            "declared-imports",
            format!(
                "The copied files import {} package{}, all declared{unread_note}",
                imported.len(),
                if imported.len() == 1 { "" } else { "s" }
            ),
        ),
        names => {
            let shown: Vec<&str> = names.iter().take(3).map(|name| name.as_str()).collect();
            let more = names.len().saturating_sub(shown.len());
            let more = if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            };
            let source = if copied.config.is_some() {
                "lpm.config.json doesn't declare"
            } else {
                "nothing declares, as there's no lpm.config.json,"
            };
            results.fail(
                "declared-imports",
                format!(
                    "The copied files import {}{more}, which {source} for lpm add to install{unread_note}",
                    shown.join(", ")
                ),
            );
        }
    }
}

fn delivered_tests(copied: &Copied, results: &mut Results) {
    let tests = copied
        .files
        .keys()
        .filter(|path| is_code(path) && crate::behavioral::roles::is_test_path(path))
        .count();
    if tests == 0 {
        results.fail("delivered-tests", "No rule copies a test file");
    } else {
        results.pass(
            "delivered-tests",
            format!(
                "lpm add can copy {tests} test file{}",
                if tests == 1 { "" } else { "s" }
            ),
        );
    }
}

fn lean_install(json: &Value, copied: &Copied, results: &mut Results) {
    if let Some(reason) = &copied.refused {
        results.fail(
            "lean-install",
            format!("lpm add refuses the package, so what it installs can't be counted: {reason}"),
        );
        return;
    }
    let count = match &copied.config {
        None => 0,
        Some(config) if !config.declares_dependencies() => {
            installable_packages(config, json, copied).len()
        }
        Some(config) => {
            let answers = lpm_source_config::default_answers(config);
            let selection = Selection::new(config, &answers);
            let delivers: Vec<bool> = config
                .files
                .iter()
                .flatten()
                .zip(&copied.rule_sources)
                .map(|(rule, sources)| selection.includes(rule) && !sources.is_empty())
                .collect();
            selection
                .dependencies(|index| delivers.get(index).copied().unwrap_or(false))
                .into_iter()
                .filter(|dependency| dependency.kind == DependencyKind::Runtime)
                .filter_map(|dependency| dependency_name(dependency.spec).ok())
                .collect::<HashSet<_>>()
                .len()
        }
    };
    results.score(
        "lean-install",
        lean_install_points(count),
        format!(
            "lpm add --yes adds {count} package{} a project needs at runtime",
            if count == 1 { "" } else { "s" }
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dependency_spec_names_its_package_or_says_why_not() {
        for (spec, name) in [
            ("clsx@^2", "clsx"),
            ("@scope/name@1.0.0", "@scope/name"),
            ("@scope/name", "@scope/name"),
            ("react", "react"),
            ("react@latest", "react"),
            ("react@*", "react"),
        ] {
            assert_eq!(dependency_name(spec).unwrap(), name, "{spec}");
        }
        for spec in [
            "x@workspace:*",
            "x@github:o/r",
            "x@npm:preact@10",
            "x@file:../x",
            "x@catalog:",
            "@",
            "@scope",
            "@scope/",
            "Not A Name@1",
            "-flag",
        ] {
            assert!(dependency_name(spec).is_err(), "{spec}");
        }
    }

    #[test]
    fn an_import_names_a_package_unless_it_names_a_file_an_alias_path_or_a_built_in() {
        let alias = Some("@/");
        assert_eq!(imported_package("react", alias), Some("react"));
        assert_eq!(
            imported_package("react-dom/client", alias),
            Some("react-dom")
        );
        assert_eq!(
            imported_package("@scope/pkg/sub", alias),
            Some("@scope/pkg")
        );
        for specifier in [
            "./local",
            "../up",
            "/abs",
            "#internal",
            "@/lib/cn",
            "~/lib/cn",
            "node:fs",
            "fs/promises",
            "https://cdn.example/x.js",
        ] {
            assert_eq!(imported_package(specifier, alias), None, "{specifier}");
        }
        assert_eq!(imported_package("@/lib/cn", None), None);
    }

    #[test]
    fn a_readme_import_names_copied_modules_by_the_end_of_its_path() {
        let copied = Copied {
            config: None,
            refused: None,
            files: BTreeMap::from([
                ("cn.ts".to_string(), vec!["cn.ts".to_string()]),
                ("x/cn.ts".to_string(), vec!["x/cn.ts".to_string()]),
                ("ui/index.ts".to_string(), vec!["ui/index.ts".to_string()]),
                ("variants/dayjs.ts".to_string(), vec!["date.ts".to_string()]),
                (
                    "variants/date-fns.ts".to_string(),
                    vec!["date.ts".to_string()],
                ),
                (
                    "__lpm_name__.ts".to_string(),
                    vec!["__lpm_name__.ts".to_string()],
                ),
            ]),
            rule_sources: Vec::new(),
            paths: BTreeSet::new(),
            alias: Some("@/".to_string()),
        };
        let modules = modules_by_import_path(&copied);
        let named = |specifier| named_modules(specifier, copied.alias.as_deref(), &modules);

        assert_eq!(named("@/lib/cn"), Some(&["cn.ts"][..]));
        assert_eq!(named("~/lib/x/cn.js"), Some(&["x/cn.ts"][..]));
        assert_eq!(named("./lib/cn.ts"), Some(&["cn.ts"][..]));
        assert_eq!(named("@/components/ui"), Some(&["ui/index.ts"][..]));
        assert_eq!(
            named("@/lib/date").map(<[&str]>::len),
            Some(2),
            "both variants that land at date.ts"
        );
        assert_eq!(named("next/link"), None);
        assert_eq!(named("other-package/lib/cn"), None);
    }

    #[test]
    fn a_path_without_its_code_extension_is_how_an_import_names_it() {
        assert_eq!(import_path("lib/cn.ts"), "lib/cn");
        assert_eq!(import_path("components/Button.tsx"), "components/Button");
        assert_eq!(import_path("styles.css"), "styles.css");
    }
}
