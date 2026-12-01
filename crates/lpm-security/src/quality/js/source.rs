//! The checks that stand in for the entry-point checks when `lpm add`
//! copies a JavaScript package's files into a project: they read its
//! lpm.config.json and the files its rules copy for any answers.

use super::{JS_LANGUAGES, Package, TS_LANGUAGES, is_javascript, lean_install_points};
use crate::quality::{Results, SourceConfigFile, js_api, markdown, npm};
use lpm_source_config::{
    DependencyKind, Include, Selection, Severity, SourceConfig, TemplateFile, destination,
    select_sources,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub(super) fn run(package: &Package<'_>, results: &mut Results) {
    let copied = Copied::read(package);
    source_config(package, &copied, results);
    readme_example(package, &copied, results);
    api_docs(package, &copied, results);
    typed_sources(&copied, results);
    declared_imports(package, &copied, results);
    delivered_tests(&copied, results);
    lean_install(package, &copied, results);
}

/// What `lpm add` copies of the package, for any answers.
struct Copied {
    /// The lpm.config.json, or why `lpm add` refuses it; `None` for a
    /// package with only the legacy `lpm.source`.
    config: Option<Result<SourceConfig, String>>,
    /// Each file a rule copies for some answers, by its path in the
    /// package, with where it lands in the install folder.
    files: BTreeMap<String, String>,
    /// The archive's files, as the config's rules select them.
    paths: BTreeSet<String>,
}

/// Folders and files `lpm add` leaves out when a package has no `files`
/// rules and no `lpm.source`.
const FALLBACK_SKIPPED_FILES: &[&str] = &["package.json", "lpm.config.json", "lpm-sources.json"];
const FALLBACK_SKIPPED_FOLDERS: &[&str] =
    &["node_modules", ".git", ".lpm", "__tests__", "test", "tests"];

impl Copied {
    fn read(package: &Package<'_>) -> Self {
        let paths: BTreeSet<String> = package
            .context
            .archive
            .paths()
            .map(str::to_string)
            .collect();
        let config = match package.context.source_config {
            Some(SourceConfigFile::Json(document)) => Some(
                SourceConfig::from_validated(document.clone()).map_err(|error| error.to_string()),
            ),
            Some(SourceConfigFile::Unreadable(reason)) => Some(Err(reason.clone())),
            None => None,
        };
        let mut files = BTreeMap::new();
        match &config {
            Some(Ok(SourceConfig {
                files: Some(rules), ..
            })) => {
                for rule in rules {
                    if rule.include == Include::Never || leaves_its_folder(&rule.src) {
                        continue;
                    }
                    for source in select_sources(&rule.src, &paths) {
                        let target = destination(&rule.src, rule.dest.as_deref(), &source);
                        files.entry(normal_path(&source)).or_insert(target);
                    }
                }
            }
            Some(Err(_)) => {}
            Some(Ok(_)) | None => {
                let legacy_source = package
                    .json
                    .get("lpm")
                    .and_then(|lpm| lpm.get("source"))
                    .and_then(Value::as_str);
                fallback_files(legacy_source, &paths, &mut files);
            }
        }
        Self {
            config,
            files,
            paths,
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

/// The files `lpm add` copies without `files` rules: what `lpm.source`
/// names, or every file but the package's own records and tests.
fn fallback_files(
    legacy_source: Option<&str>,
    paths: &BTreeSet<String>,
    files: &mut BTreeMap<String, String>,
) {
    match legacy_source.map(normal_path) {
        Some(source) if paths.contains(&source) => {
            let name = source.rsplit('/').next().unwrap_or(&source).to_string();
            files.insert(source, name);
        }
        Some(folder) => {
            let prefix = format!("{folder}/");
            for path in paths
                .range(prefix.clone()..)
                .take_while(|path| path.starts_with(&prefix))
            {
                files.insert(path.clone(), path[prefix.len()..].to_string());
            }
        }
        None => {
            for path in paths {
                if FALLBACK_SKIPPED_FILES.contains(&path.as_str())
                    || path
                        .split('/')
                        .any(|segment| FALLBACK_SKIPPED_FOLDERS.contains(&segment))
                {
                    continue;
                }
                files.insert(path.clone(), path.clone());
            }
        }
    }
}

fn normal_path(path: &str) -> String {
    path.split('/')
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn leaves_its_folder(path: &str) -> bool {
    path.starts_with('/') || path.contains('\\') || path.split('/').any(|segment| segment == "..")
}

fn is_code(path: &str) -> bool {
    npm::is_typescript_source(path) || is_javascript(path)
}

/// The package a dependency specification names, read closely enough to
/// count it: the name before its version, or why `lpm add` would refuse a
/// specification that isn't from a registry.
fn dependency_name(spec: &str) -> Result<String, String> {
    let at = match spec.strip_prefix('@') {
        Some(rest) => rest.find('@').map(|at| at + 1),
        None => spec.find('@'),
    };
    let (name, range) = match at {
        Some(at) => (&spec[..at], Some(&spec[at + 1..])),
        None => (spec, None),
    };
    let scoped_without_name = name.strip_prefix('@').is_some_and(|scoped| {
        scoped
            .split_once('/')
            .is_none_or(|(scope, rest)| scope.is_empty() || rest.is_empty())
    });
    if name.is_empty() || scoped_without_name {
        return Err(format!("'{spec}' names no package"));
    }
    const NOT_A_REGISTRY: &[&str] = &[
        "workspace:",
        "file:",
        "link:",
        "git:",
        "git+",
        "github:",
        "http:",
        "https:",
        "catalog:",
    ];
    if range.is_some_and(|range| {
        NOT_A_REGISTRY
            .iter()
            .any(|prefix| range.starts_with(prefix))
    }) {
        return Err(format!("'{spec}' must come from a registry"));
    }
    Ok(name.to_string())
}

fn source_config(package: &Package<'_>, copied: &Copied, results: &mut Results) {
    let config = match &copied.config {
        None => {
            results.fail(
                "source-config",
                "No lpm.config.json: lpm add copies what lpm.source names, with no questions or dependencies",
            );
            return;
        }
        Some(Err(reason)) => {
            results.fail(
                "source-config",
                format!("lpm add refuses the lpm.config.json: {reason}"),
            );
            return;
        }
        Some(Ok(config)) => config,
    };
    let archive = &package.context.archive;
    let problems = lpm_source_config::check(
        config,
        &copied.paths,
        dependency_name,
        |path| {
            archive
                .retained(path)
                .map_or(TemplateFile::Binary, TemplateFile::Text)
        },
        false,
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

/// A destination without its JavaScript or TypeScript extension: how an
/// import names the copied file.
fn import_path(destination: &str) -> &str {
    [".tsx", ".mts", ".cts", ".ts", ".jsx", ".mjs", ".cjs", ".js"]
        .iter()
        .find_map(|extension| destination.strip_suffix(extension))
        .unwrap_or(destination)
}

fn readme_example(package: &Package<'_>, copied: &Copied, results: &mut Results) {
    let Some(text) = package.context.readme_text() else {
        results.fail("readme-example", "No README");
        return;
    };
    // Each copied module by the paths an import can end with: the file
    // without its extension, and its folder for an index file. A path a
    // template fills can't be named before it's filled.
    let mut targets: Vec<(String, &str)> = Vec::new();
    for (source, target) in &copied.files {
        if !is_code(source) || target.contains("__lpm_") {
            continue;
        }
        let named = import_path(target);
        if let Some(folder) = named.strip_suffix("/index") {
            targets.push((folder.to_string(), source));
        }
        targets.push((named.to_string(), source));
    }
    let target_of = |specifier: &str| {
        targets.iter().find_map(|(named, source)| {
            (specifier == named
                || specifier
                    .strip_suffix(named.as_str())
                    .is_some_and(|before| before.ends_with('/')))
            .then_some(*source)
        })
    };
    let readme = markdown::Readme::parse(text);
    let imports: Vec<(js_api::ExampleImport, &str)> = readme
        .blocks
        .iter()
        .filter_map(|block| {
            let typescript = TS_LANGUAGES.contains(&block.language.as_str());
            (typescript || JS_LANGUAGES.contains(&block.language.as_str())).then(|| {
                js_api::example_imports_where(block.body, typescript, |specifier| {
                    target_of(specifier).is_some()
                })
            })
        })
        .flatten()
        .filter_map(|import| target_of(&import.specifier).map(|source| (import, source)))
        .collect();
    if imports.is_empty() {
        results.fail(
            "readme-example",
            "No js or ts code block in the README imports a file lpm add copies",
        );
        return;
    }
    for (import, source) in &imports {
        let set = package.export_set(source);
        match &import.names {
            None if set.names.is_empty() => {
                results.score(
                    "readme-example",
                    2,
                    format!("{source} exports nothing the example could use"),
                );
                return;
            }
            None => {}
            Some(names) => {
                if let Some(missing) = names
                    .iter()
                    .find(|imported| !set.names.contains_key(imported.as_str()))
                {
                    let detail = if set.incomplete {
                        format!(
                            "The example imports {missing} from {}, which couldn't be confirmed",
                            import.specifier
                        )
                    } else {
                        format!("The example imports {missing}, which {source} doesn't export")
                    };
                    results.score("readme-example", 2, detail);
                    return;
                }
            }
        }
    }
    results.pass(
        "readme-example",
        "The README imports files lpm add copies, using names they export",
    );
}

fn api_docs(package: &Package<'_>, copied: &Copied, results: &mut Results) {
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
    let code: Vec<&str> = copied.code().collect();
    if code.is_empty() {
        results.pass("typed-sources", "lpm add copies no JavaScript to type");
        return;
    }
    let typed = code
        .iter()
        .filter(|path| {
            npm::is_typescript_source(path)
                || npm::declaration_candidates(path)
                    .iter()
                    .any(|declaration| copied.files.contains_key(declaration))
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
/// Node.js built-in, a subpath import or a URL.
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
    Some(&specifier[..end])
}

/// The prefix that marks an import into the package, as `lpm add` reads
/// `importAlias`: one trailing `/`, added after a name character.
fn alias_prefix(config: &SourceConfig) -> Option<String> {
    let alias = config.import_alias.as_deref()?.trim_end_matches('/');
    let last = alias.chars().last()?;
    Some(
        if last.is_ascii_alphanumeric() || matches!(last, '@' | '.' | '_' | '-') {
            format!("{alias}/")
        } else {
            alias.to_string()
        },
    )
}

/// The packages a config declares for any answer, or, when it declares
/// none, the package.json dependencies and peers `lpm add` falls back to.
fn declared_packages(config: &SourceConfig, json: &Value) -> HashSet<String> {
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
    let rules = config.files.iter().flatten().flat_map(|rule| {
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
    let config = match &copied.config {
        Some(Ok(config)) => Some(config),
        Some(Err(_)) => {
            results.fail(
                "declared-imports",
                "lpm add refuses the lpm.config.json, so it installs nothing the files import",
            );
            return;
        }
        None => None,
    };
    let alias = config.and_then(alias_prefix);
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
                .filter_map(|specifier| imported_package(specifier, alias.as_deref()))
                .map(str::to_string),
        );
    }
    let declared = config.map_or_else(HashSet::new, |config| {
        declared_packages(config, package.json)
    });
    let undeclared: Vec<&String> = imported
        .iter()
        .filter(|name| !declared.contains(*name))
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
            let source = if config.is_some() {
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
        .filter(|path| crate::behavioral::roles::is_test_path(path))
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

fn lean_install(package: &Package<'_>, copied: &Copied, results: &mut Results) {
    let count = match &copied.config {
        None => 0,
        Some(Err(_)) => {
            results.fail(
                "lean-install",
                "lpm add refuses the lpm.config.json, so what it installs can't be counted",
            );
            return;
        }
        Some(Ok(config)) if !config.declares_dependencies() => {
            declared_packages(config, package.json).len()
        }
        Some(Ok(config)) => {
            let answers = lpm_source_config::default_answers(config);
            let selection = Selection::new(config, &answers);
            let rules = config.files.as_deref().unwrap_or_default();
            let delivers: Vec<bool> = rules
                .iter()
                .map(|rule| {
                    selection.includes(rule)
                        && !leaves_its_folder(&rule.src)
                        && !select_sources(&rule.src, &copied.paths).is_empty()
                })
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
        assert_eq!(dependency_name("clsx@^2").unwrap(), "clsx");
        assert_eq!(dependency_name("@scope/name@1.0.0").unwrap(), "@scope/name");
        assert_eq!(dependency_name("@scope/name").unwrap(), "@scope/name");
        assert_eq!(dependency_name("react").unwrap(), "react");
        assert!(dependency_name("x@workspace:*").is_err());
        assert!(dependency_name("x@github:o/r").is_err());
        assert!(dependency_name("@").is_err());
        assert!(dependency_name("@scope").is_err());
        assert!(dependency_name("@scope/").is_err());
    }

    #[test]
    fn an_import_names_a_package_unless_it_names_a_file_or_a_built_in() {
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
            "node:fs",
            "fs/promises",
            "https://cdn.example/x.js",
        ] {
            assert_eq!(imported_package(specifier, alias), None, "{specifier}");
        }
    }

    #[test]
    fn an_import_names_a_copied_file_by_its_path_without_extension() {
        assert_eq!(import_path("lib/cn.ts"), "lib/cn");
        assert_eq!(import_path("components/Button.tsx"), "components/Button");
        assert_eq!(import_path("styles.css"), "styles.css");
    }
}
