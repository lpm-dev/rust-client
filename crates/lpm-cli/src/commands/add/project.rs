use std::path::{Path, PathBuf};

/// Detect a reasonable default install directory based on project framework.
///
/// Mirrors the JS CLI's `detectFramework()` + `getDefaultPath()`:
///   - Next.js (app router): `components/` if it exists, else `src/components`
///   - Next.js (pages router): `src/components`
///   - Vite / Remix: `src/components`
///   - Unknown: `components/` if it exists, else `src/components` if `src/` exists
pub(super) fn detect_default_install_dir(project_dir: &Path, framework: &str) -> PathBuf {
    match framework {
        "next-app" => {
            // Next.js app router: components/ if it exists, else src/components
            if project_dir.join("components").is_dir() {
                project_dir.join("components")
            } else {
                project_dir.join("src/components")
            }
        }
        "next-pages" | "vite" | "remix" => project_dir.join("src/components"),
        _ => {
            // Generic: check existing directories
            if project_dir.join("src/components").is_dir() {
                project_dir.join("src/components")
            } else if project_dir.join("components").is_dir() {
                project_dir.join("components")
            } else if project_dir.join("src").is_dir() {
                project_dir.join("src/components")
            } else {
                project_dir.join("components")
            }
        }
    }
}

/// Detect the JS framework from package.json dependencies.
///
/// Returns: "next-app", "next-pages", "vite", "remix", or "unknown".
pub(super) fn detect_framework(project_dir: &Path) -> String {
    let pkg_json_path = project_dir.join("package.json");
    let doc = match lpm_common::read_text_file_capped(
        &pkg_json_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .ok()
    .and_then(|c| serde_json::from_str::<serde_json::Value>(&c).ok())
    {
        Some(d) => d,
        None => return "unknown".to_string(),
    };

    let has_dep = |name: &str| -> bool {
        doc.get("dependencies").and_then(|d| d.get(name)).is_some()
            || doc
                .get("devDependencies")
                .and_then(|d| d.get(name))
                .is_some()
    };

    if has_dep("next") {
        // Distinguish app router from pages router
        if project_dir.join("app").is_dir() {
            return "next-app".to_string();
        }
        return "next-pages".to_string();
    }

    if has_dep("@remix-run/react") {
        return "remix".to_string();
    }

    if has_dep("vite") {
        return "vite".to_string();
    }

    "unknown".to_string()
}

// ---------------------------------------------------------------------------
// Package manager detection (for --pm=auto)
// ---------------------------------------------------------------------------

/// The package manager `lpm add --pm` installs a source package's
/// dependencies with; `auto` picks one from the project's lockfiles.
#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub enum PackageManagerChoice {
    Lpm,
    Npm,
    Pnpm,
    Yarn,
    Bun,
    Auto,
}

/// A package manager `lpm add` can run, with `auto` already resolved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PackageManager {
    Lpm,
    Npm,
    Pnpm,
    Yarn,
    Bun,
}

impl PackageManager {
    pub(super) fn resolve(choice: PackageManagerChoice, project_dir: &Path) -> Self {
        match choice {
            PackageManagerChoice::Lpm => Self::Lpm,
            PackageManagerChoice::Npm => Self::Npm,
            PackageManagerChoice::Pnpm => Self::Pnpm,
            PackageManagerChoice::Yarn => Self::Yarn,
            PackageManagerChoice::Bun => Self::Bun,
            PackageManagerChoice::Auto => detect_package_manager(project_dir),
        }
    }

    /// The executable this package manager runs as.
    pub(super) const fn command(self) -> &'static str {
        match self {
            Self::Lpm => "lpm",
            Self::Npm => "npm",
            Self::Pnpm => "pnpm",
            Self::Yarn => "yarn",
            Self::Bun => "bun",
        }
    }
}

/// Detect the package manager from lockfile presence in the project directory.
pub(super) fn detect_package_manager(project_dir: &Path) -> PackageManager {
    if project_dir.join("pnpm-lock.yaml").exists() {
        PackageManager::Pnpm
    } else if project_dir.join("yarn.lock").exists() {
        PackageManager::Yarn
    } else if project_dir.join("bun.lockb").exists() || project_dir.join("bun.lock").exists() {
        PackageManager::Bun
    } else if project_dir.join("package-lock.json").exists()
        || project_dir.join("npm-shrinkwrap.json").exists()
    {
        PackageManager::Npm
    } else {
        PackageManager::Lpm
    }
}

pub(super) fn detect_buyer_alias(project_dir: &Path, target_dir: &Path) -> Option<String> {
    let target_relative = target_dir.strip_prefix(project_dir).ok()?;
    for config_name in ["tsconfig.json", "jsconfig.json"] {
        let path = project_dir.join(config_name);
        let content = match lpm_common::read_text_file_capped(
            &path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) {
            Ok(content) => content,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => continue,
            Err(_) => return None,
        };
        // Strip comments (// and /* */) for JSON parsing
        let stripped = strip_json_comments(&content);
        let Some(config) = serde_json::from_str::<serde_json::Value>(&stripped).ok() else {
            continue;
        };
        let Some(paths) = config
            .get("compilerOptions")
            .and_then(|co| co.get("paths"))
            .and_then(|p| p.as_object())
        else {
            continue;
        };
        let base_url = config
            .get("compilerOptions")
            .and_then(|options| options.get("baseUrl"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or(".");
        // TypeScript tries a key's targets in order, so only the first can
        // stand behind an import LPM CLI writes.
        let entries: Vec<ParsedPathEntry<'_>> = paths
            .iter()
            .map(|(key, targets)| {
                let first = targets
                    .as_array()
                    .and_then(|targets| targets.first())
                    .and_then(serde_json::Value::as_str);
                let key = key.as_str();
                let literal = key.split('*').next().unwrap_or(key);
                let key_prefix = suffix_wildcard_prefix(key);
                let target_prefix = first.and_then(suffix_wildcard_prefix);
                let mapped_base =
                    target_prefix.and_then(|prefix| normalize_relative_mapping(base_url, prefix));
                let maps_dir = target_prefix.is_some_and(maps_a_directory);
                ParsedPathEntry {
                    key,
                    literal,
                    has_wildcard: key.contains('*'),
                    key_prefix,
                    target_prefix,
                    mapped_base,
                    maps_dir,
                }
            })
            .collect();
        let mut by_literal: Vec<usize> = (0..entries.len()).collect();
        by_literal
            .sort_unstable_by(|&left, &right| entries[left].literal.cmp(entries[right].literal));
        let mut best: Option<(usize, String)> = None;
        for entry in &entries {
            // A catch-all `*` key maps bare specifiers, so it names no alias.
            let Some(key_prefix) = entry.key_prefix.filter(|prefix| !prefix.is_empty()) else {
                continue;
            };
            let Some(target_prefix) = entry.target_prefix else {
                continue;
            };
            let Some(mapped_base) = entry.mapped_base.as_deref() else {
                continue;
            };
            let Ok(alias_suffix) = target_relative.strip_prefix(mapped_base) else {
                continue;
            };
            // `K*` → `M*` imports the file `M<rest>` as `K<rest>`. Under a
            // directory `M` the rest starts with the folder, so `#*` gives
            // `#components/`. Under a prefix such as `./src/ui` it starts with
            // `/`, so `@ui*` gives `@ui/buttons/`.
            let mut alias = key_prefix.to_string();
            let mut separator = !entry.maps_dir;
            for component in alias_suffix.components() {
                let std::path::Component::Normal(segment) = component else {
                    continue;
                };
                if separator {
                    alias.push('/');
                }
                alias.push_str(&segment.to_string_lossy());
                separator = true;
            }
            if separator {
                alias.push('/');
            }
            if is_shadowed(
                &alias,
                entry.key,
                key_prefix,
                target_prefix,
                &entries,
                &by_literal,
                base_url,
            ) {
                continue;
            }
            let depth = mapped_base.components().count();
            if best
                .as_ref()
                .is_none_or(|(best_depth, _)| depth > *best_depth)
            {
                best = Some((depth, alias));
            }
        }
        if let Some((_, alias)) = best {
            return Some(alias);
        }
    }
    None
}

struct ParsedPathEntry<'a> {
    key: &'a str,
    literal: &'a str,
    has_wildcard: bool,
    key_prefix: Option<&'a str>,
    target_prefix: Option<&'a str>,
    mapped_base: Option<PathBuf>,
    maps_dir: bool,
}

/// The text before a `paths` pattern's only `*`, when the `*` ends it.
fn suffix_wildcard_prefix(pattern: &str) -> Option<&str> {
    pattern
        .strip_suffix('*')
        .filter(|prefix| !prefix.contains('*'))
}

/// TypeScript pastes the `*` text straight after the target, so only an empty
/// target or one that ends in `/` maps a folder. `.*` maps `.src/x`, not
/// `./src/x`.
fn maps_a_directory(target_prefix: &str) -> bool {
    target_prefix.is_empty() || target_prefix.ends_with('/')
}

/// Whether another `paths` key that TypeScript may prefer, a longer one or one
/// that ties with `key`, would claim some of the imports `alias` produces and
/// send them somewhere other than `key` does. An exact key, a key with text after its
/// `*`, or a key whose first target is a fixed file always counts, since LPM
/// CLI can't follow it.
fn is_shadowed(
    alias: &str,
    key: &str,
    key_prefix: &str,
    target_prefix: &str,
    entries: &[ParsedPathEntry<'_>],
    by_literal: &[usize],
    base_url: &str,
) -> bool {
    let start = by_literal.partition_point(|&idx| entries[idx].literal < key_prefix);
    let mut expected = String::new();
    for &idx in &by_literal[start..] {
        let other = &entries[idx];
        if !other.literal.starts_with(key_prefix) {
            break;
        }
        // TypeScript takes the key declared first on an equal prefix. Counting
        // a tie in either order is conservative and keeps the check simple.
        let ties = other.literal.len() == key_prefix.len() && other.has_wildcard;
        if other.key == key
            || (other.literal.len() <= key_prefix.len() && !ties)
            || !(alias.starts_with(other.literal) || other.literal.starts_with(alias))
        {
            continue;
        }
        let consistent = if other.key_prefix.is_some() && other.target_prefix.is_some() {
            expected.clear();
            expected.push_str(target_prefix);
            expected.push_str(&other.literal[key_prefix.len()..]);
            maps_a_directory(&expected) == other.maps_dir
                && normalize_relative_mapping(base_url, &expected) == other.mapped_base
        } else {
            false
        };
        if !consistent {
            return true;
        }
    }
    false
}

/// The prompt answer that asks for relative imports. An empty answer takes the
/// prompt's default, which is the detected alias when there is one.
pub(super) const RELATIVE_IMPORTS_ANSWER: &str = "-";

/// The consumer alias a prompt answer gives. Accepting the detected alias
/// keeps it exactly, since it already follows the project's `paths`. Typed
/// input follows the `importAlias` boundary rule, and an empty answer or
/// [`RELATIVE_IMPORTS_ANSWER`] means relative imports.
pub(super) fn alias_from_prompt(answer: &str, detected: Option<&str>) -> Option<String> {
    let answer = answer.trim();
    if answer == RELATIVE_IMPORTS_ANSWER {
        return None;
    }
    if detected == Some(answer) {
        return Some(answer.to_owned());
    }
    lpm_source_config::import_alias_prefix(answer)
}

fn normalize_relative_mapping(base_url: &str, mapped_prefix: &str) -> Option<PathBuf> {
    let mut normalized = PathBuf::new();
    for component in Path::new(base_url)
        .components()
        .chain(Path::new(mapped_prefix).components())
    {
        match component {
            std::path::Component::Normal(segment) => normalized.push(segment),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => return None,
        }
    }
    Some(normalized)
}

/// Strip single-line (//) and block (/* */) comments from JSON-like content.
fn strip_json_comments(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut in_string = false;

    while let Some(c) = chars.next() {
        if in_string {
            result.push(c);
            if c == '\\' {
                if let Some(&next) = chars.peek() {
                    result.push(next);
                    chars.next();
                }
            } else if c == '"' {
                in_string = false;
            }
        } else if c == '"' {
            in_string = true;
            result.push(c);
        } else if c == '/' {
            match chars.peek() {
                Some('/') => {
                    // Skip until end of line
                    for ch in chars.by_ref() {
                        if ch == '\n' {
                            result.push('\n');
                            break;
                        }
                    }
                }
                Some('*') => {
                    chars.next(); // consume *
                    while let Some(ch) = chars.next() {
                        if ch == '*' && chars.peek() == Some(&'/') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => result.push(c),
            }
        } else {
            result.push(c);
        }
    }
    result
}

/// Determine target directory for file installation.
pub(super) fn resolve_target_dir(
    project_dir: &Path,
    explicit_path: Option<&Path>,
    ecosystem: &str,
    framework: &str,
    swift_target: Option<&str>,
) -> PathBuf {
    if let Some(path) = explicit_path {
        return project_dir.join(path);
    }

    match ecosystem {
        "swift" => {
            let xcode_exists = std::fs::read_dir(project_dir).is_ok_and(|entries| {
                entries.flatten().any(|e| {
                    e.path()
                        .extension()
                        .is_some_and(|ext| ext == "xcodeproj" || ext == "xcworkspace")
                })
            });

            if xcode_exists {
                // Swift Xcode: Packages/LPMComponents/Sources/{target}
                let mut path = project_dir
                    .join("Packages")
                    .join("LPMComponents")
                    .join("Sources");
                if let Some(t) = swift_target {
                    path = path.join(t);
                }
                path
            } else {
                // SPM project: Sources/{target}
                let mut path = project_dir.join("Sources");
                if let Some(t) = swift_target {
                    path = path.join(t);
                }
                path
            }
        }
        _ => {
            // JS: detect framework for smart defaults
            detect_default_install_dir(project_dir, framework)
        }
    }
}

pub(super) fn validate_target_dir(
    project_dir: &Path,
    target_dir: &Path,
) -> Result<(), lpm_common::LpmError> {
    let relative = target_dir.strip_prefix(project_dir).map_err(|_| {
        lpm_common::LpmError::SourcePackage(format!(
            "target path '{}' is outside project '{}'",
            target_dir.display(),
            project_dir.display()
        ))
    })?;
    if relative.components().any(|component| {
        matches!(
            component,
            std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_)
        )
    }) {
        return Err(lpm_common::LpmError::SourcePackage(format!(
            "target path '{}' must stay inside the project",
            target_dir.display()
        )));
    }
    // On Windows `\` separates folders. Elsewhere it would be part of a
    // folder name, which lpm-sources.json can't record and a Windows checkout
    // can't create, so refuse it before anything is written.
    if !cfg!(windows) && relative.to_string_lossy().contains('\\') {
        return Err(lpm_common::LpmError::SourcePackage(format!(
            "target path '{}' has a `\\` in a folder name; use `/` between folders",
            target_dir.display()
        )));
    }

    let project_canonical = project_dir
        .canonicalize()
        .map_err(lpm_common::LpmError::Io)?;
    let mut existing = target_dir;
    while !existing.exists() {
        existing = existing.parent().ok_or_else(|| {
            lpm_common::LpmError::SourcePackage(format!(
                "target path '{}' has no existing ancestor",
                target_dir.display()
            ))
        })?;
    }
    let existing_canonical = existing.canonicalize().map_err(lpm_common::LpmError::Io)?;
    if !std::fs::metadata(existing)
        .map_err(lpm_common::LpmError::Io)?
        .is_dir()
    {
        return Err(lpm_common::LpmError::SourcePackage(format!(
            "target path '{}' has a non-directory ancestor '{}'",
            target_dir.display(),
            existing.display()
        )));
    }
    if !existing_canonical.starts_with(&project_canonical) {
        return Err(lpm_common::LpmError::SourcePackage(format!(
            "target path '{}' resolves outside project '{}'",
            target_dir.display(),
            project_dir.display()
        )));
    }
    Ok(())
}

pub(super) fn planned_target_root(target_dir: &Path) -> Result<PathBuf, lpm_common::LpmError> {
    let mut existing = target_dir;
    let mut missing = Vec::new();
    while !existing.exists() {
        let name = existing.file_name().ok_or_else(|| {
            lpm_common::LpmError::SourcePackage(format!(
                "target path '{}' has no existing ancestor",
                target_dir.display()
            ))
        })?;
        missing.push(name.to_os_string());
        existing = existing.parent().ok_or_else(|| {
            lpm_common::LpmError::SourcePackage(format!(
                "target path '{}' has no existing ancestor",
                target_dir.display()
            ))
        })?;
    }
    let mut planned = existing.canonicalize().map_err(lpm_common::LpmError::Io)?;
    for component in missing.iter().rev() {
        planned.push(component);
    }
    Ok(planned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npm_shrinkwrap_selects_npm_in_auto_mode() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("npm-shrinkwrap.json"), "{}").unwrap();

        assert_eq!(detect_package_manager(project.path()), PackageManager::Npm);
    }

    #[test]
    fn buyer_alias_is_derived_from_the_mapped_base() {
        let project = tempfile::tempdir().unwrap();
        for (mapping, target, expected) in [
            ("./*", "src/components", "@/src/components/"),
            ("./src/*", "src/components", "@/components/"),
        ] {
            std::fs::write(
                project.path().join("tsconfig.json"),
                format!(r#"{{"compilerOptions":{{"paths":{{"@/*":["{mapping}"]}}}}}}"#),
            )
            .unwrap();
            assert_eq!(
                detect_buyer_alias(project.path(), &project.path().join(target)).as_deref(),
                Some(expected)
            );
        }
        assert!(detect_buyer_alias(project.path(), &project.path().join("components")).is_none());
    }

    #[test]
    fn buyer_alias_follows_a_paths_key_without_a_slash_as_written() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("tsconfig.json"),
            r##"{"compilerOptions":{"paths":{"#*":["./src/*"]}}}"##,
        )
        .unwrap();

        assert_eq!(
            detect_buyer_alias(project.path(), &project.path().join("src/components")).as_deref(),
            Some("#components/")
        );
        assert_eq!(
            detect_buyer_alias(project.path(), &project.path().join("src")).as_deref(),
            Some("#")
        );
    }

    #[test]
    fn buyer_alias_keeps_the_slash_a_mapping_without_a_trailing_slash_implies() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@ui*":["./src/ui*"]}}}"#,
        )
        .unwrap();
        assert_eq!(
            detect_buyer_alias(project.path(), &project.path().join("src/ui/buttons")).as_deref(),
            Some("@ui/buttons/")
        );
        assert_eq!(
            detect_buyer_alias(project.path(), &project.path().join("src/ui")).as_deref(),
            Some("@ui/")
        );

        std::fs::write(
            project.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@*":["./src/*"]}}}"#,
        )
        .unwrap();
        assert_eq!(
            detect_buyer_alias(project.path(), &project.path().join("src")).as_deref(),
            Some("@")
        );
    }

    #[test]
    fn buyer_alias_uses_only_the_first_target_of_a_key() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@/*":["./src/*","./src/components/*"]}}}"#,
        )
        .unwrap();
        assert_eq!(
            detect_buyer_alias(project.path(), &project.path().join("src/components")).as_deref(),
            Some("@/components/")
        );
    }

    #[test]
    fn buyer_alias_skips_an_alias_that_a_more_specific_key_maps_elsewhere() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@/*":["./src/*"],"@/components/*":["./other/*"]}}}"#,
        )
        .unwrap();
        assert!(
            detect_buyer_alias(project.path(), &project.path().join("src/components")).is_none()
        );

        std::fs::write(
            project.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@/*":["./src/*"],"@/components/*":["./src/components/*"]}}}"#,
        )
        .unwrap();
        assert_eq!(
            detect_buyer_alias(project.path(), &project.path().join("src/components")).as_deref(),
            Some("@/components/")
        );
    }

    #[test]
    fn a_prompt_answer_keeps_the_detected_alias_and_normalizes_typed_input() {
        assert_eq!(alias_from_prompt("@", Some("@")).as_deref(), Some("@"));
        assert_eq!(alias_from_prompt(" @ ", Some("@")).as_deref(), Some("@"));
        assert_eq!(alias_from_prompt("@", None).as_deref(), Some("@/"));
        assert_eq!(
            alias_from_prompt("@/components", Some("@/ui/")).as_deref(),
            Some("@/components/")
        );
        assert_eq!(alias_from_prompt("#", None).as_deref(), Some("#"));
        assert_eq!(alias_from_prompt("", Some("@/")), None);
        assert_eq!(alias_from_prompt("-", Some("@/")), None);
    }

    #[test]
    fn buyer_alias_puts_a_slash_after_a_dot_target() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("tsconfig.json"),
            r##"{"compilerOptions":{"paths":{"#*":[".*"]}}}"##,
        )
        .unwrap();
        assert_eq!(
            detect_buyer_alias(project.path(), &project.path().join("src/components")).as_deref(),
            Some("#/src/components/")
        );

        std::fs::write(
            project.path().join("tsconfig.json"),
            r##"{"compilerOptions":{"baseUrl":"./src","paths":{"#*":["..*"]}}}"##,
        )
        .unwrap();
        assert_eq!(
            detect_buyer_alias(project.path(), &project.path().join("lib")).as_deref(),
            Some("#/lib/")
        );
    }

    #[test]
    fn buyer_alias_skips_an_alias_a_longer_key_maps_without_its_slash() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@/*":["./src/*"],"@/components/*":["./src/components*"]}}}"#,
        )
        .unwrap();
        assert!(detect_buyer_alias(project.path(), &project.path().join("src")).is_none());
    }

    #[test]
    fn buyer_alias_skips_an_alias_an_exact_or_inner_wildcard_key_overlaps() {
        let project = tempfile::tempdir().unwrap();
        for paths in [
            r#"{"@/*":["./src/*"],"@/components/util":["./other.ts"]}"#,
            r#"{"@/*":["./src/*"],"@/components/*.js":["./other/*.js"]}"#,
            r#"{"@/*":["./src/*"],"@/components/*":["./src/index.ts"]}"#,
        ] {
            std::fs::write(
                project.path().join("tsconfig.json"),
                format!(r#"{{"compilerOptions":{{"paths":{paths}}}}}"#),
            )
            .unwrap();
            assert!(
                detect_buyer_alias(project.path(), &project.path().join("src/components"))
                    .is_none(),
                "{paths}"
            );
        }
    }

    #[test]
    fn buyer_alias_skips_an_alias_a_same_prefix_pattern_overlaps() {
        let project = tempfile::tempdir().unwrap();
        for paths in [
            r#"{"@/*.js":["./legacy/*.js"],"@/*":["./src/*"]}"#,
            r#"{"@/*":["./src/*"],"@/*.js":["./legacy/*.js"]}"#,
        ] {
            std::fs::write(
                project.path().join("tsconfig.json"),
                format!(r#"{{"compilerOptions":{{"paths":{paths}}}}}"#),
            )
            .unwrap();
            assert!(
                detect_buyer_alias(project.path(), &project.path().join("src/components"))
                    .is_none(),
                "{paths}"
            );
        }
    }

    #[test]
    fn buyer_alias_ignores_a_catch_all_paths_key() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"*":["./src/*"],"@/*":["./src/*"]}}}"#,
        )
        .unwrap();

        assert_eq!(
            detect_buyer_alias(project.path(), &project.path().join("src/components")).as_deref(),
            Some("@/components/")
        );
        std::fs::write(
            project.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"*":["./src/*"]}}}"#,
        )
        .unwrap();
        assert!(
            detect_buyer_alias(project.path(), &project.path().join("src/components")).is_none()
        );
    }

    #[test]
    fn buyer_alias_prefers_the_most_specific_compatible_mapping() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"root/*":["./*"],"@/*":["./src/*"]}}}"#,
        )
        .unwrap();

        assert_eq!(
            detect_buyer_alias(project.path(), &project.path().join("src/components")).as_deref(),
            Some("@/components/")
        );
        assert!(
            detect_buyer_alias(project.path(), &project.path().join("outside"))
                .is_some_and(|alias| alias == "root/outside/")
        );
    }

    #[test]
    fn buyer_alias_sorted_prefix_index_handles_large_path_maps_and_shadowing() {
        let project = tempfile::tempdir().unwrap();
        let mut paths = serde_json::Map::new();
        for i in 0..200 {
            paths.insert(
                format!("@pkg{i:03}/*"),
                serde_json::json!([format!("./packages/pkg{i:03}/*")]),
            );
        }
        paths.insert("@/*".into(), serde_json::json!(["./src/*"]));
        paths.insert(
            "@/components/special".into(),
            serde_json::json!(["./vendor/special.ts"]),
        );
        paths.insert("@ui/*".into(), serde_json::json!(["./src/ui/*"]));

        std::fs::write(
            project.path().join("tsconfig.json"),
            serde_json::to_string(&serde_json::json!({
                "compilerOptions": { "paths": paths }
            }))
            .unwrap(),
        )
        .unwrap();

        // `@/*` for `src/components` is shadowed by exact key `@/components/special`.
        assert!(
            detect_buyer_alias(project.path(), &project.path().join("src/components")).is_none()
        );
        // `@ui/*` is unshadowed and more specific than `@/*`.
        assert_eq!(
            detect_buyer_alias(project.path(), &project.path().join("src/ui/buttons")).as_deref(),
            Some("@ui/buttons/")
        );
        // Arbitrary entry in the 200-entry map resolves cleanly.
        assert_eq!(
            detect_buyer_alias(
                project.path(),
                &project.path().join("packages/pkg142/widgets")
            )
            .as_deref(),
            Some("@pkg142/widgets/")
        );
    }
}
