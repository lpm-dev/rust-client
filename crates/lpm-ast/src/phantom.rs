//! Unified phantom-dependency analysis and install-time import verification.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::scanner::{SourceImport, scan_source_imports};

/// Result of phantom dependency analysis.
#[derive(Debug)]
pub struct PhantomDepResult {
    /// Imports that reference packages not in declared dependencies.
    pub phantom_imports: Vec<PhantomImport>,
    /// Total number of unique external packages imported.
    pub total_packages_imported: usize,
    /// Number of unique declared dependencies.
    pub declared_dep_count: usize,
}

#[derive(Debug, Clone)]
pub struct PhantomImport {
    /// The package name that was imported but not declared.
    pub package_name: String,
    /// Where it was imported from (first occurrence).
    pub file: PathBuf,
    /// Line number of first occurrence.
    pub line: usize,
    /// How many files import this package.
    pub import_count: usize,
    /// Non-`None` when the phantom is already installed (reachable as a
    /// transitive dependency).
    pub available_via: Option<String>,
}

/// Detect phantom dependencies: packages imported in source code but not declared
/// in package.json dependencies.
pub fn detect_phantom_deps(
    project_dir: &Path,
    declared_deps: &HashMap<String, String>,
    installed_packages: &HashSet<String>,
) -> PhantomDepResult {
    let imports = scan_source_imports(project_dir);
    detect_phantom_deps_from_imports(&imports, declared_deps, installed_packages)
}

/// Detect phantom dependencies from a pre-scanned list of source imports.
pub fn detect_phantom_deps_from_imports(
    imports: &[SourceImport],
    declared_deps: &HashMap<String, String>,
    installed_packages: &HashSet<String>,
) -> PhantomDepResult {
    let declared_names: HashSet<&str> = declared_deps.keys().map(String::as_str).collect();
    let empty_excluded: HashSet<&str> = HashSet::new();
    analyze_phantom_deps_from_imports(
        imports,
        &declared_names,
        &empty_excluded,
        installed_packages,
    )
}

/// Unified phantom-dependency analyzer shared across install diagnostics,
/// `lpm.strictDeps`, and `lpm tidy`.
///
/// Packages listed in `declared_packages` or `excluded_packages` (such as a
/// package's own self-reference or sibling workspace names when appropriate)
/// are not reported as phantoms. Node/runtime built-ins are always excluded.
pub fn analyze_phantom_deps_from_imports(
    imports: &[SourceImport],
    declared_packages: &HashSet<&str>,
    excluded_packages: &HashSet<&str>,
    installed_packages: &HashSet<String>,
) -> PhantomDepResult {
    let mut package_imports: HashMap<&str, (&SourceImport, usize)> = HashMap::new();
    for import in imports {
        if lpm_common::node_builtins::is_runtime_builtin(&import.specifier) {
            continue;
        }
        if let Some(pkg) = import.package_name.as_deref() {
            package_imports
                .entry(pkg)
                .and_modify(|(_, count)| *count += 1)
                .or_insert((import, 1));
        }
    }

    let mut phantoms = Vec::new();

    for (&pkg_name, &(first, count)) in &package_imports {
        if declared_packages.contains(pkg_name) || excluded_packages.contains(pkg_name) {
            continue;
        }

        let is_installed = installed_packages.contains(pkg_name);
        let available_via =
            is_installed.then(|| "available as a transitive dependency".to_string());

        phantoms.push(PhantomImport {
            package_name: pkg_name.to_owned(),
            file: first.file.to_path_buf(),
            line: first.line,
            import_count: count,
            available_via,
        });
    }

    sort_phantom_imports(&mut phantoms);

    PhantomDepResult {
        phantom_imports: phantoms,
        total_packages_imported: package_imports.len(),
        declared_dep_count: declared_packages.len(),
    }
}

/// Classify pre-aggregated package import summaries (such as `lpm tidy`'s
/// type-reference-resolved usage table) into sorted [`PhantomImport`] findings.
pub fn analyze_phantom_summaries<'a>(
    summaries: impl IntoIterator<Item = (&'a str, &'a Path, usize, usize)>,
    declared_packages: &HashSet<&str>,
    excluded_packages: &HashSet<&str>,
    installed_packages: &HashSet<String>,
) -> Vec<PhantomImport> {
    let mut phantoms = Vec::new();
    for (pkg_name, file, line, import_count) in summaries {
        if declared_packages.contains(pkg_name) || excluded_packages.contains(pkg_name) {
            continue;
        }
        let available_via = installed_packages
            .contains(pkg_name)
            .then(|| "available as a transitive dependency".to_string());
        phantoms.push(PhantomImport {
            package_name: pkg_name.to_owned(),
            file: file.to_path_buf(),
            line,
            import_count,
            available_via,
        });
    }
    sort_phantom_imports(&mut phantoms);
    phantoms
}

fn sort_phantom_imports(phantoms: &mut [PhantomImport]) {
    phantoms.sort_by(|a, b| {
        b.import_count
            .cmp(&a.import_count)
            .then_with(|| a.package_name.cmp(&b.package_name))
    });
}

// ─── Import Verification ───────────────────────────────────────────

/// Result of import verification.
#[derive(Debug)]
pub struct ImportVerification {
    /// Imports that won't resolve at runtime.
    pub unresolved: Vec<UnresolvedImport>,
    /// Total imports checked.
    pub total_checked: usize,
}

#[derive(Debug)]
pub struct UnresolvedImport {
    pub specifier: String,
    pub package_name: String,
    pub file: PathBuf,
    pub line: usize,
    pub suggestion: String,
}

/// Verify that all external imports in source code resolve to installed packages.
///
/// This catches missing deps BEFORE the app runs.
pub fn verify_imports(
    project_dir: &Path,
    installed_packages: &HashSet<String>,
    declared_deps: &HashMap<String, String>,
) -> ImportVerification {
    let imports = scan_source_imports(project_dir);
    verify_imports_from_imports(&imports, installed_packages, declared_deps)
}

/// Verify that all external imports in a pre-scanned list resolve to installed packages.
pub fn verify_imports_from_imports(
    imports: &[SourceImport],
    installed_packages: &HashSet<String>,
    declared_deps: &HashMap<String, String>,
) -> ImportVerification {
    let mut unresolved = Vec::new();
    let mut seen_packages: HashSet<&str> = HashSet::new();

    for import in imports {
        let Some(pkg_name) = import.package_name.as_deref() else {
            continue;
        };

        if lpm_common::node_builtins::is_runtime_builtin(&import.specifier) {
            continue;
        }

        if !installed_packages.contains(pkg_name) && seen_packages.insert(pkg_name) {
            let suggestion = if declared_deps.contains_key(pkg_name) {
                "Declared but not installed. Run: lpm install".to_string()
            } else {
                format!("Not installed. Run: lpm install {pkg_name}")
            };

            unresolved.push(UnresolvedImport {
                specifier: import.specifier.clone(),
                package_name: pkg_name.to_owned(),
                file: import.file.to_path_buf(),
                line: import.line,
                suggestion,
            });
        }
    }

    ImportVerification {
        unresolved,
        total_checked: imports.len(),
    }
}

fn is_safe_package_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.contains('/')
        && !seg.contains('\\')
        && !seg.contains(':')
        && !seg.contains('\0')
}

/// Map a runtime package name to its DefinitelyTyped `@types/*` counterpart.
/// Returns `None` for empty names, malformed scoped names, or packages that are
/// already `@types/*`.
pub fn definitely_typed_package_name(package: &str) -> Option<String> {
    if package.is_empty() || package.starts_with("@types/") {
        return None;
    }
    if let Some(rest) = package.strip_prefix('@') {
        let (scope, name) = rest.split_once('/')?;
        if !is_safe_package_segment(scope) || !is_safe_package_segment(name) {
            return None;
        }
        return Some(format!("@types/{scope}__{name}"));
    }
    if !is_safe_package_segment(package) {
        return None;
    }
    Some(format!("@types/{package}"))
}

fn is_typescript_source_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("ts")
                || ext.eq_ignore_ascii_case("tsx")
                || ext.eq_ignore_ascii_case("mts")
                || ext.eq_ignore_ascii_case("cts")
        })
}

const MAX_ANCESTOR_NODE_MODULES_DEPTH: usize = 16;
const MAX_EXPORT_TARGET_PROBES: usize = 64;
const MAX_EXPORT_TOTAL_PROBES: usize = 512;
const MAX_EXPORT_TARGET_LEN: usize = 4096;

fn is_valid_package_name_for_path(package: &str) -> bool {
    if let Some(rest) = package.strip_prefix('@') {
        let Some((scope, name)) = rest.split_once('/') else {
            return false;
        };
        is_safe_package_segment(scope) && is_safe_package_segment(name)
    } else {
        is_safe_package_segment(package)
    }
}

fn find_reachable_package_dir(project_dir: &Path, package: &str) -> Option<PathBuf> {
    if !is_valid_package_name_for_path(package) {
        return None;
    }
    let mut cur = Some(project_dir);
    for _ in 0..MAX_ANCESTOR_NODE_MODULES_DEPTH {
        let dir = cur?;
        let candidate = dir.join("node_modules").join(package);
        if candidate.is_dir() {
            return Some(candidate);
        }
        cur = dir.parent();
    }
    None
}

fn is_package_reachable_in_node_modules(project_dir: &Path, package: &str) -> bool {
    find_reachable_package_dir(project_dir, package).is_some()
}

fn safe_relative_package_path(pkg_dir: &Path, raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_EXPORT_TARGET_LEN
        || trimmed.contains('\0')
        || trimmed.contains('\\')
    {
        return None;
    }
    let rel = trimmed.strip_prefix("./").unwrap_or(trimmed);
    let path = Path::new(rel);
    if path.is_absolute() {
        return None;
    }
    let mut joined = pkg_dir.to_path_buf();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(seg) => joined.push(seg),
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => return None,
        }
    }
    Some(joined)
}

fn safe_relative_package_path_from_subdir(
    pkg_dir: &Path,
    subdir: Option<&str>,
    raw: &str,
) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_EXPORT_TARGET_LEN
        || trimmed.contains('\0')
        || trimmed.contains('\\')
    {
        return None;
    }
    let rel = trimmed.strip_prefix("./").unwrap_or(trimmed);
    let path = Path::new(rel);
    if path.is_absolute() {
        return None;
    }
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    if let Some(sub) = subdir {
        let sub_trimmed = sub.trim();
        let sub_rel = sub_trimmed.strip_prefix("./").unwrap_or(sub_trimmed);
        for component in Path::new(sub_rel).components() {
            match component {
                std::path::Component::CurDir => {}
                std::path::Component::Normal(seg) => stack.push(seg.to_os_string()),
                std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_) => return None,
            }
        }
    }
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(seg) => stack.push(seg.to_os_string()),
            std::path::Component::ParentDir => {
                stack.pop()?;
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => return None,
        }
    }
    let mut joined = pkg_dir.to_path_buf();
    for seg in stack {
        joined.push(seg);
    }
    Some(joined)
}

fn js_target_has_sibling_dts_in(pkg_dir: &Path, subdir: Option<&str>, target: &str) -> bool {
    let Some(resolved) = safe_relative_package_path_from_subdir(pkg_dir, subdir, target) else {
        return false;
    };
    let raw_str = resolved.to_string_lossy();
    let stem = raw_str
        .strip_suffix(".mjs")
        .or_else(|| raw_str.strip_suffix(".cjs"))
        .or_else(|| raw_str.strip_suffix(".jsx"))
        .or_else(|| raw_str.strip_suffix(".js"))
        .unwrap_or(&raw_str);
    for suffix in [".d.ts", ".d.mts", ".d.cts"] {
        let mut candidate = String::with_capacity(stem.len() + suffix.len());
        candidate.push_str(stem);
        candidate.push_str(suffix);
        if Path::new(&candidate).is_file() {
            return true;
        }
    }
    if resolved.is_dir() {
        return ["index.d.ts", "index.d.mts", "index.d.cts"]
            .iter()
            .any(|idx| resolved.join(idx).is_file());
    }
    false
}

fn js_target_has_sibling_dts(pkg_dir: &Path, target: &str) -> bool {
    js_target_has_sibling_dts_in(pkg_dir, None, target)
}

fn subpath_has_unmapped_bundled_types(pkg_dir: &Path, subpath: &str) -> bool {
    if js_target_has_sibling_dts(pkg_dir, subpath) {
        return true;
    }
    let Some(resolved) = safe_relative_package_path(pkg_dir, subpath) else {
        return false;
    };
    if resolved.is_dir()
        && let Ok(raw) = lpm_common::read_text_file_capped(
            &resolved.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        && let Ok(val) =
            serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&raw))
        && (["types", "typings"].iter().any(|key| {
            val.get(*key)
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
        }) || val
            .get("main")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|main| js_target_has_sibling_dts_in(pkg_dir, Some(subpath), main)))
    {
        return true;
    }
    false
}

fn is_non_code_asset_subpath(subpath: &str) -> bool {
    let without_query = subpath
        .split_once('?')
        .map_or(subpath, |(base, _)| base)
        .split_once('#')
        .map_or_else(
            || subpath.split_once('?').map_or(subpath, |(base, _)| base),
            |(base, _)| base,
        );
    let lower = without_query.to_ascii_lowercase();
    lower == "package.json"
        || [
            ".css", ".scss", ".sass", ".less", ".styl", ".svg", ".png", ".jpg", ".jpeg", ".gif",
            ".webp", ".avif", ".ico", ".bmp", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".json",
            ".wasm", ".txt", ".md", ".mdx", ".html", ".xml", ".yaml", ".yml", ".mp3", ".mp4",
            ".webm", ".ogg", ".wav", ".pdf",
        ]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn json_value_has_non_empty_string(value: &serde_json::Value, depth: usize) -> bool {
    if depth == 0 {
        return false;
    }
    match value {
        serde_json::Value::String(s) => !s.trim().is_empty(),
        serde_json::Value::Object(map) => map
            .values()
            .any(|v| json_value_has_non_empty_string(v, depth - 1)),
        serde_json::Value::Array(items) => items
            .iter()
            .any(|v| json_value_has_non_empty_string(v, depth - 1)),
        _ => false,
    }
}

#[derive(Debug, Clone)]
enum ExportTargetMatch {
    Exact,
    Wildcard(String),
    FolderPrefix(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExportSubpathCoverage {
    Covered,
    UncoveredMapped,
    Unmapped,
    Indeterminate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExportTargetCheck {
    Typed,
    AssetOnly,
    Disabled,
    Untyped,
    Indeterminate,
}

fn json_export_target_has_types(
    pkg_dir: &Path,
    value: &serde_json::Value,
    target_match: &ExportTargetMatch,
    depth: usize,
    remaining_subpath_probes: &mut usize,
    remaining_total_probes: &mut usize,
) -> ExportTargetCheck {
    if depth == 0 {
        return ExportTargetCheck::Indeterminate;
    }
    match value {
        serde_json::Value::String(target) => {
            if *remaining_subpath_probes == 0 || *remaining_total_probes == 0 {
                return ExportTargetCheck::Indeterminate;
            }
            *remaining_subpath_probes -= 1;
            *remaining_total_probes -= 1;
            let expanded;
            let resolved_target = match target_match {
                ExportTargetMatch::Wildcard(rep) if target.contains('*') => {
                    let count = target.bytes().filter(|&b| b == b'*').count();
                    let projected_len = target
                        .len()
                        .saturating_sub(count)
                        .saturating_add(count.saturating_mul(rep.len()));
                    if projected_len > MAX_EXPORT_TARGET_LEN {
                        return ExportTargetCheck::Untyped;
                    }
                    expanded = target.replace('*', rep);
                    expanded.as_str()
                }
                ExportTargetMatch::FolderPrefix(rest) if target.ends_with('/') => {
                    if target.len().saturating_add(rest.len()) > MAX_EXPORT_TARGET_LEN {
                        return ExportTargetCheck::Untyped;
                    }
                    expanded = format!("{target}{rest}");
                    expanded.as_str()
                }
                _ => target.as_str(),
            };
            if resolved_target.len() > MAX_EXPORT_TARGET_LEN {
                return ExportTargetCheck::Untyped;
            }
            if resolved_target.ends_with(".d.ts")
                || resolved_target.ends_with(".d.mts")
                || resolved_target.ends_with(".d.cts")
            {
                ExportTargetCheck::Typed
            } else if is_non_code_asset_subpath(resolved_target) {
                ExportTargetCheck::AssetOnly
            } else if js_target_has_sibling_dts(pkg_dir, resolved_target) {
                ExportTargetCheck::Typed
            } else {
                ExportTargetCheck::Untyped
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(types_val) = map.get("types")
                && json_value_has_non_empty_string(types_val, depth - 1)
            {
                return ExportTargetCheck::Typed;
            }
            let mut saw_indeterminate = false;
            let mut saw_untyped = false;
            let mut saw_asset = false;
            let mut saw_disabled = false;
            for child in map.values() {
                match json_export_target_has_types(
                    pkg_dir,
                    child,
                    target_match,
                    depth - 1,
                    remaining_subpath_probes,
                    remaining_total_probes,
                ) {
                    ExportTargetCheck::Typed => return ExportTargetCheck::Typed,
                    ExportTargetCheck::Indeterminate => saw_indeterminate = true,
                    ExportTargetCheck::Untyped => saw_untyped = true,
                    ExportTargetCheck::AssetOnly => saw_asset = true,
                    ExportTargetCheck::Disabled => saw_disabled = true,
                }
            }
            if saw_indeterminate {
                ExportTargetCheck::Indeterminate
            } else if saw_untyped {
                ExportTargetCheck::Untyped
            } else if saw_asset {
                ExportTargetCheck::AssetOnly
            } else if saw_disabled {
                ExportTargetCheck::Disabled
            } else {
                ExportTargetCheck::Untyped
            }
        }
        serde_json::Value::Array(items) => {
            let mut saw_indeterminate = false;
            let mut saw_untyped = false;
            let mut saw_asset = false;
            let mut saw_disabled = false;
            for child in items {
                match json_export_target_has_types(
                    pkg_dir,
                    child,
                    target_match,
                    depth - 1,
                    remaining_subpath_probes,
                    remaining_total_probes,
                ) {
                    ExportTargetCheck::Typed => return ExportTargetCheck::Typed,
                    ExportTargetCheck::Indeterminate => saw_indeterminate = true,
                    ExportTargetCheck::Untyped => saw_untyped = true,
                    ExportTargetCheck::AssetOnly => saw_asset = true,
                    ExportTargetCheck::Disabled => saw_disabled = true,
                }
            }
            if saw_indeterminate {
                ExportTargetCheck::Indeterminate
            } else if saw_untyped {
                ExportTargetCheck::Untyped
            } else if saw_asset {
                ExportTargetCheck::AssetOnly
            } else if saw_disabled {
                ExportTargetCheck::Disabled
            } else {
                ExportTargetCheck::Untyped
            }
        }
        serde_json::Value::Null => ExportTargetCheck::Disabled,
        _ => ExportTargetCheck::Untyped,
    }
}

fn lookup_subpath_export<'a>(
    exports_map: &'a serde_json::Map<String, serde_json::Value>,
    subpath_key: &str,
) -> Option<(&'a serde_json::Value, ExportTargetMatch)> {
    if let Some(exact) = exports_map.get(subpath_key) {
        return Some((exact, ExportTargetMatch::Exact));
    }
    let mut best_wildcard: Option<((usize, usize), &'a serde_json::Value, String)> = None;
    let mut best_folder: Option<(usize, &'a serde_json::Value, String)> = None;
    for (pattern, target) in exports_map {
        if let Some((prefix, suffix)) = pattern.split_once('*') {
            if suffix.contains('*') {
                continue;
            }
            if let Some(rest) = subpath_key.strip_prefix(prefix)
                && let Some(matched) = rest.strip_suffix(suffix)
            {
                // Node's PATTERN_KEY_COMPARE compares prefix length first, then suffix length.
                let score = (prefix.len(), suffix.len());
                if best_wildcard
                    .as_ref()
                    .is_none_or(|(best_score, _, _)| score > *best_score)
                {
                    best_wildcard = Some((score, target, matched.to_string()));
                }
            }
        } else if pattern.ends_with('/')
            && let Some(rest) = subpath_key.strip_prefix(pattern.as_str())
            && !rest.is_empty()
            && best_folder
                .as_ref()
                .is_none_or(|(best_len, _, _)| pattern.len() > *best_len)
        {
            best_folder = Some((pattern.len(), target, rest.to_string()));
        }
    }
    match (best_wildcard, best_folder) {
        (Some(((w_prefix_len, _), w_val, w_rep)), Some((f_len, f_val, f_rest))) => {
            // Node/TS `comparePatternKeys` counts the `*` position + 1, so wildcard wins ties.
            if f_len > w_prefix_len + 1 {
                Some((f_val, ExportTargetMatch::FolderPrefix(f_rest)))
            } else {
                Some((w_val, ExportTargetMatch::Wildcard(w_rep)))
            }
        }
        (Some((_, val, rep)), None) => Some((val, ExportTargetMatch::Wildcard(rep))),
        (None, Some((_, val, rest))) => Some((val, ExportTargetMatch::FolderPrefix(rest))),
        (None, None) => None,
    }
}

fn types_versions_pattern_matches_subpath(pattern: &str, subpath: Option<&str>) -> bool {
    let norm = pattern.trim().strip_prefix("./").unwrap_or(pattern.trim());
    if norm.is_empty() {
        return false;
    }
    match subpath {
        None => norm == "*" || norm == "." || norm == "index" || norm == "index.js",
        Some(sub) => {
            let sub_norm = sub.strip_prefix("./").unwrap_or(sub);
            if norm == sub_norm {
                return true;
            }
            if let Some((prefix, suffix)) = norm.split_once('*')
                && !suffix.contains('*')
                && sub_norm.len() >= prefix.len() + suffix.len()
                && sub_norm.starts_with(prefix)
                && sub_norm.ends_with(suffix)
            {
                return true;
            }
            false
        }
    }
}

fn types_versions_covers_root(
    types_versions: Option<&serde_json::Map<String, serde_json::Value>>,
    main_entry: Option<&str>,
) -> bool {
    if types_versions_covers_subpath(types_versions, None) {
        return true;
    }
    let Some(main) = main_entry.map(str::trim).filter(|m| !m.is_empty()) else {
        return false;
    };
    let main_norm = main.strip_prefix("./").unwrap_or(main);
    if types_versions_covers_subpath(types_versions, Some(main_norm)) {
        return true;
    }
    let stem = main_norm
        .strip_suffix(".mjs")
        .or_else(|| main_norm.strip_suffix(".cjs"))
        .or_else(|| main_norm.strip_suffix(".jsx"))
        .or_else(|| main_norm.strip_suffix(".js"));
    stem.is_some_and(|s| types_versions_covers_subpath(types_versions, Some(s)))
}

fn types_versions_covers_subpath(
    types_versions: Option<&serde_json::Map<String, serde_json::Value>>,
    subpath: Option<&str>,
) -> bool {
    let Some(buckets) = types_versions else {
        return false;
    };
    buckets.values().any(|bucket| {
        bucket.as_object().is_some_and(|paths_map| {
            paths_map.iter().any(|(pattern, targets)| {
                types_versions_pattern_matches_subpath(pattern, subpath)
                    && json_value_has_non_empty_string(targets, 2)
            })
        })
    })
}

fn export_covers_subpath(
    pkg_dir: &Path,
    exports: &serde_json::Value,
    subpath: Option<&str>,
    remaining_total_probes: &mut usize,
) -> ExportSubpathCoverage {
    let mut remaining_subpath_probes = MAX_EXPORT_TARGET_PROBES;
    match exports {
        serde_json::Value::Object(map) if map.keys().any(|k| k.starts_with('.')) => {
            let key = match subpath {
                Some(s) => format!("./{s}"),
                None => ".".to_string(),
            };
            match lookup_subpath_export(map, &key) {
                Some((target, target_match)) => match json_export_target_has_types(
                    pkg_dir,
                    target,
                    &target_match,
                    8,
                    &mut remaining_subpath_probes,
                    remaining_total_probes,
                ) {
                    ExportTargetCheck::Typed | ExportTargetCheck::AssetOnly => {
                        ExportSubpathCoverage::Covered
                    }
                    ExportTargetCheck::Untyped | ExportTargetCheck::Disabled => {
                        ExportSubpathCoverage::UncoveredMapped
                    }
                    ExportTargetCheck::Indeterminate => ExportSubpathCoverage::Indeterminate,
                },
                None => ExportSubpathCoverage::Unmapped,
            }
        }
        other => match subpath {
            None => match json_export_target_has_types(
                pkg_dir,
                other,
                &ExportTargetMatch::Exact,
                8,
                &mut remaining_subpath_probes,
                remaining_total_probes,
            ) {
                ExportTargetCheck::Typed | ExportTargetCheck::AssetOnly => {
                    ExportSubpathCoverage::Covered
                }
                ExportTargetCheck::Untyped | ExportTargetCheck::Disabled => {
                    ExportSubpathCoverage::UncoveredMapped
                }
                ExportTargetCheck::Indeterminate => ExportSubpathCoverage::Indeterminate,
            },
            Some(_) => ExportSubpathCoverage::Unmapped,
        },
    }
}

/// Check whether `package` installed under `project_dir` (or an ancestor
/// `node_modules`) ships bundled TypeScript declarations for the imported
/// `subpaths`. Returns `None` when the package directory or its `package.json`
/// cannot be read/parsed or export inspection hits its probe cap so callers do
/// not emit speculative `@types/*` warnings.
fn package_has_bundled_types(
    project_dir: &Path,
    package: &str,
    subpaths: &[Option<&str>],
) -> Option<bool> {
    let pkg_dir = find_reachable_package_dir(project_dir, package)?;
    let mut code_subpaths: Vec<Option<&str>> = subpaths
        .iter()
        .copied()
        .filter(|sub| sub.is_none_or(|s| !is_non_code_asset_subpath(s)))
        .collect();
    if code_subpaths.is_empty() {
        return Some(true);
    }
    code_subpaths.sort_unstable();

    let raw = lpm_common::read_text_file_capped(
        &pkg_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .ok()?;
    let val =
        serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&raw)).ok()?;

    let types_versions = val
        .get("typesVersions")
        .and_then(serde_json::Value::as_object);
    let main_entry = val.get("main").and_then(serde_json::Value::as_str);
    let root_covered = ["types", "typings"].iter().any(|key| {
        val.get(*key)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
    }) || types_versions_covers_root(types_versions, main_entry)
        || main_entry.is_some_and(|main| js_target_has_sibling_dts(&pkg_dir, main))
        || ["index.d.ts", "index.d.mts", "index.d.cts"]
            .iter()
            .any(|index_dts| pkg_dir.join(index_dts).is_file());

    let exports = val.get("exports");
    let mut remaining_total_probes = MAX_EXPORT_TOTAL_PROBES;
    let mut any_indeterminate = false;
    for sub in &code_subpaths {
        let covered = match (exports, sub) {
            (Some(exp), None) => {
                if root_covered {
                    true
                } else {
                    match export_covers_subpath(&pkg_dir, exp, None, &mut remaining_total_probes) {
                        ExportSubpathCoverage::Covered => true,
                        ExportSubpathCoverage::Indeterminate => {
                            any_indeterminate = true;
                            true
                        }
                        ExportSubpathCoverage::UncoveredMapped
                        | ExportSubpathCoverage::Unmapped => false,
                    }
                }
            }
            (Some(exp), Some(subpath)) => {
                match export_covers_subpath(
                    &pkg_dir,
                    exp,
                    Some(subpath),
                    &mut remaining_total_probes,
                ) {
                    ExportSubpathCoverage::Covered => true,
                    ExportSubpathCoverage::Indeterminate => {
                        any_indeterminate = true;
                        true
                    }
                    ExportSubpathCoverage::UncoveredMapped => {
                        types_versions_covers_subpath(types_versions, Some(subpath))
                    }
                    ExportSubpathCoverage::Unmapped => {
                        types_versions_covers_subpath(types_versions, Some(subpath))
                            || subpath_has_unmapped_bundled_types(&pkg_dir, subpath)
                    }
                }
            }
            (None, None) => root_covered,
            (None, Some(subpath)) => {
                types_versions_covers_subpath(types_versions, Some(subpath))
                    || subpath_has_unmapped_bundled_types(&pkg_dir, subpath)
            }
        };
        if !covered {
            return Some(false);
        }
    }
    if any_indeterminate { None } else { Some(true) }
}

fn import_subpath<'a>(specifier: &'a str, package: &str) -> Option<&'a str> {
    specifier
        .strip_prefix(package)
        .and_then(|rest| rest.strip_prefix('/'))
        .filter(|sub| !sub.is_empty())
}

/// Detect undeclared `@types/*` packages that are installed transitively for
/// packages imported in TypeScript files when the imported package itself ships
/// no bundled type declarations and the `@types/*` package is not already
/// reachable in `node_modules`.
pub fn detect_missing_transitive_types_phantoms(
    project_dir: &Path,
    imports: &[SourceImport],
    declared_packages: &HashSet<&str>,
    excluded_packages: &HashSet<&str>,
    installed_packages: &HashSet<String>,
) -> Vec<PhantomImport> {
    let uses_typescript = declared_packages.contains("typescript")
        || installed_packages.contains("typescript")
        || project_dir.join("tsconfig.json").is_file();
    if !uses_typescript {
        return Vec::new();
    }

    // Cheap pre-filter: only collect subpaths for packages whose `@types/*`
    // counterpart is actually an undeclared, non-excluded installed package.
    let candidate_types: HashSet<&str> = installed_packages
        .iter()
        .map(String::as_str)
        .filter(|name| {
            name.starts_with("@types/")
                && !declared_packages.contains(*name)
                && !excluded_packages.contains(*name)
        })
        .collect();
    if candidate_types.is_empty() {
        return Vec::new();
    }

    struct TsPackageImportSite<'a> {
        types_pkg: String,
        first: &'a SourceImport,
        count: usize,
        subpaths: HashSet<Option<&'a str>>,
    }

    let mut candidate_lookup: HashMap<&str, Option<String>> = HashMap::new();
    let mut ts_pkg_imports: HashMap<&str, TsPackageImportSite<'_>> = HashMap::new();
    for import in imports {
        if import.plugin_hint || !is_typescript_source_path(import.file.as_ref()) {
            continue;
        }
        if lpm_common::node_builtins::is_runtime_builtin(&import.specifier) {
            continue;
        }
        let Some(pkg) = import.package_name.as_deref() else {
            continue;
        };
        if excluded_packages.contains(pkg) {
            continue;
        }
        let types_pkg_opt = candidate_lookup.entry(pkg).or_insert_with(|| {
            definitely_typed_package_name(pkg)
                .filter(|types_name| candidate_types.contains(types_name.as_str()))
        });
        let Some(types_pkg) = types_pkg_opt.as_deref() else {
            continue;
        };
        let sub = import_subpath(&import.specifier, pkg);
        if sub.is_some_and(is_non_code_asset_subpath) {
            continue;
        }
        ts_pkg_imports
            .entry(pkg)
            .and_modify(|site| {
                site.count += 1;
                site.subpaths.insert(sub);
            })
            .or_insert_with(|| {
                let mut subpaths = HashSet::new();
                subpaths.insert(sub);
                TsPackageImportSite {
                    types_pkg: types_pkg.to_string(),
                    first: import,
                    count: 1,
                    subpaths,
                }
            });
    }

    let mut phantoms = Vec::new();
    for (&pkg_name, site) in &ts_pkg_imports {
        if is_package_reachable_in_node_modules(project_dir, &site.types_pkg) {
            continue;
        }
        let mut subpaths: Vec<Option<&str>> = site.subpaths.iter().copied().collect();
        subpaths.sort_unstable();
        if package_has_bundled_types(project_dir, pkg_name, &subpaths) != Some(false) {
            continue;
        }
        phantoms.push(PhantomImport {
            package_name: site.types_pkg.clone(),
            file: site.first.file.to_path_buf(),
            line: site.first.line,
            import_count: site.count,
            available_via: Some("available as a transitive dependency".to_string()),
        });
    }

    sort_phantom_imports(&mut phantoms);
    phantoms
}

fn ancestor_workspace_declares_types_node(project_dir: &Path) -> bool {
    let mut cur = project_dir.parent();
    for _ in 0..MAX_ANCESTOR_NODE_MODULES_DEPTH {
        let Some(dir) = cur else {
            break;
        };
        let pkg_path = dir.join("package.json");
        if let Ok(raw) =
            lpm_common::read_text_file_capped(&pkg_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            && let Ok(val) =
                serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&raw))
        {
            let is_workspace_root =
                val.get("workspaces").is_some() || dir.join("pnpm-workspace.yaml").is_file();
            if is_workspace_root {
                for section in [
                    "dependencies",
                    "devDependencies",
                    "optionalDependencies",
                    "peerDependencies",
                ] {
                    if val
                        .get(section)
                        .and_then(serde_json::Value::as_object)
                        .is_some_and(|map| map.contains_key("@types/node"))
                    {
                        return true;
                    }
                }
                return false;
            }
        }
        cur = dir.parent();
    }
    false
}

pub fn is_non_browser_node_path(project_dir: &Path, file_path: &Path) -> bool {
    let rel = file_path.strip_prefix(project_dir).unwrap_or(file_path);
    if let Some(ext) = rel.extension().and_then(|e| e.to_str())
        && (ext.eq_ignore_ascii_case("cjs") || ext.eq_ignore_ascii_case("mjs"))
    {
        return true;
    }
    if let Some(file_name) = rel.file_name().and_then(|n| n.to_str()) {
        let lower = file_name.to_ascii_lowercase();
        if lower.ends_with(".d.ts")
            || lower.ends_with(".d.mts")
            || lower.ends_with(".d.cts")
            || lower.contains(".config.")
            || lower.contains(".test.")
            || lower.contains(".spec.")
            || lower.contains(".server.")
            || lower.contains(".node.")
        {
            return true;
        }
    }
    let mut prev_seg: Option<String> = None;
    for component in rel.components() {
        let std::path::Component::Normal(seg) = component else {
            continue;
        };
        let lower = seg.to_string_lossy().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "scripts"
                | "script"
                | "server"
                | "tests"
                | "test"
                | "__tests__"
                | "e2e"
                | "cypress"
                | "playwright"
                | "bin"
                | "cli"
                | "tools"
                | "build"
                | ".storybook"
        ) || (lower == "api"
            && (prev_seg.is_none()
                || matches!(
                    prev_seg.as_deref(),
                    Some("pages" | "app" | "routes" | "server")
                )))
        {
            return true;
        }
        prev_seg = Some(lower);
    }
    false
}

/// Detect bare `"buffer"` runtime imports in browser/frontend source files (when
/// `@types/node` is not declared) if the npm `buffer` polyfill is installed
/// transitively, not declared, and not already reachable in `node_modules`.
pub fn detect_browser_polyfill_builtin_phantoms(
    project_dir: &Path,
    imports: &[SourceImport],
    declared_packages: &HashSet<&str>,
    excluded_packages: &HashSet<&str>,
    installed_packages: &HashSet<String>,
) -> Vec<PhantomImport> {
    const BROWSER_MARKERS: &[&str] = &[
        "vite",
        "react-dom",
        "react",
        "webpack",
        "parcel",
        "next",
        "nuxt",
        "svelte",
        "vue",
        "@angular/core",
        "solid-js",
        "preact",
    ];
    if declared_packages.contains("buffer")
        || excluded_packages.contains("buffer")
        || !installed_packages.contains("buffer")
        || declared_packages.contains("@types/node")
        || !BROWSER_MARKERS
            .iter()
            .any(|marker| declared_packages.contains(marker))
    {
        return Vec::new();
    }

    let mut first_site: Option<&SourceImport> = None;
    let mut count = 0usize;
    for import in imports {
        if import.plugin_hint || import.type_reference || import.type_only {
            continue;
        }
        if (import.specifier == "buffer" || import.specifier == "buffer/")
            && !is_non_browser_node_path(project_dir, import.file.as_ref())
        {
            if first_site.is_none() {
                first_site = Some(import);
            }
            count += 1;
        }
    }
    let Some(first) = first_site else {
        return Vec::new();
    };
    if ancestor_workspace_declares_types_node(project_dir)
        || is_package_reachable_in_node_modules(project_dir, "buffer")
    {
        return Vec::new();
    }
    vec![PhantomImport {
        package_name: "buffer".to_string(),
        file: first.file.to_path_buf(),
        line: first.line,
        import_count: count,
        available_via: Some("available as a transitive dependency".to_string()),
    }]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn make_import(file: PathBuf, line: usize, specifier: &str, pkg: &str) -> SourceImport {
        SourceImport {
            specifier: specifier.to_string(),
            package_name: Some(pkg.to_string()),
            file: Arc::from(file),
            line,
            type_reference: false,
            type_only: false,
            plugin_hint: false,
        }
    }

    #[test]
    fn definitely_typed_package_name_rejects_empty_malformed_and_existing_types_names() {
        assert_eq!(definitely_typed_package_name(""), None);
        assert_eq!(definitely_typed_package_name("@foo"), None);
        assert_eq!(definitely_typed_package_name("@/bar"), None);
        assert_eq!(definitely_typed_package_name("@foo/"), None);
        assert_eq!(definitely_typed_package_name("@foo/bar/baz"), None);
        assert_eq!(definitely_typed_package_name("@types/node"), None);
        assert_eq!(
            definitely_typed_package_name("react-redux").as_deref(),
            Some("@types/react-redux")
        );
        assert_eq!(
            definitely_typed_package_name("@acme/lib").as_deref(),
            Some("@types/acme__lib")
        );
    }

    #[test]
    fn detect_missing_transitive_types_names_undeclared_types_for_untyped_packages() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("node_modules/react-redux")).unwrap();
        std::fs::write(
            root.join("node_modules/react-redux/package.json"),
            r#"{"name":"react-redux","version":"7.2.9","main":"lib/index.js"}"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("node_modules/zod")).unwrap();
        std::fs::write(
            root.join("node_modules/zod/package.json"),
            r#"{"name":"zod","version":"3.23.0","types":"./index.d.ts"}"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("node_modules/nested-types")).unwrap();
        std::fs::write(
            root.join("node_modules/nested-types/package.json"),
            r#"{"name":"nested-types","version":"1.0.0","exports":{".":{"types":{"import":"./a.d.mts","require":"./a.d.cts"},"default":"./a.js"}}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("node_modules/yargs")).unwrap();
        std::fs::write(
            root.join("node_modules/yargs/package.json"),
            r#"{"name":"yargs","version":"17.7.2","exports":{".":"./index.cjs","./browser":{"types":"./browser.d.ts","default":"./browser.mjs"}}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("node_modules/@acme/lib")).unwrap();
        std::fs::write(
            root.join("node_modules/@acme/lib/package.json"),
            r#"{"name":"@acme/lib","version":"1.0.0"}"#,
        )
        .unwrap();
        // Already reachable @types/hoisted-pkg must not be reported.
        std::fs::create_dir_all(root.join("node_modules/hoisted-pkg")).unwrap();
        std::fs::write(
            root.join("node_modules/hoisted-pkg/package.json"),
            r#"{"name":"hoisted-pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("node_modules/@types/hoisted-pkg")).unwrap();

        let imports = vec![
            make_import(root.join("src/a.ts"), 1, "react-redux", "react-redux"),
            make_import(root.join("src/a.ts"), 2, "zod", "zod"),
            make_import(root.join("src/a.ts"), 3, "nested-types", "nested-types"),
            make_import(root.join("src/a.ts"), 4, "yargs", "yargs"),
            make_import(root.join("src/a.ts"), 5, "@acme/lib", "@acme/lib"),
            make_import(root.join("src/a.ts"), 6, "hoisted-pkg", "hoisted-pkg"),
            // Not present on disk under node_modules -> must not warn speculatively.
            make_import(root.join("src/a.ts"), 7, "not-on-disk", "not-on-disk"),
        ];
        let declared: HashSet<&str> = [
            "react-redux",
            "zod",
            "nested-types",
            "yargs",
            "@acme/lib",
            "hoisted-pkg",
            "not-on-disk",
            "typescript",
        ]
        .into_iter()
        .collect();
        let excluded: HashSet<&str> = HashSet::new();
        let installed: HashSet<String> = [
            "react-redux",
            "@types/react-redux",
            "zod",
            "@types/zod",
            "nested-types",
            "@types/nested-types",
            "yargs",
            "@types/yargs",
            "@acme/lib",
            "@types/acme__lib",
            "hoisted-pkg",
            "@types/hoisted-pkg",
            "not-on-disk",
            "@types/not-on-disk",
            "typescript",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let found = detect_missing_transitive_types_phantoms(
            root, &imports, &declared, &excluded, &installed,
        );
        let names: Vec<&str> = found.iter().map(|p| p.package_name.as_str()).collect();
        assert_eq!(
            names,
            vec!["@types/acme__lib", "@types/react-redux", "@types/yargs"]
        );
    }

    #[test]
    fn detect_browser_polyfill_builtin_phantoms_flags_browser_src_only_and_skips_node_or_type_only()
    {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let imports = vec![make_import(root.join("src/a.ts"), 1, "buffer", "buffer")];
        let excluded: HashSet<&str> = HashSet::new();
        let installed: HashSet<String> = ["buffer".to_string()].into_iter().collect();

        let browser_declared: HashSet<&str> = ["react", "vite"].into_iter().collect();
        let found = detect_browser_polyfill_builtin_phantoms(
            root,
            &imports,
            &browser_declared,
            &excluded,
            &installed,
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].package_name, "buffer");

        // Server, config, test, script, .mjs/.cjs, and `import type` sites must be skipped.
        let mut type_only_import = make_import(root.join("src/types.ts"), 1, "buffer", "buffer");
        type_only_import.type_only = true;
        let non_browser_imports = vec![
            make_import(root.join("scripts/gen.js"), 1, "buffer", "buffer"),
            make_import(root.join("server/api.ts"), 1, "buffer", "buffer"),
            make_import(root.join("vite.config.ts"), 1, "buffer", "buffer"),
            make_import(root.join("src/app.test.ts"), 1, "buffer", "buffer"),
            make_import(root.join("src/build.mjs"), 1, "buffer", "buffer"),
            type_only_import,
        ];
        assert!(
            detect_browser_polyfill_builtin_phantoms(
                root,
                &non_browser_imports,
                &browser_declared,
                &excluded,
                &installed,
            )
            .is_empty(),
            "node/script/config/test/type-only buffer imports must not be flagged"
        );

        let node_declared: HashSet<&str> = ["react", "@types/node"].into_iter().collect();
        assert!(
            detect_browser_polyfill_builtin_phantoms(
                root,
                &imports,
                &node_declared,
                &excluded,
                &installed,
            )
            .is_empty(),
            "projects declaring @types/node must not flag bare buffer imports"
        );
    }

    #[test]
    fn package_has_bundled_types_handles_malformed_json_asset_subpaths_and_untyped_exports() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Malformed package.json must return None (fail-safe, no speculative warning).
        let bad_dir = root.join("node_modules/broken-pkg");
        std::fs::create_dir_all(&bad_dir).unwrap();
        std::fs::write(bad_dir.join("package.json"), "{not-json").unwrap();
        assert_eq!(package_has_bundled_types(root, "broken-pkg", &[None]), None);

        // Asset-only subpaths (CSS, package.json) never require @types/*.
        let asset_dir = root.join("node_modules/ui-kit");
        std::fs::create_dir_all(&asset_dir).unwrap();
        std::fs::write(asset_dir.join("package.json"), r#"{"name":"ui-kit"}"#).unwrap();
        assert_eq!(
            package_has_bundled_types(
                root,
                "ui-kit",
                &[Some("dist/style.css"), Some("package.json")]
            ),
            Some(true)
        );

        // Unmapped subpath with sibling .d.ts or subdir package.json `types`.
        let sub_dir = root.join("node_modules/sub-pkg");
        std::fs::create_dir_all(sub_dir.join("lib")).unwrap();
        std::fs::create_dir_all(sub_dir.join("feature")).unwrap();
        std::fs::write(sub_dir.join("package.json"), r#"{"name":"sub-pkg"}"#).unwrap();
        std::fs::write(sub_dir.join("lib/bar.d.ts"), "export const x: number;\n").unwrap();
        std::fs::write(
            sub_dir.join("feature/package.json"),
            r#"{"types":"./index.d.ts"}"#,
        )
        .unwrap();
        assert_eq!(
            package_has_bundled_types(root, "sub-pkg", &[Some("lib/bar"), Some("feature")]),
            Some(true)
        );

        // Root `types` must NOT override an `exports`-mapped subpath that lacks types.
        let exp_dir = root.join("node_modules/mixed-exports");
        std::fs::create_dir_all(&exp_dir).unwrap();
        std::fs::write(
            exp_dir.join("package.json"),
            r#"{
                "name": "mixed-exports",
                "types": "./index.d.ts",
                "exports": {
                    ".": { "types": "./index.d.ts", "default": "./index.js" },
                    "./legacy": "./legacy.js"
                }
            }"#,
        )
        .unwrap();
        assert_eq!(
            package_has_bundled_types(root, "mixed-exports", &[Some("legacy")]),
            Some(false)
        );
        assert_eq!(
            package_has_bundled_types(root, "mixed-exports", &[None]),
            Some(true)
        );
    }

    #[test]
    fn package_has_bundled_types_handles_combined_root_and_subpath_types_versions_folders_and_probe_cap()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Root covered by top-level `types` + typed subpath export in `exports`.
        let combined_dir = root.join("node_modules/combined-pkg");
        std::fs::create_dir_all(&combined_dir).unwrap();
        std::fs::write(
            combined_dir.join("package.json"),
            r#"{
                "name": "combined-pkg",
                "types": "./index.d.ts",
                "exports": {
                    ".": "./index.js",
                    "./utils": { "types": "./utils.d.ts", "default": "./utils.js" }
                }
            }"#,
        )
        .unwrap();
        assert_eq!(
            package_has_bundled_types(root, "combined-pkg", &[None, Some("utils")]),
            Some(true)
        );

        // `typesVersions` covers mapped subpaths even when `exports` has no `types` condition.
        let tv_dir = root.join("node_modules/tv-pkg");
        std::fs::create_dir_all(&tv_dir).unwrap();
        std::fs::write(
            tv_dir.join("package.json"),
            r#"{
                "name": "tv-pkg",
                "exports": { "./sub": "./sub.js" },
                "typesVersions": { "*": { "sub": ["sub.d.ts"] } }
            }"#,
        )
        .unwrap();
        assert_eq!(
            package_has_bundled_types(root, "tv-pkg", &[Some("sub")]),
            Some(true)
        );

        // Trailing-slash folder export resolves sibling `.d.ts`.
        let folder_dir = root.join("node_modules/folder-pkg");
        std::fs::create_dir_all(folder_dir.join("dist")).unwrap();
        std::fs::write(
            folder_dir.join("package.json"),
            r#"{"name":"folder-pkg","exports":{"./lib/":"./dist/"}}"#,
        )
        .unwrap();
        std::fs::write(folder_dir.join("dist/foo.d.ts"), "export const a = 1;\n").unwrap();
        assert_eq!(
            package_has_bundled_types(root, "folder-pkg", &[Some("lib/foo.js")]),
            Some(true)
        );

        // Exhausting the probe budget returns `None` (indeterminate) instead of `Some(false)`.
        let big_dir = root.join("node_modules/huge-exports");
        std::fs::create_dir_all(&big_dir).unwrap();
        let fallback_list: Vec<String> = (0..70).map(|i| format!("./missing-{i}.js")).collect();
        let big_pkg = serde_json::json!({
            "name": "huge-exports",
            "exports": {
                ".": fallback_list
            }
        });
        std::fs::write(big_dir.join("package.json"), big_pkg.to_string()).unwrap();
        assert_eq!(
            package_has_bundled_types(root, "huge-exports", &[None]),
            None
        );

        // `typesVersions` only covers subpaths matching its mapping patterns, not unrelated untyped exports.
        let tv_dir = root.join("node_modules/tv-pkg");
        std::fs::create_dir_all(&tv_dir).unwrap();
        std::fs::write(
            tv_dir.join("package.json"),
            r#"{"name":"tv-pkg","exports":{"./utils":"./dist/utils.js","./legacy":"./dist/legacy.js"},"typesVersions":{"*":{"utils":["dist/utils.d.ts"]}}}"#,
        )
        .unwrap();
        assert_eq!(
            package_has_bundled_types(root, "tv-pkg", &[Some("utils")]),
            Some(true)
        );
        assert_eq!(
            package_has_bundled_types(root, "tv-pkg", &[Some("legacy")]),
            Some(false)
        );

        // Subpath stub `package.json` with `"main": "../dist/feature.js"` resolves relative to package root.
        let sub_dir = root.join("node_modules/sub-main-pkg");
        std::fs::create_dir_all(sub_dir.join("feature")).unwrap();
        std::fs::create_dir_all(sub_dir.join("dist")).unwrap();
        std::fs::write(sub_dir.join("package.json"), r#"{"name":"sub-main-pkg"}"#).unwrap();
        std::fs::write(
            sub_dir.join("feature/package.json"),
            r#"{"main":"../dist/feature.js"}"#,
        )
        .unwrap();
        std::fs::write(sub_dir.join("dist/feature.d.ts"), "export const f = 1;\n").unwrap();
        assert_eq!(
            package_has_bundled_types(root, "sub-main-pkg", &[Some("feature")]),
            Some(true)
        );

        // Root `typesVersions` matching `main` entry covers root import.
        let main_tv_dir = root.join("node_modules/main-tv-pkg");
        std::fs::create_dir_all(&main_tv_dir).unwrap();
        std::fs::write(
            main_tv_dir.join("package.json"),
            r#"{"name":"main-tv-pkg","main":"dist/index.js","typesVersions":{"*":{"dist/index.js":["types/index.d.ts"]}}}"#,
        )
        .unwrap();
        assert_eq!(
            package_has_bundled_types(root, "main-tv-pkg", &[None]),
            Some(true)
        );

        // Conditional export with `"style": "./style.css"` (even with `style.css.d.ts`) +
        // untyped `"default": "./index.js"` must remain untyped, while pure asset exports
        // (including with a `null` disabled branch) stay covered.
        let style_js_dir = root.join("node_modules/style-js-pkg");
        std::fs::create_dir_all(&style_js_dir).unwrap();
        std::fs::write(
            style_js_dir.join("package.json"),
            r#"{"name":"style-js-pkg","exports":{".":{"style":"./style.css","default":"./index.js"},"./css":{"node":{"import":null,"require":null},"default":"./style.css"}}}"#,
        )
        .unwrap();
        std::fs::write(style_js_dir.join("style.css.d.ts"), "export {};\n").unwrap();
        assert_eq!(
            package_has_bundled_types(root, "style-js-pkg", &[None]),
            Some(false)
        );
        assert_eq!(
            package_has_bundled_types(root, "style-js-pkg", &[Some("css")]),
            Some(true)
        );

        // Folder vs wildcard tie (`./lib/` vs `./lib*`): wildcard wins per TS `comparePatternKeys`.
        let tie_dir = root.join("node_modules/tie-pkg");
        std::fs::create_dir_all(tie_dir.join("typed")).unwrap();
        std::fs::write(
            tie_dir.join("package.json"),
            r#"{"name":"tie-pkg","exports":{"./lib/":"./typed/","./lib*":"./untyped*"}}"#,
        )
        .unwrap();
        std::fs::write(tie_dir.join("typed/a.d.ts"), "export const a = 1;\n").unwrap();
        assert_eq!(
            package_has_bundled_types(root, "tie-pkg", &[Some("lib/a")]),
            Some(false)
        );
    }

    #[test]
    fn is_non_browser_node_path_skips_declaration_files_and_leading_dot_api_paths() {
        let root = Path::new("/proj");
        assert!(is_non_browser_node_path(
            root,
            Path::new("/proj/src/env.d.ts")
        ));
        assert!(is_non_browser_node_path(
            root,
            Path::new("./api/handler.ts")
        ));
        assert!(!is_non_browser_node_path(
            root,
            Path::new("/proj/src/api/client.ts")
        ));
    }
}
