use lpm_common::LpmError;
#[cfg(any(target_os = "macos", windows))]
use std::collections::HashSet;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

const RUNTIME_SOURCE_TEXT_SIZE_CAP_BYTES: u64 = 64 * 1024 * 1024;

pub(super) fn is_runtime_source_text_file(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if file_name.ends_with(".d.ts")
        || file_name.ends_with(".d.cts")
        || file_name.ends_with(".d.mts")
    {
        return false;
    }

    matches!(
        path.extension().and_then(|e| e.to_str()).unwrap_or(""),
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts"
    )
}

pub(super) fn read_runtime_source_text(path: &Path) -> Result<Option<String>, LpmError> {
    if !is_runtime_source_text_file(path) {
        return Ok(None);
    }
    match lpm_common::read_text_file_capped(path, RUNTIME_SOURCE_TEXT_SIZE_CAP_BYTES) {
        Ok(content) => Ok(Some(content)),
        Err(lpm_common::BoundedReadError::InvalidUtf8 { .. }) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Reads the package's `lpm.config.json`, checked against its schema.
pub(super) fn read_lpm_config(
    extract_dir: &Path,
) -> Result<Option<lpm_source_config::SourceConfig>, LpmError> {
    let path = extract_dir.join("lpm.config.json");
    let content =
        match lpm_common::read_text_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES) {
            Ok(content) => content,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
    let document = crate::lpm_config::parse_and_validate(&path, &content)?;
    lpm_source_config::SourceConfig::from_validated(document).map(Some)
}

/// What a package's file rules deliver for a set of answers.
#[derive(Debug)]
pub(super) struct ConfiguredFiles {
    /// Source and destination paths, relative to the package and the
    /// install directory (or slot directory when `file_slots[i]` is `Some`).
    pub files: Vec<(String, String)>,
    /// Optional destination slot for each entry in `files`.
    pub file_slots: Vec<Option<lpm_source_config::FileSlot>>,
    /// Whether each entry in `files` came from a `template: true` rule.
    pub file_is_template: Vec<bool>,
    /// Whether each rule delivers at least one file, by its index.
    pub delivering_rules: Vec<bool>,
}

/// The string questions a package's template rules fill, read before any
/// question is asked.
#[derive(Default)]
pub(super) struct TemplateScan<'c> {
    /// The questions each rule's paths and files name, by its index.
    pub fields_by_rule: Vec<BTreeSet<&'c str>>,
    pub fields: BTreeSet<&'c str>,
}

/// Reads every template rule's paths and files for the questions they
/// fill. It doesn't depend on the answers, so prompts can hold the answers
/// to a template's rules.
pub(super) fn scan_templates<'c>(
    index: &mut ScopedSourceIndex<'_>,
    config: &'c lpm_source_config::SourceConfig,
) -> Result<TemplateScan<'c>, LpmError> {
    let rules = config.files.as_deref().unwrap_or_default();
    let mut scan = TemplateScan {
        fields_by_rule: vec![BTreeSet::new(); rules.len()],
        ..TemplateScan::default()
    };
    for (rule_index, rule) in rules.iter().enumerate() {
        if !rule.template || rule.include == lpm_source_config::Include::Never {
            continue;
        }
        validate_source_selector(&rule.src)?;
        let pattern = normalize_logical_path(&rule.src);
        let fields = &mut scan.fields_by_rule[rule_index];
        for (path, source) in index.expand_pattern(&pattern)? {
            let destination =
                lpm_source_config::destination(&pattern, rule.dest.as_deref(), &source);
            fields.extend(config.template_fields(&destination));
            if let Some(text) = read_template_text(&path)? {
                fields.extend(config.template_fields(&text));
            }
        }
        scan.fields.extend(fields.iter().copied());
    }
    Ok(scan)
}

/// A template file's text, or `None` for a binary file or one larger than
/// [`lpm_source_config::MAX_TEMPLATE_FILE_BYTES`], which `lpm add` copies
/// as it is.
pub(super) fn read_template_text(path: &Path) -> Result<Option<String>, LpmError> {
    match lpm_common::read_text_file_capped(path, lpm_source_config::MAX_TEMPLATE_FILE_BYTES) {
        Ok(content) => Ok(Some(content)),
        Err(
            lpm_common::BoundedReadError::InvalidUtf8 { .. }
            | lpm_common::BoundedReadError::TooLarge { .. },
        ) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// The files the rules `selection` includes deliver.
pub(super) fn filter_config_files(
    index: &mut ScopedSourceIndex<'_>,
    files_rules: &[lpm_source_config::FileRule],
    selection: &lpm_source_config::Selection<'_>,
) -> Result<ConfiguredFiles, LpmError> {
    let mut files = Vec::new();
    let mut file_slots = Vec::new();
    let mut file_is_template = Vec::new();
    let mut delivering_rules = vec![false; files_rules.len()];

    for (rule_index, rule) in files_rules.iter().enumerate() {
        if !selection.includes(rule) {
            continue;
        }
        validate_source_selector(&rule.src)?;
        let src_pattern = normalize_logical_path(&rule.src);
        let expanded = index.expand_pattern(&src_pattern)?;
        delivering_rules[rule_index] = !expanded.is_empty();
        for (_, src_rel) in expanded {
            let mut dest_rel =
                lpm_source_config::destination(&src_pattern, rule.dest.as_deref(), &src_rel);
            if rule.template {
                dest_rel = selection.fill(&dest_rel).into_owned();
            }
            files.push((src_rel, dest_rel));
            file_slots.push(rule.slot);
            file_is_template.push(rule.template);
        }
    }

    Ok(ConfiguredFiles {
        files,
        file_slots,
        file_is_template,
        delivering_rules,
    })
}

/// The extracted package's files as rules select them, each folder listed
/// once however many rules read it.
pub(super) struct ScopedSourceIndex<'a> {
    extract_dir: &'a Path,
    dir_entries: HashMap<String, Option<Vec<(String, PathBuf)>>>,
    subtree_files: HashMap<String, Vec<(PathBuf, String)>>,
    full_index: Option<BTreeMap<String, PathBuf>>,
    /// Entries skipped because their names hold `\` that a pattern would
    /// have selected, by full path.
    pub(super) left_out: BTreeSet<PathBuf>,
    /// Built on first use by [`skipped_files`].
    skipped_files: Option<BTreeMap<String, PathBuf>>,
    /// Each folder's entry names as the disk spells them, by its path,
    /// read once for every exact-case check under it.
    #[cfg(any(target_os = "macos", windows))]
    exact_names: HashMap<String, HashSet<String>>,
}

impl<'a> ScopedSourceIndex<'a> {
    pub(super) fn new(extract_dir: &'a Path) -> Self {
        Self {
            extract_dir,
            dir_entries: HashMap::new(),
            subtree_files: HashMap::new(),
            full_index: None,
            left_out: BTreeSet::new(),
            skipped_files: None,
            #[cfg(any(target_os = "macos", windows))]
            exact_names: HashMap::new(),
        }
    }

    /// Resolve a normalized relative directory path inside `extract_dir` ensuring no
    /// component along the path is a symlink and each component matches its exact on-disk name.
    fn resolve_real_dir(&mut self, dir_rel: &str) -> Result<Option<PathBuf>, LpmError> {
        let trimmed = dir_rel.trim_matches('/');
        if trimmed.is_empty() || trimmed == "." {
            return Ok(Some(self.extract_dir.to_path_buf()));
        }
        let mut current_path = self.extract_dir.to_path_buf();
        let mut current_rel = String::new();
        for segment in trimmed.split('/') {
            if segment.is_empty() || segment == "." {
                continue;
            }
            // Never above the package, whatever the file system's names; and
            // only normalized paths, so a `\` or a drive can't step out on
            // a file system that reads them.
            if segment == ".."
                || segment.contains('\\')
                || lpm_source_config::starts_with_drive(segment)
            {
                return Ok(None);
            }
            let next_path = current_path.join(segment);
            let metadata = match std::fs::symlink_metadata(&next_path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(LpmError::Io(error)),
            };
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Ok(None);
            }
            // On case-insensitive filesystems, verify the exact entry name exists in parent.
            #[cfg(any(target_os = "macos", windows))]
            {
                if !self.exact_names.contains_key(&current_rel) {
                    let names = std::fs::read_dir(&current_path)?
                        .filter_map(Result::ok)
                        .filter_map(|entry| entry.file_name().into_string().ok())
                        .collect();
                    self.exact_names.insert(current_rel.clone(), names);
                }
                if !self.exact_names[&current_rel].contains(segment) {
                    return Ok(None);
                }
            }
            if !current_rel.is_empty() {
                current_rel.push('/');
            }
            current_rel.push_str(segment);
            current_path = next_path;
        }
        Ok(Some(current_path))
    }

    fn read_dir_regular_files(
        &mut self,
        dir_rel: &str,
    ) -> Result<Option<&[(String, PathBuf)]>, LpmError> {
        let normalized_dir = dir_rel.trim_matches('/');
        let key = if normalized_dir == "." {
            String::new()
        } else {
            normalized_dir.to_string()
        };
        if !self.dir_entries.contains_key(&key) {
            let loaded = match self.resolve_real_dir(&key)? {
                Some(abs_dir) => {
                    let mut entries =
                        std::fs::read_dir(&abs_dir)?.collect::<Result<Vec<_>, _>>()?;
                    entries.sort_unstable_by_key(std::fs::DirEntry::file_name);
                    let mut files = Vec::new();
                    for entry in entries {
                        if names_more_than_one_folder(&entry.file_name()) {
                            continue;
                        }
                        let path = entry.path();
                        let metadata = std::fs::symlink_metadata(&path)?;
                        if metadata.file_type().is_symlink() || !metadata.is_file() {
                            continue;
                        }
                        let file_name = entry.file_name().to_string_lossy().into_owned();
                        files.push((file_name, path));
                    }
                    files.sort_unstable_by(|left, right| left.0.cmp(&right.0));
                    Some(files)
                }
                None => None,
            };
            self.dir_entries.insert(key.clone(), loaded);
        }
        Ok(self.dir_entries.get(&key).and_then(Option::as_deref))
    }

    fn expand_pattern(&mut self, pattern: &str) -> Result<Vec<(PathBuf, String)>, LpmError> {
        if pattern.contains('\\')
            || pattern.starts_with('/')
            || lpm_source_config::starts_with_drive(pattern)
            || pattern.split('/').any(|segment| segment == "..")
        {
            return Ok(Vec::new());
        }
        let files = self.expand_listed_pattern(pattern)?;
        self.note_left_out(pattern)?;
        Ok(files)
    }

    /// Notes in `left_out` each entry skipped for a `\` in its name that
    /// `pattern` would have selected, read with `\` as a folder separator.
    fn note_left_out(&mut self, pattern: &str) -> Result<(), LpmError> {
        if cfg!(windows) {
            return Ok(());
        }
        if self.skipped_files.is_none() {
            self.skipped_files = Some(skipped_files(self.extract_dir)?);
        }
        let skipped = self.skipped_files.as_ref().expect("populated above");
        if !skipped.is_empty() {
            for (entry, _) in expand_src_pattern(skipped, pattern) {
                self.left_out.insert(entry.to_path_buf());
            }
        }
        Ok(())
    }

    fn expand_listed_pattern(&mut self, pattern: &str) -> Result<Vec<(PathBuf, String)>, LpmError> {
        if !pattern.contains('*') {
            let trimmed = pattern.trim_start_matches("./");
            let (dir_part, file_part) = match trimmed.rfind('/') {
                Some(pos) => (&trimmed[..pos], &trimmed[pos + 1..]),
                None => ("", trimmed),
            };
            if file_part.is_empty() {
                return Ok(Vec::new());
            }
            let Some(files) = self.read_dir_regular_files(dir_part)? else {
                return Ok(Vec::new());
            };
            if let Ok(idx) = files.binary_search_by(|(name, _)| name.as_str().cmp(file_part)) {
                let (_, abs_path) = &files[idx];
                let logical = if dir_part.is_empty() {
                    file_part.to_string()
                } else {
                    format!("{dir_part}/{file_part}")
                };
                return Ok(vec![(abs_path.clone(), logical)]);
            }
            return Ok(Vec::new());
        }

        if let Some(base) = pattern.strip_suffix("/**") {
            let trimmed_base = base.trim_end_matches('/');
            if !trimmed_base.contains('*') {
                if !self.subtree_files.contains_key(trimmed_base) {
                    let collected = match self.resolve_real_dir(trimmed_base)? {
                        Some(abs_dir) => {
                            let files = index_source_files_under(self.extract_dir, &abs_dir)?;
                            files
                                .into_iter()
                                .map(|(logical, absolute)| (absolute, logical))
                                .collect()
                        }
                        None => Vec::new(),
                    };
                    self.subtree_files
                        .insert(trimmed_base.to_string(), collected);
                }
                return Ok(self
                    .subtree_files
                    .get(trimmed_base)
                    .cloned()
                    .unwrap_or_default());
            }
        } else {
            let last_slash = pattern.rfind('/');
            let (dir_part, file_part) = match last_slash {
                Some(pos) => (&pattern[..pos], &pattern[pos + 1..]),
                None => (".", pattern),
            };
            if file_part.contains('*') && !dir_part.contains('*') {
                let dir_key = if dir_part == "." { "" } else { dir_part };
                let Some(files) = self.read_dir_regular_files(dir_key)? else {
                    return Ok(Vec::new());
                };
                let prefix = if dir_key.is_empty() {
                    String::new()
                } else {
                    format!("{dir_key}/")
                };
                return Ok(files
                    .iter()
                    .filter(|(name, _)| glob_simple_match(file_part, name))
                    .map(|(name, abs_path)| (abs_path.clone(), format!("{prefix}{name}")))
                    .collect());
            }
        }

        if self.full_index.is_none() {
            self.full_index = Some(index_source_files_under(
                self.extract_dir,
                self.extract_dir,
            )?);
        }
        let full = self.full_index.as_ref().expect("populated above");
        Ok(expand_src_pattern(full, pattern)
            .into_iter()
            .map(|(path, logical)| (path.to_path_buf(), logical))
            .collect())
    }
}

fn normalize_logical_path(path: &str) -> String {
    path.replace('\\', "/")
}

/// Whether `name`, a file or folder name in an extracted package, holds a
/// `\`. Windows can't create one; elsewhere its source path, read with `\`
/// as a separator, would name a different file, so such entries are left
/// out.
fn names_more_than_one_folder(name: &std::ffi::OsStr) -> bool {
    !cfg!(windows) && name.to_string_lossy().contains('\\')
}

/// Whether `entry` is left out by [`names_more_than_one_folder`], noting
/// its path in `left_out` so `lpm add` can say how many it skipped.
fn leaves_out(
    entry: &std::fs::DirEntry,
    name: &std::ffi::OsStr,
    left_out: &mut BTreeSet<PathBuf>,
) -> bool {
    let skip = names_more_than_one_folder(name);
    if skip {
        left_out.insert(entry.path());
    }
    skip
}

/// Each file at or under an entry that [`names_more_than_one_folder`]
/// leaves out, by its source path read with `\` as a folder separator,
/// with the path of that entry. Symlinks are left out, as everywhere.
fn skipped_files(extract_dir: &Path) -> Result<BTreeMap<String, PathBuf>, LpmError> {
    fn visit(
        root: &Path,
        dir: &Path,
        skipped_entry: Option<&Path>,
        files: &mut BTreeMap<String, PathBuf>,
    ) -> Result<(), LpmError> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let metadata = std::fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink() {
                continue;
            }
            let skipped = match skipped_entry {
                Some(skipped) => Some(skipped.to_path_buf()),
                None => names_more_than_one_folder(&entry.file_name()).then(|| path.clone()),
            };
            if metadata.is_dir() {
                visit(root, &path, skipped.as_deref(), files)?;
            } else if metadata.is_file()
                && let Some(skipped) = skipped
                && let Ok(relative) = path.strip_prefix(root)
            {
                files.insert(normalize_logical_path(&relative.to_string_lossy()), skipped);
            }
        }
        Ok(())
    }

    let mut files = BTreeMap::new();
    visit(extract_dir, extract_dir, None, &mut files)?;
    Ok(files)
}

/// Checks a selector as [`normalize_logical_path`] reads it, with `\` as a
/// folder separator on every OS, so a `..` or a root written with `\` is
/// refused here too.
fn validate_source_selector(pattern: &str) -> Result<(), LpmError> {
    let normalized = lpm_source_config::with_forward_slashes(pattern);
    let path = Path::new(&*normalized);
    if normalized.is_empty()
        || path.is_absolute()
        || normalized.starts_with('/')
        || lpm_source_config::starts_with_drive(&normalized)
    {
        return Err(LpmError::SourcePackage(format!(
            "source selector '{pattern}' must be a non-empty relative path"
        )));
    }
    if normalized.split('/').any(|segment| segment == "..")
        || path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        return Err(LpmError::SourcePackage(format!(
            "source selector '{pattern}' contains a parent, root, or drive component"
        )));
    }
    Ok(())
}

fn index_source_files_under(
    extract_dir: &Path,
    start_dir: &Path,
) -> Result<BTreeMap<String, PathBuf>, LpmError> {
    fn visit(
        extract_dir: &Path,
        dir: &Path,
        files: &mut BTreeMap<String, PathBuf>,
    ) -> Result<(), LpmError> {
        let mut entries = std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_unstable_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            if names_more_than_one_folder(&entry.file_name()) {
                continue;
            }
            let path = entry.path();
            let metadata = std::fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink() {
                continue;
            }
            if metadata.is_dir() {
                visit(extract_dir, &path, files)?;
            } else if metadata.is_file()
                && let Ok(relative) = path.strip_prefix(extract_dir)
            {
                let logical = normalize_logical_path(&relative.to_string_lossy());
                files.insert(logical, path);
            }
        }
        Ok(())
    }

    let mut files = BTreeMap::new();
    visit(extract_dir, start_dir, &mut files)?;
    Ok(files)
}

fn expand_src_pattern<'a>(
    files: &'a BTreeMap<String, PathBuf>,
    pattern: &str,
) -> Vec<(&'a Path, String)> {
    if !pattern.contains('*') {
        return files
            .get_key_value(pattern)
            .map(|(logical, absolute)| vec![(absolute.as_path(), logical.clone())])
            .unwrap_or_default();
    }

    if let Some(base) = pattern.strip_suffix("/**") {
        let prefix = format!("{}/", base.trim_end_matches('/'));
        return files
            .range(prefix.clone()..)
            .take_while(|(logical, _)| logical.starts_with(&prefix))
            .map(|(logical, absolute)| (absolute.as_path(), logical.clone()))
            .collect();
    }

    // Single-directory wildcard: "dir/*.ext" or "*.md"
    let last_slash = pattern.rfind('/');
    let (dir_part, file_part) = match last_slash {
        Some(pos) => (&pattern[..pos], &pattern[pos + 1..]),
        None => (".", pattern),
    };

    if file_part.contains('*') {
        let prefix = if dir_part == "." {
            String::new()
        } else {
            format!("{dir_part}/")
        };
        return files
            .range(prefix.clone()..)
            .take_while(|(logical, _)| prefix.is_empty() || logical.starts_with(&prefix))
            .filter(|(logical, _)| {
                let name = logical.strip_prefix(&prefix).unwrap_or(logical);
                !name.contains('/') && glob_simple_match(file_part, name)
            })
            .map(|(logical, absolute)| (absolute.as_path(), logical.clone()))
            .collect();
    }

    // Fallback: treat as exact path
    Vec::new()
}

/// Match a filename against a simple glob pattern (supports `*` only).
///
/// Examples: `"*.css"` matches `"style.css"`, `"*.*"` matches `"foo.bar"`.
fn glob_simple_match(pattern: &str, name: &str) -> bool {
    let pattern = pattern.as_bytes();
    let name = name.as_bytes();
    let (mut p, mut n, mut star, mut retry) = (0, 0, None, 0);
    while n < name.len() {
        if p < pattern.len() && pattern[p] == name[n] {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            p += 1;
            retry = n;
        } else if let Some(star_index) = star {
            retry += 1;
            n = retry;
            p = star_index + 1;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

/// Collect source files, checking package.json#lpm.source first (legacy fallback),
/// then falling back to all files in the extraction directory. Entries
/// skipped for a `\` in their names are noted in `left_out`.
pub(super) fn collect_source_with_fallback(
    extract_dir: &Path,
    left_out: &mut BTreeSet<PathBuf>,
) -> Result<Vec<(String, String)>, LpmError> {
    let pkg_json_path = extract_dir.join("package.json");
    if let Ok(content) =
        lpm_common::read_text_file_capped(&pkg_json_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
        && let Ok(doc) = serde_json::from_str::<serde_json::Value>(&content)
        && let Some(source) = doc.get("lpm").and_then(|lpm| lpm.get("source"))
    {
        let source_dir = source.as_str().ok_or_else(|| {
            LpmError::SourcePackage("package.json lpm.source must be a string".to_string())
        })?;
        validate_source_selector(source_dir)?;
        let source_path = extract_dir.join(normalize_logical_path(source_dir));
        let source_path = source_path.canonicalize().map_err(|error| {
            LpmError::SourcePackage(format!("invalid lpm.source '{source_dir}': {error}"))
        })?;
        let extract_canonical = extract_dir.canonicalize()?;
        if !source_path.starts_with(&extract_canonical) {
            return Err(LpmError::SourcePackage(format!(
                "lpm.source '{source_dir}' resolves outside the extracted package"
            )));
        }
        if source_path.is_dir() {
            let mut files = Vec::new();
            collect_dir_no_skip(
                &source_path,
                &extract_canonical,
                &source_path,
                &mut files,
                left_out,
            )?;
            files.sort_unstable_by(|left, right| left.0.cmp(&right.0));
            return Ok(files);
        } else if source_path.is_file() {
            // Single file source
            let name = source_path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let src = source_path
                .strip_prefix(&extract_canonical)
                .map(|path| normalize_logical_path(&path.to_string_lossy()))
                .map_err(|_| LpmError::SourcePackage("lpm.source escaped extraction".into()))?;
            return Ok(vec![(src, name)]);
        }
        return Err(LpmError::SourcePackage(format!(
            "lpm.source '{source_dir}' is not a regular file or directory"
        )));
    }

    collect_all_source_files(extract_dir, left_out)
}

/// Collect files from a directory without the node_modules/test skip list.
/// Used for lpm.source directories where we want everything.
fn collect_dir_no_skip(
    dir: &Path,
    extract_root: &Path,
    dest_root: &Path,
    files: &mut Vec<(String, String)>,
    left_out: &mut BTreeSet<PathBuf>,
) -> Result<(), LpmError> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if leaves_out(&entry, &entry.file_name(), left_out) {
            continue;
        }
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            collect_dir_no_skip(&path, extract_root, dest_root, files, left_out)?;
        } else if metadata.is_file()
            && let (Ok(src_rel), Ok(dest_rel)) = (
                path.strip_prefix(extract_root),
                path.strip_prefix(dest_root),
            )
        {
            files.push((
                normalize_logical_path(&src_rel.to_string_lossy()),
                normalize_logical_path(&dest_rel.to_string_lossy()),
            ));
        }
    }
    Ok(())
}

/// Collect all files from extracted package (fallback when no config).
fn collect_all_source_files(
    extract_dir: &Path,
    left_out: &mut BTreeSet<PathBuf>,
) -> Result<Vec<(String, String)>, LpmError> {
    let mut files = Vec::new();
    collect_dir(extract_dir, extract_dir, &mut files, left_out)?;
    files.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    Ok(files)
}

/// Copies a package without `lpm.config.json` as source, leaving out what
/// describes the package rather than being its source: its manifests, its
/// authored skills, which `lpm add` installs as skills, its LPM records and
/// LPM state.
fn collect_dir(
    dir: &Path,
    root: &Path,
    files: &mut Vec<(String, String)>,
    left_out: &mut BTreeSet<PathBuf>,
) -> Result<(), LpmError> {
    /// Left out under any spelling the disk takes for them, as is any name
    /// git reads as `.git`.
    static STATE: &[&str] = &["node_modules", lpm_common::PROJECT_STATE_DIR];
    static TESTS: &[&str] = &["__tests__", "test", "tests"];
    let listed_in = crate::commands::publish_common::listed_in;

    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        if leaves_out(&entry, &name, left_out) {
            continue;
        }
        let name_str = name.to_string_lossy();

        // The project's records take these names at its root, as files or
        // as directories.
        let is_record = || {
            dir == root
                && (listed_in(
                    &name_str,
                    crate::commands::publish_common::PROJECT_RECORD_FILES,
                ) || listed_in(
                    &name_str,
                    crate::commands::publish_common::PROJECT_RECORD_DIRS,
                ))
        };
        // As a file or a directory: a vendored submodule's `.git` is a file.
        if listed_in(&name_str, STATE) || lpm_common::names::is_git_dir_name(&name_str) {
            continue;
        }
        if path.is_dir() {
            if TESTS.contains(&name_str.as_ref())
                || dir == root && listed_in(&name_str, &[lpm_skill::AUTHORED_SKILLS_DIR])
                || is_record()
            {
                continue;
            }
            collect_dir(&path, root, files, left_out)?;
        } else if path.is_file() {
            if listed_in(&name_str, &["package.json", "lpm.config.json"]) || is_record() {
                continue;
            }
            if let Ok(rel) = path.strip_prefix(root) {
                let rel_str = normalize_logical_path(&rel.to_string_lossy());
                files.push((rel_str.clone(), rel_str));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_package_without_lpm_config_json_brings_none_of_its_project_records() {
        let extract = tempfile::tempdir().unwrap();
        for file in [
            "index.js",
            "lpm-sources.json",
            "lpm-agent-skills.json",
            "lpm.lock",
            "lpm-changes/next.md",
            "lpm.lockb/data.bin",
            "lpm-s\u{200C}ources.json",
            "LPM-SKILLS/s/SKILL.md",
            ".Git/hooks/pre-commit",
            "vendor/.git./HEAD",
            "lib/GIT~1/config",
            "lib/Node_Modules/dep/index.js",
            // As files, a vendored submodule's `.git` among them.
            "vendor/sub/.git",
            "vendor/.lpm",
            "tools/node_modules",
            "lib/lpm-sources.json",
        ] {
            let path = extract.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "x").unwrap();
        }

        let files: Vec<_> = collect_all_source_files(extract.path(), &mut BTreeSet::new())
            .unwrap()
            .into_iter()
            .map(|(source, _)| source)
            .collect();

        assert_eq!(files, ["index.js", "lib/lpm-sources.json"]);
    }

    #[test]
    fn a_source_selector_reads_a_backslash_as_a_separator_and_refuses_parents_and_drives() {
        for selector in [
            "..\\secret.txt",
            "a\\..\\..\\secret.txt",
            "src/..\\..\\secret.txt",
            "\\secret.txt",
            "C:\\secret.txt",
            "C:/secret.txt",
            "c:secret.txt",
        ] {
            assert!(validate_source_selector(selector).is_err(), "{selector}");
        }
        validate_source_selector("src\\ui\\button.tsx").unwrap();
        validate_source_selector("src/ui/**").unwrap();
    }

    #[test]
    fn a_source_index_never_lists_files_outside_the_extract_directory() {
        let outer = tempfile::tempdir().unwrap();
        let extract = outer.path().join("package");
        std::fs::create_dir_all(extract.join("src")).unwrap();
        std::fs::write(extract.join("src/index.ts"), "x").unwrap();
        std::fs::write(extract.join("secret.txt"), "inside").unwrap();
        std::fs::write(outer.path().join("secret.txt"), "secret").unwrap();
        let mut index = ScopedSourceIndex::new(&extract);

        for pattern in [
            "/secret.txt",
            "//secret.txt",
            "/src/**",
            "../secret.txt",
            "src/../../secret.txt",
            "../**",
            "../*.txt",
            "..\\secret.txt",
            "a\\..\\..\\secret.txt",
            "C:\\secret.txt",
            "C:/secret.txt",
        ] {
            assert!(
                index.expand_pattern(pattern).unwrap().is_empty(),
                "{pattern} reached outside the package"
            );
        }
        assert_eq!(index.expand_pattern("src/index.ts").unwrap().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_whose_name_holds_a_backslash_is_never_indexed_as_a_path() {
        let outer = tempfile::tempdir().unwrap();
        let extract = outer.path().join("package");
        std::fs::create_dir_all(extract.join("dir")).unwrap();
        std::fs::write(extract.join("dir/..\\..\\outside.txt"), "x").unwrap();
        std::fs::write(extract.join("dir/a\\b.ts"), "x").unwrap();
        std::fs::write(extract.join("dir/kept.ts"), "x").unwrap();
        std::fs::write(outer.path().join("outside.txt"), "secret").unwrap();

        let mut index = ScopedSourceIndex::new(&extract);
        let indexed: Vec<String> = index
            .expand_pattern("dir/**")
            .unwrap()
            .into_iter()
            .map(|(_, logical)| logical)
            .collect();
        let mut left_out = BTreeSet::new();
        let collected: Vec<String> = collect_all_source_files(&extract, &mut left_out)
            .unwrap()
            .into_iter()
            .map(|(source, _)| source)
            .collect();

        assert_eq!(indexed, ["dir/kept.ts"]);
        assert_eq!(collected, ["dir/kept.ts"]);
        let skipped = BTreeSet::from([
            extract.join("dir/..\\..\\outside.txt"),
            extract.join("dir/a\\b.ts"),
        ]);
        assert_eq!(index.left_out, skipped);
        assert_eq!(left_out, skipped);
    }

    #[cfg(unix)]
    #[test]
    fn only_skipped_entries_a_pattern_would_select_are_counted() {
        let extract = tempfile::tempdir().unwrap();
        let extract = extract.path();
        std::fs::create_dir_all(extract.join("docs")).unwrap();
        std::fs::create_dir_all(extract.join("src/ui\\kit")).unwrap();
        std::fs::write(extract.join("docs/a\\b.md"), "x").unwrap();
        std::fs::write(extract.join("src/x.ts"), "x").unwrap();
        std::fs::write(extract.join("src/lib\\y.ts"), "x").unwrap();
        std::fs::write(extract.join("src/ui\\kit/button.ts"), "x").unwrap();
        let counted = |pattern: &str| {
            let mut index = ScopedSourceIndex::new(extract);
            index.expand_pattern(pattern).unwrap();
            index
                .left_out
                .iter()
                .map(|path| {
                    path.strip_prefix(extract)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect::<Vec<_>>()
        };

        assert!(
            counted("src/**/*.ts").is_empty(),
            "the pattern selects no file, so it counts none"
        );
        assert_eq!(counted("src/**"), ["src/lib\\y.ts", "src/ui\\kit"]);
        assert_eq!(counted("src/ui/kit/button.ts"), ["src/ui\\kit"]);
        assert!(
            counted("src/*.ts").is_empty(),
            "no `\\` name is a file directly in src"
        );
        assert!(counted("docs/*.txt").is_empty());
        assert_eq!(counted("docs/**"), ["docs/a\\b.md"]);
        assert!(
            counted("../docs/**").is_empty(),
            "a refused pattern counts nothing"
        );
    }

    #[test]
    fn runtime_source_detection_includes_modern_typescript_modules() {
        for path in ["module.mts", "module.cts"] {
            assert!(is_runtime_source_text_file(Path::new(path)), "{path}");
        }
        for path in ["module.d.mts", "module.d.cts"] {
            assert!(!is_runtime_source_text_file(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn oversized_runtime_source_is_rejected_before_whole_file_allocation() {
        let extract = tempfile::tempdir().unwrap();
        let path = extract.path().join("generated.ts");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(RUNTIME_SOURCE_TEXT_SIZE_CAP_BYTES + 1)
            .unwrap();

        let error = read_runtime_source_text(&path).unwrap_err();

        assert!(error.to_string().contains("exceeds"));
    }

    #[test]
    fn non_utf8_runtime_source_uses_binary_copy_path() {
        let extract = tempfile::tempdir().unwrap();
        let path = extract.path().join("generated.js");
        std::fs::write(&path, [0xff, 0xfe]).unwrap();

        assert_eq!(read_runtime_source_text(&path).unwrap(), None);
    }

    #[test]
    fn fallback_source_collection_is_lexically_ordered() {
        let extract = tempfile::tempdir().unwrap();
        std::fs::write(extract.path().join("z.ts"), "z").unwrap();
        std::fs::create_dir(extract.path().join("z-dir")).unwrap();
        std::fs::write(extract.path().join("z-dir/b.ts"), "b").unwrap();
        std::fs::write(extract.path().join("a.ts"), "a").unwrap();
        std::fs::create_dir(extract.path().join("a-dir")).unwrap();
        std::fs::write(extract.path().join("a-dir/c.ts"), "c").unwrap();

        let files = collect_all_source_files(extract.path(), &mut BTreeSet::new()).unwrap();
        let paths = files
            .into_iter()
            .map(|(source, _)| source)
            .collect::<Vec<_>>();

        assert_eq!(paths, ["a-dir/c.ts", "a.ts", "z-dir/b.ts", "z.ts"]);
    }

    #[test]
    fn fallback_source_collection_leaves_out_skills_and_lpm_state() {
        let extract = tempfile::tempdir().unwrap();
        for path in [
            "index.ts",
            "lpm-skills/usage.md",
            ".lpm/skills/usage.md",
            "src/.lpm/state",
            "src/lpm-skills/kept.ts",
        ] {
            let path = extract.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "content").unwrap();
        }

        let files = collect_all_source_files(extract.path(), &mut BTreeSet::new()).unwrap();
        let paths = files
            .into_iter()
            .map(|(source, _)| source)
            .collect::<Vec<_>>();

        assert_eq!(paths, ["index.ts", "src/lpm-skills/kept.ts"]);
    }

    /// The quality checks judge what a package without rules copies through
    /// `lpm_source_config::fallback_copies`, which must pick what this walk
    /// does.
    #[test]
    fn the_shared_fallback_rule_picks_the_files_lpm_add_copies() {
        let extract = tempfile::tempdir().unwrap();
        let paths = [
            "index.ts",
            "README.md",
            "package.json",
            "lpm.config.json",
            "lpm.lock",
            "LPM-SOURCES.json",
            "lpm-changes/1.md",
            "lpm-skills/usage.md",
            "Node_Modules/x/index.js",
            ".lpm/state",
            ".git/config",
            "src/index.ts",
            "src/package.json",
            "src/lpm.config.json",
            "src/lpm.lock",
            "src/lpm-skills/kept.ts",
            "src/tests/a.test.ts",
            "src/__tests__/b.ts",
            "src/test/c.ts",
            "src/test.ts",
        ];
        for path in paths {
            let path = extract.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "content").unwrap();
        }

        let walked: Vec<String> = collect_all_source_files(extract.path(), &mut BTreeSet::new())
            .unwrap()
            .into_iter()
            .map(|(source, _)| source)
            .collect();
        let mut predicted: Vec<String> = paths
            .iter()
            .filter(|path| lpm_source_config::fallback_copies(path))
            .map(|path| path.to_string())
            .collect();
        predicted.sort_unstable();

        assert_eq!(walked, predicted);
    }

    #[test]
    fn legacy_source_rejects_a_non_string_selector_instead_of_falling_back() {
        let extract = tempfile::tempdir().unwrap();
        std::fs::write(
            extract.path().join("package.json"),
            r#"{"lpm":{"source":42}}"#,
        )
        .unwrap();
        std::fs::write(extract.path().join("unrelated.ts"), "unrelated").unwrap();

        let error = collect_source_with_fallback(extract.path(), &mut BTreeSet::new()).unwrap_err();

        assert!(error.to_string().contains("lpm.source"));
    }

    #[test]
    fn legacy_source_empty_directory_does_not_fall_back_to_unrelated_files() {
        let extract = tempfile::tempdir().unwrap();
        std::fs::create_dir(extract.path().join("declared")).unwrap();
        std::fs::write(
            extract.path().join("package.json"),
            r#"{"lpm":{"source":"declared"}}"#,
        )
        .unwrap();
        std::fs::write(extract.path().join("unrelated.ts"), "unrelated").unwrap();

        let files = collect_source_with_fallback(extract.path(), &mut BTreeSet::new()).unwrap();

        assert!(files.is_empty());
    }

    #[test]
    fn config_source_parent_reference_cannot_select_file_outside_extraction() {
        let outer = tempfile::tempdir().unwrap();
        let extract = outer.path().join("package");
        std::fs::create_dir(&extract).unwrap();
        std::fs::write(outer.path().join("secret.txt"), "secret").unwrap();

        let (config, answers) = (
            lpm_source_config::SourceConfig::default(),
            Default::default(),
        );
        let error = filter_config_files(
            &mut ScopedSourceIndex::new(&extract),
            &[rule(json!({"src": "../secret.txt", "dest": "copied.txt"}))],
            &lpm_source_config::Selection::new(&config, &answers),
        )
        .expect_err("parent source selector must be rejected");

        assert!(
            error.to_string().contains("parent"),
            "unexpected source-selector error: {error}"
        );
    }

    #[test]
    fn nested_legacy_source_directory_keeps_extraction_relative_source_paths() {
        let extract = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(extract.path().join("src/components")).unwrap();
        std::fs::write(
            extract.path().join("package.json"),
            r#"{"lpm":{"source":"src/components"}}"#,
        )
        .unwrap();
        std::fs::write(extract.path().join("src/components/Button.tsx"), "button").unwrap();

        assert_eq!(
            collect_source_with_fallback(extract.path(), &mut BTreeSet::new()).unwrap(),
            vec![("src/components/Button.tsx".into(), "Button.tsx".into())]
        );
    }

    #[test]
    fn nested_legacy_source_file_keeps_extraction_relative_source_path() {
        let extract = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(extract.path().join("src/components")).unwrap();
        std::fs::write(
            extract.path().join("package.json"),
            r#"{"lpm":{"source":"src/components/Button.tsx"}}"#,
        )
        .unwrap();
        std::fs::write(extract.path().join("src/components/Button.tsx"), "button").unwrap();

        assert_eq!(
            collect_source_with_fallback(extract.path(), &mut BTreeSet::new()).unwrap(),
            vec![("src/components/Button.tsx".into(), "Button.tsx".into())]
        );
    }

    fn rule(document: serde_json::Value) -> lpm_source_config::FileRule {
        serde_json::from_value(document).unwrap()
    }

    mod filter_config_files_condition {
        use super::super::*;
        use super::rule;
        use serde_json::json;

        fn make_extract_dir() -> tempfile::TempDir {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(dir.path().join("src")).unwrap();
            std::fs::write(dir.path().join("src/index.ts"), "// index").unwrap();
            std::fs::write(dir.path().join("src/test.ts"), "// test").unwrap();
            dir
        }

        fn selected(
            config: serde_json::Value,
            answers: &[(&str, &str)],
            rules: &[serde_json::Value],
        ) -> Vec<(String, String)> {
            let dir = make_extract_dir();
            let config = lpm_source_config::SourceConfig::from_validated(config).unwrap();
            let answers = answers
                .iter()
                .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
                .collect();
            let rules: Vec<_> = rules.iter().cloned().map(rule).collect();
            filter_config_files(
                &mut ScopedSourceIndex::new(dir.path()),
                &rules,
                &lpm_source_config::Selection::new(&config, &answers),
            )
            .unwrap()
            .files
        }

        fn tests_rule() -> serde_json::Value {
            json!({"src": "src/test.ts", "include": "when", "condition": {"withTests": true}})
        }

        fn tests_field() -> serde_json::Value {
            json!({"configSchema": {"withTests": {"type": "boolean"}}})
        }

        #[test]
        fn a_native_boolean_condition_matches_the_answer_true() {
            let out = selected(tests_field(), &[("withTests", "true")], &[tests_rule()]);
            assert_eq!(out.len(), 1, "{out:?}");
        }

        #[test]
        fn a_native_boolean_condition_excludes_the_answer_false() {
            let out = selected(tests_field(), &[("withTests", "false")], &[tests_rule()]);
            assert!(out.is_empty(), "{out:?}");
        }

        #[test]
        fn a_string_boolean_condition_matches_like_a_native_one() {
            let rule = json!({"src": "src/test.ts", "include": "when", "condition": {"withTests": "true"}});
            let out = selected(tests_field(), &[("withTests", "true")], &[rule]);
            assert_eq!(out.len(), 1, "{out:?}");
        }

        #[test]
        fn an_unanswered_boolean_excludes_the_files_that_need_it_true() {
            let out = selected(tests_field(), &[], &[tests_rule()]);
            assert!(out.is_empty(), "{out:?}");
        }

        #[test]
        fn without_a_config_schema_an_unanswered_key_does_not_exclude_files() {
            let out = selected(json!({}), &[], &[tests_rule()]);
            assert_eq!(out.len(), 1, "{out:?}");
        }

        #[test]
        fn scoped_filter_config_files_matches_exact_single_dir_glob_and_subtree_rules() {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(dir.path().join("src/ui")).unwrap();
            std::fs::create_dir_all(dir.path().join("src/nested/deep")).unwrap();
            std::fs::create_dir_all(dir.path().join("unrelated/sub")).unwrap();
            std::fs::write(dir.path().join("src/index.ts"), "export {};").unwrap();
            std::fs::write(dir.path().join("src/ui/a.tsx"), "export const A = 1;").unwrap();
            std::fs::write(dir.path().join("src/ui/b.css"), ".b {}").unwrap();
            std::fs::write(
                dir.path().join("src/nested/deep/c.ts"),
                "export const c = 1;",
            )
            .unwrap();
            std::fs::write(dir.path().join("unrelated/sub/ignored.ts"), "x").unwrap();

            let rules: Vec<_> = [
                json!({"src": "src/index.ts", "dest": "index.ts"}),
                json!({"src": "src/ui/*.tsx", "dest": "ui"}),
                json!({"src": "src/nested/**", "dest": "nested"}),
            ]
            .into_iter()
            .map(rule)
            .collect();
            let (config, answers) = (
                lpm_source_config::SourceConfig::default(),
                Default::default(),
            );
            let out = filter_config_files(
                &mut ScopedSourceIndex::new(dir.path()),
                &rules,
                &lpm_source_config::Selection::new(&config, &answers),
            )
            .unwrap();
            assert_eq!(out.delivering_rules, [true, true, true]);
            assert_eq!(
                out.files,
                vec![
                    ("src/index.ts".to_string(), "index.ts".to_string()),
                    ("src/ui/a.tsx".to_string(), "ui/a.tsx".to_string()),
                    (
                        "src/nested/deep/c.ts".to_string(),
                        "nested/deep/c.ts".to_string()
                    ),
                ]
            );
        }
    }
}
