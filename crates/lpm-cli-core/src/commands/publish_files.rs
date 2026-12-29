use cap_std::fs::Dir;
use lpm_common::LpmError;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub(crate) struct PublishFilesMatcher {
    rules: Vec<PublishFilesRule>,
    traversal_roots: Vec<String>,
    legacy_unanchored_globs: Vec<LegacyUnanchoredGlob>,
}

struct PublishFilesRule {
    include: bool,
    patterns: Vec<ferralk_glob::Pattern>,
}

struct LegacyUnanchoredGlob {
    rule_idx: usize,
    raw: String,
    pattern: ferralk_glob::Pattern,
}

#[derive(Default)]
pub(crate) struct FilesMigrationTracker {
    matched_examples: Vec<(String, String)>,
    seen_patterns: HashSet<String>,
}

impl FilesMigrationTracker {
    pub(crate) fn into_warnings(self) -> Vec<String> {
        if self.matched_examples.is_empty() {
            return Vec::new();
        }
        let details: Vec<String> = self
            .matched_examples
            .into_iter()
            .map(|(pattern, example)| format!("`{pattern}` (e.g. `{example}`)"))
            .collect();
        vec![format!(
            "package.json `files` pattern(s) {} now match only at the package root (matching npm); \
             nested files are no longer included automatically. Use `**/<pattern>` if nested files are intended, \
             and audit packages previously published with LPM 0.91.0.",
            details.join(", ")
        )]
    }
}

impl PublishFilesMatcher {
    pub(crate) fn parse(files: &[serde_json::Value]) -> Result<Self, LpmError> {
        let mut rules = Vec::with_capacity(files.len());
        let mut traversal_roots = Vec::with_capacity(files.len());
        let mut legacy_unanchored_globs = Vec::new();

        for entry in files {
            let Some(raw) = entry.as_str() else {
                return Err(LpmError::PackageJson(
                    "package.json `files` entries must all be strings".to_string(),
                ));
            };
            let (include, pattern) = parse_publish_files_rule(raw);
            let raw_unix = pattern.replace('\\', "/");
            let trimmed = raw_unix.trim();
            if trimmed.is_empty() {
                continue;
            }

            let all_slashes = trimmed.bytes().all(|b| b == b'/');
            let (normalized, anchored, dir_only) = if all_slashes {
                ("**".to_string(), true, false)
            } else {
                let anchored = raw_unix.starts_with('/') || raw_unix.starts_with("./");
                let dir_only = raw_unix.ends_with('/');
                let normalized = normalize_publish_files_pattern(&raw_unix, raw)?;
                if normalized.is_empty() {
                    continue;
                }
                (normalized, anchored, dir_only)
            };

            let is_glob = has_glob_meta(&normalized);

            if include {
                let rule_idx = rules.len();
                if !anchored && !normalized.contains('/') && is_glob && normalized != "**" {
                    let legacy_direct = format!("**/{normalized}");
                    legacy_unanchored_globs.push(LegacyUnanchoredGlob {
                        rule_idx,
                        raw: raw.to_string(),
                        pattern: compile_publish_files_pattern(&legacy_direct, raw)?,
                    });
                }

                let traversal_root = if normalized == "**" {
                    String::new()
                } else {
                    publish_pattern_traversal_root(&normalized)
                };
                traversal_roots.push(traversal_root.to_ascii_lowercase());

                let mut patterns = Vec::with_capacity(2);
                if normalized == "**" {
                    patterns.push(compile_publish_files_pattern("**", raw)?);
                } else if dir_only {
                    patterns.push(compile_publish_files_pattern(
                        &format!("{normalized}/**"),
                        raw,
                    )?);
                } else {
                    patterns.push(compile_publish_files_pattern(&normalized, raw)?);
                    patterns.push(compile_publish_files_pattern(
                        &format!("{normalized}/**"),
                        raw,
                    )?);
                }
                rules.push(PublishFilesRule { include, patterns });
            } else {
                let floating = !anchored && !normalized.contains('/');
                let mut patterns = Vec::with_capacity(4);
                if normalized == "**" {
                    patterns.push(compile_publish_files_pattern("**", raw)?);
                } else if floating {
                    if dir_only {
                        patterns.push(compile_publish_files_pattern(
                            &format!("{normalized}/**"),
                            raw,
                        )?);
                        patterns.push(compile_publish_files_pattern(
                            &format!("**/{normalized}/**"),
                            raw,
                        )?);
                    } else {
                        patterns.push(compile_publish_files_pattern(&normalized, raw)?);
                        patterns.push(compile_publish_files_pattern(
                            &format!("**/{normalized}"),
                            raw,
                        )?);
                        patterns.push(compile_publish_files_pattern(
                            &format!("{normalized}/**"),
                            raw,
                        )?);
                        patterns.push(compile_publish_files_pattern(
                            &format!("**/{normalized}/**"),
                            raw,
                        )?);
                    }
                } else if dir_only {
                    patterns.push(compile_publish_files_pattern(
                        &format!("{normalized}/**"),
                        raw,
                    )?);
                } else {
                    patterns.push(compile_publish_files_pattern(&normalized, raw)?);
                    patterns.push(compile_publish_files_pattern(
                        &format!("{normalized}/**"),
                        raw,
                    )?);
                }
                rules.push(PublishFilesRule { include, patterns });
            }
        }

        traversal_roots.sort();
        traversal_roots.dedup();
        if traversal_roots.iter().any(String::is_empty) {
            traversal_roots.clear();
            traversal_roots.push(String::new());
        }
        Ok(Self {
            rules,
            traversal_roots,
            legacy_unanchored_globs,
        })
    }

    #[inline]
    pub(crate) fn is_match_portable(&self, path: &str) -> bool {
        self.rules
            .iter()
            .rev()
            .find(|rule| {
                rule.patterns
                    .iter()
                    .any(|pattern| pattern.is_match_glob_path(path.as_bytes()))
            })
            .is_some_and(|rule| rule.include)
    }

    #[inline]
    pub(crate) fn can_match_descendant(&self, directory: &Path) -> bool {
        if self.traversal_roots.first().is_some_and(String::is_empty) {
            return true;
        }
        let directory = portable_relative(directory).to_ascii_lowercase();
        self.traversal_roots.iter().any(|root| {
            root.is_empty()
                || portable_path_starts_with(&directory, root)
                || portable_path_starts_with(root, &directory)
        })
    }

    pub(crate) fn note_excluded_nested_file(
        &self,
        archive_path: &str,
        tracker: &mut FilesMigrationTracker,
    ) {
        if self.legacy_unanchored_globs.is_empty() || !archive_path.contains('/') {
            return;
        }
        if tracker.seen_patterns.len() == self.legacy_unanchored_globs.len() {
            return;
        }
        let bytes = archive_path.as_bytes();
        for legacy in &self.legacy_unanchored_globs {
            if tracker.seen_patterns.contains(&legacy.raw) {
                continue;
            }
            if !legacy.pattern.is_match_glob_path(bytes) {
                continue;
            }
            let excluded_by_subsequent_rule = self.rules[legacy.rule_idx + 1..]
                .iter()
                .rev()
                .find(|rule| rule.patterns.iter().any(|p| p.is_match_glob_path(bytes)))
                .is_some_and(|rule| !rule.include);
            if excluded_by_subsequent_rule {
                continue;
            }
            tracker.seen_patterns.insert(legacy.raw.clone());
            tracker
                .matched_examples
                .push((legacy.raw.clone(), archive_path.to_string()));
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IgnoreSource {
    NpmIgnore,
    GitIgnore,
}

pub(crate) struct NpmIgnoreMatcher {
    base_dir: PathBuf,
    source: IgnoreSource,
    rules: Vec<NpmIgnoreRule>,
}

struct NpmIgnoreRule {
    negated: bool,
    can_reinclude_descendant: bool,
    dir_only: bool,
    traversal_root: String,
    exact_patterns: Vec<ferralk_glob::Pattern>,
}

impl NpmIgnoreRule {
    fn matches(&self, rel_path: &str, is_dir: bool) -> bool {
        if self.dir_only && !is_dir {
            return false;
        }
        let bytes = rel_path.as_bytes();
        self.exact_patterns
            .iter()
            .any(|p| p.is_match_glob_path(bytes))
    }

    fn can_match_descendant_of(&self, dir_lower: &str) -> bool {
        self.traversal_root.is_empty()
            || portable_path_starts_with(dir_lower, &self.traversal_root)
            || portable_path_starts_with(&self.traversal_root, dir_lower)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IgnoreSite {
    is_ancestor: bool,
    matcher_idx: usize,
    rule_idx: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IgnoreDecision {
    pub(crate) ignored: bool,
    pub(crate) prune_directory: bool,
    pub(crate) inherited_site: Option<IgnoreSite>,
}

impl NpmIgnoreMatcher {
    pub(crate) fn parse(
        base_dir: PathBuf,
        source: IgnoreSource,
        display_path: &Path,
        content: &str,
        skip_invalid_globs: bool,
        redact_line_content: bool,
    ) -> Result<Self, LpmError> {
        let mut rules = Vec::new();
        for (index, raw_line) in content.lines().enumerate() {
            let line = if index == 0 {
                raw_line.trim_start_matches('\u{feff}')
            } else {
                raw_line
            };
            let Some(parsed) = parse_ignore_line(line) else {
                continue;
            };
            match compile_ignore_rule(&parsed, display_path, index + 1, redact_line_content) {
                Ok(rule) => rules.push(rule),
                Err(error) => {
                    if skip_invalid_globs {
                        tracing::warn!(
                            "skipping invalid publish ignore rule in {} line {}: {error}",
                            display_path.display(),
                            index + 1
                        );
                        continue;
                    }
                    return Err(error);
                }
            }
        }
        Ok(Self {
            base_dir,
            source,
            rules,
        })
    }

    fn relative_path_for(&self, path: &Path) -> Option<String> {
        let rel = if self.base_dir.as_os_str().is_empty() {
            path
        } else {
            path.strip_prefix(&self.base_dir).ok()?
        };
        let portable = portable_relative(rel);
        (!portable.is_empty()).then_some(portable)
    }

    fn has_negation_for_descendant(&self, start_rule_idx: usize, dir_lower: &str) -> bool {
        self.rules[start_rule_idx..]
            .iter()
            .any(|rule| rule.can_reinclude_descendant && rule.can_match_descendant_of(dir_lower))
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_ignore_matchers(
    canonical_root: Option<&Path>,
    ancestor_matchers: &[NpmIgnoreMatcher],
    matchers: &[NpmIgnoreMatcher],
    relative: &Path,
    is_directory: bool,
    suppressed_gitignore_ancestors: &[String],
    inherited_site: Option<IgnoreSite>,
) -> IgnoreDecision {
    let mut ignored = inherited_site.is_some();
    let mut last_ignore_site = inherited_site;
    let mut inherited_active = inherited_site.is_some();

    let full_path = canonical_root.map(|root| root.join(relative));
    let rel_lower = portable_relative(relative).to_ascii_lowercase();
    let is_suppressed_dir = is_directory
        && !suppressed_gitignore_ancestors.is_empty()
        && suppressed_gitignore_ancestors
            .iter()
            .any(|anc| anc == &rel_lower);

    let site_precedes =
        |site: IgnoreSite, is_ancestor: bool, matcher_idx: usize, rule_idx: usize| -> bool {
            match (site.is_ancestor, is_ancestor) {
                (true, false) => true,
                (false, true) => false,
                _ => (site.matcher_idx, site.rule_idx) < (matcher_idx, rule_idx),
            }
        };

    let eval_matcher = |is_ancestor: bool,
                        matcher_idx: usize,
                        matcher: &NpmIgnoreMatcher,
                        candidate: &Path,
                        ignored: &mut bool,
                        last_ignore_site: &mut Option<IgnoreSite>,
                        inherited_active: &mut bool| {
        let Some(rel_for_matcher) = matcher.relative_path_for(candidate) else {
            return;
        };
        let suppress_positive = is_suppressed_dir && matcher.source == IgnoreSource::GitIgnore;

        for (rule_idx, rule) in matcher.rules.iter().enumerate() {
            if let Some(inherited) = inherited_site
                && !site_precedes(inherited, is_ancestor, matcher_idx, rule_idx)
            {
                continue;
            }
            if suppress_positive && !rule.negated {
                continue;
            }
            if rule.matches(&rel_for_matcher, is_directory) {
                if rule.negated {
                    if rule.can_reinclude_descendant {
                        *ignored = false;
                        *last_ignore_site = None;
                        *inherited_active = false;
                    } else if *inherited_active {
                        *ignored = true;
                        *last_ignore_site = inherited_site;
                    } else {
                        *ignored = false;
                        *last_ignore_site = None;
                    }
                } else {
                    *ignored = true;
                    *last_ignore_site = Some(IgnoreSite {
                        is_ancestor,
                        matcher_idx,
                        rule_idx,
                    });
                }
            }
        }
    };

    if let Some(full) = full_path.as_deref() {
        for (idx, matcher) in ancestor_matchers.iter().enumerate() {
            eval_matcher(
                true,
                idx,
                matcher,
                full,
                &mut ignored,
                &mut last_ignore_site,
                &mut inherited_active,
            );
        }
    }
    for (idx, matcher) in matchers.iter().enumerate() {
        eval_matcher(
            false,
            idx,
            matcher,
            relative,
            &mut ignored,
            &mut last_ignore_site,
            &mut inherited_active,
        );
    }

    if !ignored || !is_directory {
        return IgnoreDecision {
            ignored,
            prune_directory: ignored && is_directory,
            inherited_site: None,
        };
    }

    let Some(site) = last_ignore_site else {
        return IgnoreDecision {
            ignored: true,
            prune_directory: true,
            inherited_site: None,
        };
    };

    let mut can_reinclude = false;
    if site.is_ancestor {
        if let Some(full) = full_path.as_deref() {
            for (idx, matcher) in ancestor_matchers.iter().enumerate().skip(site.matcher_idx) {
                let start = if idx == site.matcher_idx {
                    site.rule_idx + 1
                } else {
                    0
                };
                if let Some(dir_rel) = matcher.relative_path_for(full)
                    && matcher.has_negation_for_descendant(start, &dir_rel.to_ascii_lowercase())
                {
                    can_reinclude = true;
                    break;
                }
            }
        }
        if !can_reinclude {
            for matcher in matchers {
                if let Some(dir_rel) = matcher.relative_path_for(relative)
                    && matcher.has_negation_for_descendant(0, &dir_rel.to_ascii_lowercase())
                {
                    can_reinclude = true;
                    break;
                }
            }
        }
    } else {
        for (idx, matcher) in matchers.iter().enumerate().skip(site.matcher_idx) {
            let start = if idx == site.matcher_idx {
                site.rule_idx + 1
            } else {
                0
            };
            if let Some(dir_rel) = matcher.relative_path_for(relative)
                && matcher.has_negation_for_descendant(start, &dir_rel.to_ascii_lowercase())
            {
                can_reinclude = true;
                break;
            }
        }
    }

    IgnoreDecision {
        ignored: true,
        prune_directory: !can_reinclude,
        inherited_site: can_reinclude.then_some(site),
    }
}

pub(crate) fn preferred_ignore_file_entry(
    directory: &Dir,
) -> Result<Option<(&'static str, IgnoreSource, bool)>, LpmError> {
    for (name, source) in [
        (".npmignore", IgnoreSource::NpmIgnore),
        (".gitignore", IgnoreSource::GitIgnore),
    ] {
        match directory.symlink_metadata(Path::new(name)) {
            Ok(metadata) => {
                if crate::commands::publish_common::metadata_is_link_or_reparse(&metadata) {
                    return Ok(Some((name, source, true)));
                }
                if metadata.is_file() {
                    return Ok(Some((name, source, false)));
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidFilename
                ) => {}
            Err(error) => return Err(LpmError::Io(error)),
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn load_npm_ignore_matcher(
    directory: &Dir,
    host_dir_path: Option<&Path>,
    boundary_root: Option<&Path>,
    base_dir: &Path,
    name: &str,
    source: IgnoreSource,
    is_symlink: bool,
    skip_invalid_globs: bool,
) -> Result<Option<NpmIgnoreMatcher>, LpmError> {
    let display_path = base_dir.join(name);
    let content = if is_symlink {
        read_symlinked_ignore_file(host_dir_path, boundary_root, name, &display_path)?
    } else {
        let (file, size) = crate::commands::publish_common::open_tarball_source_file(
            directory,
            Path::new(name),
            name,
        )?;
        lpm_common::read_text_file_capped_from_open_file_with_known_size(
            file,
            &display_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            size,
        )?
    };
    NpmIgnoreMatcher::parse(
        base_dir.to_path_buf(),
        source,
        &display_path,
        &content,
        skip_invalid_globs,
        is_symlink,
    )
    .map(Some)
}

fn resolve_ignore_symlink_boundary(start: &Path) -> Result<PathBuf, LpmError> {
    let canon_start = std::fs::canonicalize(start).map_err(LpmError::Io)?;
    let mut boundary = canon_start.clone();
    for ancestor in canon_start.ancestors() {
        let has_git = ancestor.join(".git").exists();
        let has_workspace_file = ancestor.join("pnpm-workspace.yaml").is_file()
            || ancestor.join("lpm-workspace.json").is_file();
        let has_pkg_workspaces = ancestor.join("package.json").is_file()
            && std::fs::read(ancestor.join("package.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                .is_some_and(|v| v.get("workspaces").is_some());
        if has_workspace_file || has_pkg_workspaces || has_git {
            boundary = ancestor.to_path_buf();
        }
        if has_git {
            break;
        }
    }
    Ok(boundary)
}

fn read_symlinked_ignore_file(
    host_dir_path: Option<&Path>,
    boundary_root: Option<&Path>,
    name: &str,
    display_path: &Path,
) -> Result<String, LpmError> {
    let Some(dir_path) = host_dir_path else {
        return Err(LpmError::Publish(format!(
            "cannot resolve symlinked publish ignore file `{}` without a package root path",
            display_path.display()
        )));
    };
    let full_path = dir_path.join(name);
    let target_canon = std::fs::canonicalize(&full_path).map_err(|error| {
        LpmError::Publish(format!(
            "failed to resolve symlinked publish ignore file `{}`: {error}",
            display_path.display()
        ))
    })?;
    if let Ok(lpm_root) = lpm_common::LpmRoot::from_env()
        && let Ok(lpm_home) = std::fs::canonicalize(lpm_root.root())
        && target_canon.starts_with(&lpm_home)
    {
        return Err(LpmError::Publish(format!(
            "symlinked publish ignore file `{}` cannot point inside LPM home",
            display_path.display()
        )));
    }
    let boundary = resolve_ignore_symlink_boundary(boundary_root.unwrap_or(dir_path))?;
    if !target_canon.starts_with(&boundary) {
        return Err(LpmError::Publish(format!(
            "symlinked publish ignore file `{}` escapes the package/workspace root boundary",
            display_path.display()
        )));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(&target_canon).map_err(|error| {
        LpmError::Publish(format!(
            "failed to read symlinked publish ignore file `{}`: {error}",
            display_path.display()
        ))
    })?;
    let metadata = file.metadata().map_err(|error| {
        LpmError::Publish(format!(
            "failed to inspect symlinked publish ignore file `{}`: {error}",
            display_path.display()
        ))
    })?;
    if !metadata.is_file() {
        return Err(LpmError::Publish(format!(
            "symlinked publish ignore file `{}` must point to a regular file",
            display_path.display()
        )));
    }
    Ok(
        lpm_common::read_text_file_capped_from_open_file_with_known_size(
            file,
            display_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            metadata.len(),
        )?,
    )
}

struct ParsedIgnoreLine {
    negated: bool,
    dir_only: bool,
    anchored: bool,
    pattern: String,
    original: String,
}

fn parse_ignore_line(raw: &str) -> Option<ParsedIgnoreLine> {
    let stripped_cr = raw.strip_suffix('\r').unwrap_or(raw);
    let trimmed_start = stripped_cr.trim_start_matches([' ', '\t']);
    let trimmed = trim_unescaped_trailing_whitespace(trimmed_start);
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }

    let (negated, mut pattern) = if let Some(rest) = trimmed.strip_prefix('!')
        && !rest.starts_with('(')
    {
        (true, rest)
    } else {
        (false, trimmed)
    };

    if pattern.is_empty() {
        return None;
    }

    let mut anchored = false;
    if let Some(rest) = pattern.strip_prefix('/') {
        anchored = true;
        pattern = rest;
    } else if let Some(rest) = pattern.strip_prefix("./") {
        anchored = true;
        pattern = rest;
    }

    let mut dir_only = false;
    if pattern == "**/" {
        pattern = "**";
        dir_only = true;
    } else if let Some(prefix) = pattern.strip_suffix("/**/") {
        pattern = prefix;
        anchored = true;
        dir_only = true;
    } else if pattern.ends_with('/') {
        dir_only = true;
        pattern = pattern.trim_end_matches('/');
    }

    let normalized = collapse_ignore_pattern_segments(pattern);
    if normalized.is_empty() {
        return None;
    }
    anchored = anchored || normalized.contains('/');

    Some(ParsedIgnoreLine {
        negated,
        dir_only,
        anchored,
        pattern: normalized,
        original: raw.to_string(),
    })
}

fn trim_unescaped_trailing_whitespace(input: &str) -> &str {
    let bytes = input.as_bytes();
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b' ' | b'\t') {
        let mut backslashes = 0usize;
        let mut cursor = end - 1;
        while cursor > 0 && bytes[cursor - 1] == b'\\' {
            backslashes += 1;
            cursor -= 1;
        }
        if backslashes % 2 == 1 {
            break;
        }
        end -= 1;
    }
    &input[..end]
}

fn collapse_ignore_pattern_segments(pattern: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    for segment in pattern.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == "**" && segments.last().copied() == Some("**") {
            continue;
        }
        segments.push(segment);
    }
    segments.join("/")
}

fn compile_ignore_rule(
    parsed: &ParsedIgnoreLine,
    display_path: &Path,
    line_number: usize,
    redact_line_content: bool,
) -> Result<NpmIgnoreRule, LpmError> {
    let compile = |pat: &str| {
        compile_ignore_pattern(
            pat,
            display_path,
            line_number,
            &parsed.original,
            redact_line_content,
        )
    };
    let pat = parsed.pattern.as_str();
    let mut exact_patterns = Vec::with_capacity(2);

    if pat == "**" {
        exact_patterns.push(compile("**")?);
    } else if parsed.anchored {
        exact_patterns.push(compile(pat)?);
    } else if pat == "*" {
        exact_patterns.push(compile("**")?);
    } else {
        exact_patterns.push(compile(pat)?);
        exact_patterns.push(compile(&format!("**/{pat}"))?);
    }

    let traversal_root = if parsed.anchored {
        publish_pattern_traversal_root(pat).to_ascii_lowercase()
    } else {
        String::new()
    };
    let can_reinclude_descendant =
        parsed.negated && (parsed.anchored || pat == "**" || pat.starts_with("**/"));

    Ok(NpmIgnoreRule {
        negated: parsed.negated,
        can_reinclude_descendant,
        dir_only: parsed.dir_only,
        traversal_root,
        exact_patterns,
    })
}

fn validate_glob_syntax(pattern: &str) -> Result<(), &'static str> {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    let mut brace_depth = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'{' {
            brace_depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if bytes[i] == b'[' {
            i += 1;
            if i < bytes.len() && matches!(bytes[i], b'!' | b'^') {
                i += 1;
            }
            let start = i;
            let mut prev: Option<u8> = None;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b']' && i > start {
                    closed = true;
                    i += 1;
                    break;
                }
                if bytes[i] == b'-'
                    && let Some(lo) = prev
                    && i + 1 < bytes.len()
                    && bytes[i + 1] != b']'
                {
                    let hi = bytes[i + 1];
                    if lo > hi {
                        return Err("character class range is reversed");
                    }
                    prev = None;
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    prev = Some(bytes[i + 1]);
                    i += 2;
                    continue;
                }
                prev = Some(bytes[i]);
                i += 1;
            }
            if !closed {
                return Err("unclosed character class");
            }
            continue;
        }
        i += 1;
    }
    if brace_depth > 0 {
        return Err("unclosed brace group");
    }
    Ok(())
}

fn compile_ignore_pattern(
    pattern: &str,
    display_path: &Path,
    line_number: usize,
    original: &str,
    redact_line_content: bool,
) -> Result<ferralk_glob::Pattern, LpmError> {
    let format_error = |reason: &dyn std::fmt::Display| {
        if redact_line_content {
            LpmError::Publish(format!(
                "invalid publish ignore rule in {} line {}: {reason}",
                display_path.display(),
                line_number
            ))
        } else {
            LpmError::Publish(format!(
                "invalid publish ignore rule in {} line {} ({}): {reason}",
                display_path.display(),
                line_number,
                lpm_common::sanitize_terminal_inline(original)
            ))
        }
    };
    if let Err(reason) = validate_glob_syntax(pattern) {
        return Err(format_error(&reason));
    }
    let options = ferralk_glob::PatternOptions::default()
        .braces(true)
        .recursive_double_star(true)
        .extglob(true)
        .match_hidden(true)
        .case_insensitive(true)
        .escape(true);
    ferralk_glob::Pattern::compile(pattern.as_bytes(), options)
        .map_err(|error| format_error(&error))
}

fn parse_publish_files_rule(raw: &str) -> (bool, &str) {
    let mut include = true;
    let mut pattern = raw;
    while let Some(remainder) = pattern.strip_prefix('!') {
        if remainder.starts_with('(') {
            break;
        }
        include = !include;
        pattern = remainder;
    }
    (include, pattern)
}

fn has_glob_meta(pattern: &str) -> bool {
    pattern
        .bytes()
        .any(|byte| matches!(byte, b'*' | b'?' | b'[' | b'{' | b'('))
}

fn publish_pattern_traversal_root(pattern: &str) -> String {
    let mut root = String::new();
    for segment in pattern.split('/') {
        if has_glob_meta(segment) {
            break;
        }
        if !root.is_empty() {
            root.push('/');
        }
        root.push_str(segment);
    }
    root
}

fn portable_path_starts_with(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|remainder| remainder.starts_with('/'))
}

fn normalize_publish_files_pattern(raw_unix: &str, original: &str) -> Result<String, LpmError> {
    let mut segments: Vec<&str> = Vec::new();
    for segment in raw_unix.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(LpmError::PackageJson(format!(
                "package.json `files` entry must stay within the project: {}",
                lpm_common::sanitize_terminal_inline(original)
            )));
        }
        if segment == "**" && segments.last().copied() == Some("**") {
            continue;
        }
        segments.push(segment);
    }
    Ok(segments.join("/"))
}

fn compile_publish_files_pattern(
    pattern: &str,
    original: &str,
) -> Result<ferralk_glob::Pattern, LpmError> {
    let options = ferralk_glob::PatternOptions::default()
        .braces(true)
        .recursive_double_star(true)
        .extglob(true)
        .match_hidden(true)
        .case_insensitive(true)
        .escape(false);
    ferralk_glob::Pattern::compile(pattern.as_bytes(), options).map_err(|error| {
        LpmError::PackageJson(format!(
            "invalid package.json `files` pattern {}: {error}",
            lpm_common::sanitize_terminal_inline(original)
        ))
    })
}

fn portable_relative(relative: &Path) -> String {
    let mut portable = String::new();
    for component in relative.components() {
        let std::path::Component::Normal(segment) = component else {
            continue;
        };
        if !portable.is_empty() {
            portable.push('/');
        }
        portable.push_str(&segment.to_string_lossy());
    }
    portable
}
