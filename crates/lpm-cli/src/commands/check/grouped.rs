use super::super::tool_execution::{Captured, StdioMode, ToolOutcome};
use lpm_common::LpmError;
use lpm_runner::execution::ExecutionSignals;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_EXTENDS_DEPTH: usize = 8;
static NEXT_GROUP_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub(super) struct GroupedMemberInput {
    pub(super) index: usize,
    pub(super) path: PathBuf,
    pub(super) tsgo_pin: Option<String>,
}

#[derive(Debug, Clone)]
pub(super) struct TsgoGroup {
    pub(super) tsgo_pin: Option<String>,
    pub(super) member_indices: Vec<usize>,
    pub(super) compiler_options: Map<String, Value>,
    pub(super) files: Vec<String>,
    pub(super) include: Vec<String>,
    pub(super) exclude: Vec<String>,
}

struct ParsedMemberTsconfig {
    canon_member: PathBuf,
    compiler_options: Map<String, Value>,
    compatibility_key: String,
    files: Vec<String>,
    include: Vec<String>,
    exclude: Vec<String>,
}

/// Partition eligible workspace `tsgo` members into compatible single-program
/// groups (each having at least 2 members). Members with incompatible options,
/// project references, path-sensitive compiler options, or unresolvable
/// `extends` chains are omitted so the caller runs them individually.
pub(super) fn plan_tsgo_groups(
    workspace_root: &Path,
    members: &[GroupedMemberInput],
) -> Vec<TsgoGroup> {
    if members.len() < 2 {
        return Vec::new();
    }
    let user_home = dirs::home_dir();
    let active_home = lpm_common::LpmRoot::from_env().ok();
    if lpm_workspace::lpm_home_at_project_state(
        workspace_root,
        active_home.as_ref(),
        user_home.as_deref(),
    )
    .is_some()
    {
        return Vec::new();
    }

    let canon_root = match workspace_root.canonicalize() {
        Ok(root) => root,
        Err(_) => return Vec::new(),
    };

    type GroupBucketKey = (Option<String>, String);
    type GroupBucketEntry = (usize, ParsedMemberTsconfig);
    let mut buckets: BTreeMap<GroupBucketKey, Vec<GroupBucketEntry>> = BTreeMap::new();

    for member in members {
        let Some(parsed) = parse_groupable_member_tsconfig(&canon_root, &member.path) else {
            continue;
        };
        buckets
            .entry((member.tsgo_pin.clone(), parsed.compatibility_key.clone()))
            .or_default()
            .push((member.index, parsed));
    }

    let mut groups = Vec::new();
    for ((tsgo_pin, _), entries) in buckets {
        // Drop nested/overlapping members so one member's exclude/include
        // cannot shadow another member and diagnostic ownership is disjoint.
        let mut disjoint_entries = Vec::with_capacity(entries.len());
        for (idx, parsed) in &entries {
            let overlaps = entries.iter().any(|(other_idx, other)| {
                other_idx != idx
                    && (parsed.canon_member.starts_with(&other.canon_member)
                        || other.canon_member.starts_with(&parsed.canon_member))
            });
            if !overlaps {
                disjoint_entries.push((*idx, parsed));
            }
        }
        if disjoint_entries.len() < 2 {
            continue;
        }
        let compiler_options = disjoint_entries[0].1.compiler_options.clone();
        let mut member_indices = Vec::with_capacity(disjoint_entries.len());
        let mut files = Vec::new();
        let mut include = Vec::new();
        let mut exclude = vec!["**/node_modules/**".to_string()];

        for (index, parsed) in disjoint_entries {
            member_indices.push(index);
            files.extend(parsed.files.iter().cloned());
            include.extend(parsed.include.iter().cloned());
            exclude.extend(parsed.exclude.iter().cloned());
        }

        groups.push(TsgoGroup {
            tsgo_pin,
            member_indices,
            compiler_options,
            files,
            include,
            exclude,
        });
    }

    groups
}

struct ResolvedTsconfig {
    doc: Map<String, Value>,
    files_dir: Option<PathBuf>,
    include_dir: Option<PathBuf>,
    exclude_dir: Option<PathBuf>,
    out_dir_decl: Option<(PathBuf, String)>,
    declaration_dir_decl: Option<(PathBuf, String)>,
}

fn value_contains_config_dir_template(value: &Value) -> bool {
    match value {
        Value::String(s) => s.contains("${configDir}"),
        Value::Array(items) => items.iter().any(value_contains_config_dir_template),
        Value::Object(map) => map.values().any(value_contains_config_dir_template),
        _ => false,
    }
}

fn parse_groupable_member_tsconfig(
    canon_workspace_root: &Path,
    member_dir: &Path,
) -> Option<ParsedMemberTsconfig> {
    let canon_member = member_dir.canonicalize().ok()?;
    let rel_member = canon_member.strip_prefix(canon_workspace_root).ok()?;
    let rel_prefix = normalized_rel_path(rel_member)?;
    if rel_prefix.is_empty() {
        return None;
    }

    // Refuse grouping when the member or any intermediate ancestor below the
    // workspace root has its own `node_modules/@types` directory, since local
    // `@types` resolution differs from a workspace-root grouped program.
    let mut ancestor = Some(canon_member.as_path());
    while let Some(dir) = ancestor {
        if dir == canon_workspace_root {
            break;
        }
        if dir.join("node_modules").join("@types").is_dir() {
            return None;
        }
        ancestor = dir.parent();
    }

    let tsconfig_path = canon_member.join("tsconfig.json");
    let resolved =
        resolve_tsconfig_chain(canon_workspace_root, &tsconfig_path, 0, &mut HashSet::new())?;

    if resolved
        .doc
        .get("references")
        .and_then(Value::as_array)
        .is_some_and(|refs| !refs.is_empty())
    {
        return None;
    }

    let raw_compiler_options = resolved
        .doc
        .get("compilerOptions")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    // Refuse grouping when options depend on member-relative path resolution,
    // explicit `@types` resolution, `${configDir}` templates, or composite boundaries.
    for sensitive in [
        "baseUrl",
        "paths",
        "rootDirs",
        "typeRoots",
        "types",
        "rootDir",
        "composite",
        "plugins",
    ] {
        if raw_compiler_options.contains_key(sensitive) {
            return None;
        }
    }
    if raw_compiler_options
        .values()
        .any(value_contains_config_dir_template)
    {
        return None;
    }

    // Strip pure emit-output/cache path keys since `lpm check` always runs `--noEmit`.
    let mut normalized_options = Map::new();
    let mut sorted_keys: Vec<&String> = raw_compiler_options.keys().collect();
    sorted_keys.sort();
    for key in sorted_keys {
        if matches!(
            key.as_str(),
            "outDir" | "declarationDir" | "tsBuildInfoFile" | "incremental" | "noEmit"
        ) {
            continue;
        }
        normalized_options.insert(key.clone(), canonicalize_json(&raw_compiler_options[key]));
    }
    normalized_options.insert("noEmit".to_string(), Value::Bool(true));

    let has_explicit_files = resolved.doc.contains_key("files");
    let files = match resolved.doc.get("files") {
        Some(Value::Array(items)) => {
            let decl_dir = resolved.files_dir.as_deref().unwrap_or(&canon_member);
            prefix_patterns_from_dir(canon_workspace_root, decl_dir, items)?
        }
        Some(_) => return None,
        None => Vec::new(),
    };

    let include = match resolved.doc.get("include") {
        Some(Value::Array(items)) => {
            if items.is_empty() && files.is_empty() {
                return None;
            }
            let decl_dir = resolved.include_dir.as_deref().unwrap_or(&canon_member);
            prefix_patterns_from_dir(canon_workspace_root, decl_dir, items)?
        }
        Some(_) => return None,
        None if has_explicit_files && files.is_empty() => return None,
        None if !files.is_empty() => Vec::new(),
        None => vec![format!("{rel_prefix}/**/*")],
    };

    // Refuse grouping if any `files` or `include` pattern reaches outside this
    // member directory (for example, an inherited root `include: ["packages/*/src"]`
    // or `shared/**/*.ts`), because a sibling's local `exclude` could then mask
    // files that this member checks, or attribution could blame the wrong member.
    let member_dir_prefix = format!("{rel_prefix}/");
    if files
        .iter()
        .chain(include.iter())
        .any(|pat| pat != &rel_prefix && !pat.starts_with(&member_dir_prefix))
    {
        return None;
    }

    // Refuse grouping if a member explicitly includes files inside `node_modules`,
    // since grouped configs always exclude `**/node_modules/**`.
    if files
        .iter()
        .chain(include.iter())
        .any(|pat| pat.split('/').any(|seg| seg == "node_modules"))
    {
        return None;
    }

    let has_explicit_exclude = resolved.doc.contains_key("exclude");
    let mut exclude = match resolved.doc.get("exclude") {
        Some(Value::Array(items)) => {
            let decl_dir = resolved.exclude_dir.as_deref().unwrap_or(&canon_member);
            prefix_patterns_from_dir(canon_workspace_root, decl_dir, items)?
        }
        Some(_) => return None,
        None => Vec::new(),
    };

    // TypeScript implicitly excludes `outDir` and `declarationDir` ONLY when
    // no explicit `exclude` array is declared. If either emit path cannot be
    // safely scoped strictly under this member, fall back to individual checks.
    if !has_explicit_exclude {
        let member_dir_prefix = format!("{rel_prefix}/");
        for decl in [resolved.out_dir_decl, resolved.declaration_dir_decl]
            .into_iter()
            .flatten()
        {
            let patterns =
                prefix_patterns_from_dir(canon_workspace_root, &decl.0, &[Value::String(decl.1)])?;
            for pat in patterns {
                let trimmed = pat.trim_end_matches('/');
                if trimmed == rel_prefix
                    || trimmed == format!("{rel_prefix}/**/*")
                    || !trimmed.starts_with(&member_dir_prefix)
                {
                    return None;
                }
                let dir_glob = format!("{trimmed}/**/*");
                if !exclude.contains(&dir_glob) {
                    exclude.push(dir_glob);
                }
            }
        }
    }

    // Separate member-scoped excludes from workspace/base-level excludes.
    // External excludes (such as inherited `**/fixtures/**` from a base config)
    // apply to the entire grouped program, so include them in the compatibility
    // key to prevent one member's inherited exclude from masking another member.
    let member_dir_prefix = format!("{rel_prefix}/");
    let mut external_excludes: Vec<String> = exclude
        .iter()
        .filter(|pat| !pat.starts_with(&member_dir_prefix))
        .cloned()
        .collect();
    external_excludes.sort();
    external_excludes.dedup();

    let compatibility_key = serde_json::to_string(&serde_json::json!({
        "compilerOptions": &normalized_options,
        "externalExcludes": &external_excludes,
    }))
    .ok()?;

    Some(ParsedMemberTsconfig {
        canon_member,
        compiler_options: normalized_options,
        compatibility_key,
        files,
        include,
        exclude,
    })
}

fn resolve_tsconfig_chain(
    canon_workspace_root: &Path,
    tsconfig_path: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
) -> Option<ResolvedTsconfig> {
    if depth > MAX_EXTENDS_DEPTH {
        return None;
    }
    let meta = std::fs::symlink_metadata(tsconfig_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let canon_path = tsconfig_path.canonicalize().ok()?;
    if !canon_path.starts_with(canon_workspace_root) || !visited.insert(canon_path.clone()) {
        return None;
    }
    let this_dir = canon_path.parent()?.to_path_buf();

    let raw = lpm_common::read_text_file_capped_nofollow(
        &canon_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .ok()?;
    let value = parse_jsonc(&raw).ok()?;
    let obj = value.as_object()?.clone();

    let child_opts = obj
        .get("compilerOptions")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let child_out_dir = child_opts
        .get("outDir")
        .and_then(Value::as_str)
        .map(|s| (this_dir.clone(), s.to_string()));
    let child_decl_dir = child_opts
        .get("declarationDir")
        .and_then(Value::as_str)
        .map(|s| (this_dir.clone(), s.to_string()));

    let Some(extends_val) = obj.get("extends") else {
        return Some(ResolvedTsconfig {
            files_dir: obj.contains_key("files").then(|| this_dir.clone()),
            include_dir: obj.contains_key("include").then(|| this_dir.clone()),
            exclude_dir: obj.contains_key("exclude").then(|| this_dir.clone()),
            out_dir_decl: child_out_dir,
            declaration_dir_decl: child_decl_dir,
            doc: obj,
        });
    };
    let extends_spec = extends_val.as_str()?;
    // Only follow relative workspace-internal extends targets; package extends
    // and array extends fall back to individual per-member tsgo invocations.
    if !extends_spec.starts_with("./") && !extends_spec.starts_with("../") {
        return None;
    }

    let mut candidate = this_dir.join(extends_spec);
    if !candidate.is_file() && !extends_spec.ends_with(".json") {
        let mut with_json = candidate.as_os_str().to_os_string();
        with_json.push(".json");
        let with_json_path = PathBuf::from(with_json);
        if with_json_path.is_file() {
            candidate = with_json_path;
        }
    }
    let mut base = resolve_tsconfig_chain(canon_workspace_root, &candidate, depth + 1, visited)?;

    let base_opts = base
        .doc
        .get("compilerOptions")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let mut combined_opts = base_opts;
    for (k, v) in child_opts {
        combined_opts.insert(k, v);
    }

    if obj.contains_key("files") {
        base.files_dir = Some(this_dir.clone());
    }
    if obj.contains_key("include") {
        base.include_dir = Some(this_dir.clone());
    }
    if obj.contains_key("exclude") {
        base.exclude_dir = Some(this_dir);
    }
    if child_out_dir.is_some() {
        base.out_dir_decl = child_out_dir;
    }
    if child_decl_dir.is_some() {
        base.declaration_dir_decl = child_decl_dir;
    }

    for (k, v) in obj {
        if k == "extends" || k == "compilerOptions" {
            continue;
        }
        base.doc.insert(k, v);
    }
    base.doc.remove("extends");
    if !combined_opts.is_empty() {
        base.doc
            .insert("compilerOptions".to_string(), Value::Object(combined_opts));
    }

    Some(base)
}

fn normalized_rel_path(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(seg) => parts.push(seg.to_str()?),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(parts.join("/"))
}

fn prefix_patterns_from_dir(
    canon_workspace_root: &Path,
    decl_dir: &Path,
    items: &[Value],
) -> Option<Vec<String>> {
    let rel_decl = decl_dir.strip_prefix(canon_workspace_root).ok()?;
    let rel_prefix = normalized_rel_path(rel_decl)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let raw = item.as_str()?.trim();
        if raw.is_empty() || raw.contains('\0') || raw.contains("${configDir}") {
            return None;
        }
        let normalized = raw.replace('\\', "/");
        if normalized.starts_with('/')
            || normalized == ".."
            || normalized.starts_with("../")
            || normalized.contains("/../")
            || normalized.ends_with("/..")
        {
            return None;
        }
        if normalized.len() >= 2 {
            let bytes = normalized.as_bytes();
            if bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
                return None;
            }
        }
        let stripped = normalized.trim_start_matches("./");
        if rel_prefix.is_empty() {
            if stripped.is_empty() || stripped == "." {
                out.push("**/*".to_string());
            } else {
                out.push(stripped.to_string());
            }
        } else if stripped.is_empty() || stripped == "." {
            out.push(format!("{rel_prefix}/**/*"));
        } else {
            out.push(format!("{rel_prefix}/{stripped}"));
        }
    }
    Some(out)
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted = Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for key in keys {
                sorted.insert(key.clone(), canonicalize_json(&map[key]));
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Strip UTF-8 BOM, `//` and `/* */` comments, and trailing commas from JSONC.
pub(crate) fn parse_jsonc(raw: &str) -> Result<Value, serde_json::Error> {
    let stripped = strip_jsonc_comments_and_trailing_commas(raw);
    serde_json::from_str(&stripped)
}

pub(crate) fn strip_jsonc_comments_and_trailing_commas(raw: &str) -> String {
    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let bytes = text.as_bytes();
    let mut no_comments = String::with_capacity(text.len());
    let mut i = 0;
    let mut in_string = false;

    while i < bytes.len() {
        if in_string {
            let ch = text[i..].chars().next().unwrap();
            no_comments.push(ch);
            i += ch.len_utf8();
            if ch == '\\' && i < bytes.len() {
                let escaped = text[i..].chars().next().unwrap();
                no_comments.push(escaped);
                i += escaped.len_utf8();
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if bytes[i] == b'"' {
            in_string = true;
            no_comments.push('"');
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    no_comments.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        let ch = text[i..].chars().next().unwrap();
        no_comments.push(ch);
        i += ch.len_utf8();
    }

    // Remove trailing commas before `}` or `]`.
    let nbytes = no_comments.as_bytes();
    let mut out = String::with_capacity(no_comments.len());
    let mut j = 0;
    in_string = false;
    while j < nbytes.len() {
        if in_string {
            let ch = no_comments[j..].chars().next().unwrap();
            out.push(ch);
            j += ch.len_utf8();
            if ch == '\\' && j < nbytes.len() {
                let escaped = no_comments[j..].chars().next().unwrap();
                out.push(escaped);
                j += escaped.len_utf8();
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if nbytes[j] == b'"' {
            in_string = true;
            out.push('"');
            j += 1;
            continue;
        }
        if nbytes[j] == b',' {
            let mut lookahead = j + 1;
            while lookahead < nbytes.len() && nbytes[lookahead].is_ascii_whitespace() {
                lookahead += 1;
            }
            if lookahead < nbytes.len() && matches!(nbytes[lookahead], b'}' | b']') {
                j += 1;
                continue;
            }
        }
        let ch = no_comments[j..].chars().next().unwrap();
        out.push(ch);
        j += ch.len_utf8();
    }
    out
}

struct GeneratedTsconfigGuard {
    check_dir: cap_std::fs::Dir,
    file_name: String,
    path: PathBuf,
}

impl Drop for GeneratedTsconfigGuard {
    fn drop(&mut self) {
        let _ = self.check_dir.remove_file(&self.file_name);
    }
}

fn write_grouped_tsconfig(
    workspace_root: &Path,
    group: &TsgoGroup,
) -> Result<GeneratedTsconfigGuard, LpmError> {
    let root_dir = cap_std::fs::Dir::open_ambient_dir(workspace_root, cap_std::ambient_authority())
        .map_err(LpmError::Io)?;
    let state_dir = lpm_common::ensure_project_state_dir_in(&root_dir, workspace_root)?;
    let state_path = lpm_common::project_state_dir(workspace_root);
    let cache_path = state_path.join("cache");
    let cache_dir = super::ensure_real_subdir(&state_dir, "cache", &cache_path)?;
    let check_path = cache_path.join("check");
    let check_dir = super::ensure_real_subdir(&cache_dir, "check", &check_path)?;

    let id = NEXT_GROUP_ID.fetch_add(1, Ordering::Relaxed);
    let file_name = format!("grouped-{}-{id}.tsconfig.json", std::process::id());
    let full_path = check_path.join(&file_name);

    // Paths inside `.lpm/cache/check/*.tsconfig.json` are resolved relative to
    // `.lpm/cache/check/`, so prepend `../../../` to reach workspace_root.
    let to_config_rel = |p: &str| format!("../../../{p}");
    let mut doc = Map::new();
    doc.insert(
        "compilerOptions".to_string(),
        Value::Object(group.compiler_options.clone()),
    );
    if !group.files.is_empty() {
        doc.insert(
            "files".to_string(),
            Value::Array(
                group
                    .files
                    .iter()
                    .map(|p| Value::String(to_config_rel(p)))
                    .collect(),
            ),
        );
    }
    if !group.include.is_empty() {
        doc.insert(
            "include".to_string(),
            Value::Array(
                group
                    .include
                    .iter()
                    .map(|p| Value::String(to_config_rel(p)))
                    .collect(),
            ),
        );
    }
    if !group.exclude.is_empty() {
        doc.insert(
            "exclude".to_string(),
            Value::Array(
                group
                    .exclude
                    .iter()
                    .map(|p| Value::String(to_config_rel(p)))
                    .collect(),
            ),
        );
    }

    let bytes = serde_json::to_vec_pretty(&Value::Object(doc)).map_err(|err| {
        LpmError::Internal(format!("failed to serialize grouped tsconfig: {err}"))
    })?;
    lpm_common::write_file_atomic_in_dir_with(
        &check_dir,
        std::ffi::OsStr::new(&file_name),
        |file| -> Result<(), LpmError> {
            use std::io::Write as _;
            file.write_all(&bytes).map_err(LpmError::Io)
        },
    )?;

    Ok(GeneratedTsconfigGuard {
        check_dir,
        file_name,
        path: full_path,
    })
}

/// Run a single grouped `tsgo` invocation covering all members in `group`
/// and return one `ToolOutcome` per member index in `group.member_indices`.
pub(super) async fn run_grouped_tsgo(
    workspace_root: &Path,
    tsgo_entry: &Path,
    group: &TsgoGroup,
    member_paths: &HashMap<usize, PathBuf>,
    json_output: bool,
    signals: Arc<ExecutionSignals>,
) -> HashMap<usize, ToolOutcome> {
    let guard = match write_grouped_tsconfig(workspace_root, group) {
        Ok(guard) => guard,
        Err(error) => {
            return group
                .member_indices
                .iter()
                .map(|&idx| (idx, ToolOutcome::failed(&error)))
                .collect();
        }
    };

    let canon_root = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let mut command = Command::new(tsgo_entry);
    command
        .arg("--project")
        .arg(&guard.path)
        .args(["--noEmit", "--pretty", "false"])
        .current_dir(&canon_root)
        .env("PWD", &canon_root);

    let outcome = super::super::tool_execution::run(command, StdioMode::Capture, signals).await;

    if !json_output {
        if !outcome.captured.stdout.is_empty() {
            print!("{}", outcome.captured.stdout);
        }
        if !outcome.captured.stderr.is_empty() {
            eprint!("{}", outcome.captured.stderr);
        }
    }

    attribute_grouped_outcome(&canon_root, group, member_paths, outcome)
}

fn attribute_grouped_outcome(
    workspace_root: &Path,
    group: &TsgoGroup,
    member_paths: &HashMap<usize, PathBuf>,
    mut outcome: ToolOutcome,
) -> HashMap<usize, ToolOutcome> {
    if outcome.success() {
        return group
            .member_indices
            .iter()
            .map(|&idx| {
                (
                    idx,
                    ToolOutcome {
                        exit_code: Some(0),
                        ..Default::default()
                    },
                )
            })
            .collect();
    }

    if outcome.error.is_some() {
        let mut first = true;
        return group
            .member_indices
            .iter()
            .map(|&idx| {
                let captured = if first {
                    first = false;
                    std::mem::take(&mut outcome.captured)
                } else {
                    Captured {
                        stdout: String::new(),
                        stderr: "grouped tsgo check failed; see full compiler output on the first member in this group\n".to_string(),
                    }
                };
                (
                    idx,
                    ToolOutcome {
                        exit_code: outcome.exit_code,
                        captured,
                        error: outcome.error.clone(),
                        error_code: outcome.error_code,
                    },
                )
            })
            .collect();
    }

    let canon_root = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let mut member_prefixes: Vec<(usize, PathBuf)> = group
        .member_indices
        .iter()
        .filter_map(|&idx| {
            let path = member_paths.get(&idx)?;
            let canon = path.canonicalize().unwrap_or_else(|_| path.clone());
            Some((idx, canon))
        })
        .collect();
    // Match deepest member path first in case of nested members.
    member_prefixes.sort_by_key(|a| std::cmp::Reverse(a.1.as_os_str().len()));

    let mut per_member_lines: HashMap<usize, Vec<String>> = HashMap::new();
    let mut saw_unattributed_error = outcome.captured.stdout.contains("[output truncated at ")
        || outcome.captured.stderr.contains("[output truncated at ");

    let mut scan_stream = |stream: &str, is_stderr: bool| {
        let mut current_owner: Option<usize> = None;
        let mut stream_attributed_any = false;
        let mut stream_has_non_empty = false;
        for line in stream.lines() {
            if !line.trim().is_empty() {
                stream_has_non_empty = true;
            }
            if let Some(diag_path) = parse_diagnostic_file_path(line) {
                let resolved = resolve_diagnostic_path(&canon_root, diag_path);
                if let Some((owner, _)) = member_prefixes
                    .iter()
                    .find(|(_, prefix)| resolved.starts_with(prefix))
                {
                    current_owner = Some(*owner);
                    stream_attributed_any = true;
                    per_member_lines
                        .entry(*owner)
                        .or_default()
                        .push(line.to_string());
                } else {
                    current_owner = None;
                    saw_unattributed_error = true;
                }
            } else if (line.starts_with(' ') || line.starts_with('\t'))
                && let Some(owner) = current_owner
            {
                per_member_lines
                    .entry(owner)
                    .or_default()
                    .push(line.to_string());
            } else if line.contains("error TS") {
                current_owner = None;
                saw_unattributed_error = true;
            }
        }
        if is_stderr && stream_has_non_empty && !stream_attributed_any {
            saw_unattributed_error = true;
        }
    };

    scan_stream(&outcome.captured.stdout, false);
    scan_stream(&outcome.captured.stderr, true);

    // Fail closed: if any diagnostic couldn't be mapped cleanly to a member,
    // mark every member in the group as failed without duplicating large
    // compiler buffers across every member.
    if saw_unattributed_error || per_member_lines.is_empty() {
        let mut first = true;
        return group
            .member_indices
            .iter()
            .map(|&idx| {
                let captured = if first {
                    first = false;
                    std::mem::take(&mut outcome.captured)
                } else {
                    Captured {
                        stdout: String::new(),
                        stderr: "grouped tsgo check failed; see full compiler output on the first member in this group\n".to_string(),
                    }
                };
                (
                    idx,
                    ToolOutcome {
                        exit_code: outcome.exit_code.or(Some(1)),
                        captured,
                        error: None,
                        error_code: None,
                    },
                )
            })
            .collect();
    }

    group
        .member_indices
        .iter()
        .map(|&idx| {
            if let Some(lines) = per_member_lines.remove(&idx) {
                (
                    idx,
                    ToolOutcome {
                        exit_code: outcome.exit_code.or(Some(1)),
                        captured: Captured {
                            stdout: lines.join("\n"),
                            stderr: String::new(),
                        },
                        error: None,
                        error_code: None,
                    },
                )
            } else {
                (
                    idx,
                    ToolOutcome {
                        exit_code: Some(0),
                        ..Default::default()
                    },
                )
            }
        })
        .collect()
}

fn parse_diagnostic_file_path(line: &str) -> Option<&str> {
    // Classic tsc/tsgo `--pretty false` format: `path/to/(auth)/page.ts(12,5): error TS2322: ...`
    // Anchor from `): error TS` and split the last `(` so directories containing
    // parentheses (such as Next.js route groups) parse intact.
    if let Some((before_err, _)) = line.split_once("): error TS")
        && let Some((path, coords)) = before_err.rsplit_once('(')
        && let Some((row, col)) = coords.split_once(',')
        && !path.is_empty()
        && !row.is_empty()
        && !col.is_empty()
        && row.chars().all(|c| c.is_ascii_digit())
        && col.chars().all(|c| c.is_ascii_digit())
    {
        return Some(path);
    }
    // Pretty/colon format: `path/to/file.ts:12:5 - error TS2322: ...`
    if let Some((before_err, _)) = line.split_once(" - error TS") {
        let mut parts = before_err.rsplitn(3, ':');
        let col = parts.next()?;
        let row = parts.next()?;
        let path = parts.next()?;
        if !path.is_empty()
            && !row.is_empty()
            && !col.is_empty()
            && row.chars().all(|c| c.is_ascii_digit())
            && col.chars().all(|c| c.is_ascii_digit())
        {
            return Some(path);
        }
    }
    None
}

fn resolve_diagnostic_path(canon_workspace_root: &Path, raw: &str) -> PathBuf {
    let candidate = Path::new(raw);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        canon_workspace_root.join(candidate)
    };
    joined.canonicalize().unwrap_or(joined)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatible_members_sharing_base_tsconfig_group_into_single_tsgo_program() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("tsconfig.base.json"),
            r#"{
                // shared workspace options
                "compilerOptions": {
                    "strict": true,
                    "target": "ES2022",
                    "moduleResolution": "bundler",
                }
            }"#,
        )
        .unwrap();

        let pkg_a = root.join("packages/a");
        let pkg_b = root.join("packages/b");
        let pkg_c = root.join("packages/c");
        std::fs::create_dir_all(&pkg_a).unwrap();
        std::fs::create_dir_all(&pkg_b).unwrap();
        std::fs::create_dir_all(&pkg_c).unwrap();

        std::fs::write(
            pkg_a.join("tsconfig.json"),
            r#"{"extends": "../../tsconfig.base.json", "include": ["src/**/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_b.join("tsconfig.json"),
            r#"{"extends": "../../tsconfig.base.json", "compilerOptions": {"outDir": "dist"}, "include": ["src/**/*"]}"#,
        )
        .unwrap();
        // Incompatible: disables strict
        std::fs::write(
            pkg_c.join("tsconfig.json"),
            r#"{"extends": "../../tsconfig.base.json", "compilerOptions": {"strict": false}}"#,
        )
        .unwrap();

        let groups = plan_tsgo_groups(
            root,
            &[
                GroupedMemberInput {
                    index: 0,
                    path: pkg_a,
                    tsgo_pin: None,
                },
                GroupedMemberInput {
                    index: 1,
                    path: pkg_b,
                    tsgo_pin: None,
                },
                GroupedMemberInput {
                    index: 2,
                    path: pkg_c,
                    tsgo_pin: None,
                },
            ],
        );

        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].member_indices, vec![0, 1]);
        assert_eq!(
            groups[0].include,
            vec!["packages/a/src/**/*", "packages/b/src/**/*"]
        );
    }

    #[test]
    fn diagnostics_from_grouped_tsgo_attribute_errors_only_to_failing_member() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let pkg_a = root.join("packages/a");
        let pkg_b = root.join("packages/b");
        std::fs::create_dir_all(pkg_a.join("src")).unwrap();
        std::fs::create_dir_all(pkg_b.join("src")).unwrap();
        std::fs::write(
            pkg_a.join("src/index.ts"),
            "export const a: number = 'bad';\n",
        )
        .unwrap();
        std::fs::write(pkg_b.join("src/index.ts"), "export const b: number = 1;\n").unwrap();

        let group = TsgoGroup {
            tsgo_pin: None,
            member_indices: vec![0, 1],
            compiler_options: Map::new(),
            files: Vec::new(),
            include: vec!["packages/a/**/*".into(), "packages/b/**/*".into()],
            exclude: Vec::new(),
        };
        let member_paths = HashMap::from([(0, pkg_a), (1, pkg_b)]);
        let raw_outcome = ToolOutcome {
            exit_code: Some(2),
            captured: Captured {
                stdout: "packages/a/src/index.ts(1,14): error TS2322: Type 'string' is not assignable to type 'number'.\n".into(),
                stderr: String::new(),
            },
            error: None,
            error_code: None,
        };

        let attributed = attribute_grouped_outcome(root, &group, &member_paths, raw_outcome);
        assert!(!attributed[&0].success());
        assert!(attributed[&0].captured.stdout.contains("TS2322"));
        assert!(attributed[&1].success());
    }

    #[test]
    fn diagnostic_parser_handles_parentheses_in_route_group_paths_and_truncation_fails_closed() {
        assert_eq!(
            parse_diagnostic_file_path(
                "apps/web/src/app/(auth)/page.ts(12,5): error TS2322: Type 'string' is not assignable."
            ),
            Some("apps/web/src/app/(auth)/page.ts")
        );

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let pkg_a = root.join("packages/a");
        let pkg_b = root.join("packages/b");
        std::fs::create_dir_all(pkg_a.join("src")).unwrap();
        std::fs::create_dir_all(pkg_b.join("src")).unwrap();
        std::fs::write(pkg_a.join("src/index.ts"), "export const a = 1;\n").unwrap();

        let group = TsgoGroup {
            tsgo_pin: None,
            member_indices: vec![0, 1],
            compiler_options: Map::new(),
            files: Vec::new(),
            include: vec!["packages/a/**/*".into(), "packages/b/**/*".into()],
            exclude: Vec::new(),
        };
        let member_paths = HashMap::from([(0, pkg_a), (1, pkg_b)]);
        let truncated = ToolOutcome {
            exit_code: Some(2),
            captured: Captured {
                stdout: "packages/a/src/index.ts(1,14): error TS2322: bad\n[output truncated at 10 MiB]\n".into(),
                stderr: String::new(),
            },
            error: None,
            error_code: None,
        };
        let attributed = attribute_grouped_outcome(root, &group, &member_paths, truncated);
        assert!(!attributed[&0].success());
        assert!(
            !attributed[&1].success(),
            "truncated output must fail closed for every member in the group"
        );
    }

    #[test]
    fn planner_resolves_base_extends_outdir_and_skips_external_include_types_or_config_dir() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("tsconfig.base.json"),
            r#"{"compilerOptions":{"strict":true}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("tsconfig.shared-inc.json"),
            r#"{"compilerOptions":{"strict":true},"include":["shared/**/*.ts"]}"#,
        )
        .unwrap();
        let pkg_a = root.join("packages/a");
        let pkg_b = root.join("packages/b");
        let pkg_types = root.join("packages/types");
        let pkg_cfgdir = root.join("packages/cfgdir");
        let pkg_shared_inc = root.join("packages/shared-inc");
        for p in [&pkg_a, &pkg_b, &pkg_types, &pkg_cfgdir, &pkg_shared_inc] {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(
            pkg_a.join("tsconfig.json"),
            r#"{"extends":"../../tsconfig.base","compilerOptions":{"outDir":"dist"}}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_b.join("tsconfig.json"),
            r#"{"extends":"../../tsconfig.base.json"}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_types.join("tsconfig.json"),
            r#"{"compilerOptions":{"strict":true,"types":["node"]}}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_cfgdir.join("tsconfig.json"),
            r#"{"compilerOptions":{"strict":true,"outDir":"${configDir}/dist"}}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_shared_inc.join("tsconfig.json"),
            r#"{"extends":"../../tsconfig.shared-inc.json"}"#,
        )
        .unwrap();

        let groups = plan_tsgo_groups(
            root,
            &[
                GroupedMemberInput {
                    index: 0,
                    path: pkg_a,
                    tsgo_pin: None,
                },
                GroupedMemberInput {
                    index: 1,
                    path: pkg_b,
                    tsgo_pin: None,
                },
                GroupedMemberInput {
                    index: 2,
                    path: pkg_types,
                    tsgo_pin: None,
                },
                GroupedMemberInput {
                    index: 3,
                    path: pkg_cfgdir,
                    tsgo_pin: None,
                },
                GroupedMemberInput {
                    index: 4,
                    path: pkg_shared_inc,
                    tsgo_pin: None,
                },
            ],
        );
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].member_indices, vec![0, 1]);
        assert!(
            groups[0]
                .exclude
                .iter()
                .any(|p| p == "packages/a/dist/**/*"),
            "stripped outDir must be excluded, got {:?}",
            groups[0].exclude
        );
    }

    #[test]
    fn planner_isolates_external_excludes_respects_explicit_exclude_and_rejects_empty_files_or_local_types()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("tsconfig.excl.json"),
            r#"{"compilerOptions":{"strict":true},"exclude":["**/fixtures/**"]}"#,
        )
        .unwrap();
        let pkg_excl = root.join("packages/with-base-excl");
        let pkg_plain = root.join("packages/plain");
        let pkg_empty_files = root.join("packages/empty-files");
        let pkg_local_types = root.join("packages/local-types");
        let pkg_nested_types = root.join("packages/group/nested-types");
        let pkg_explicit_excl = root.join("packages/explicit-excl");
        for p in [
            &pkg_excl,
            &pkg_plain,
            &pkg_empty_files,
            &pkg_local_types,
            &pkg_nested_types,
            &pkg_explicit_excl,
        ] {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::create_dir_all(pkg_local_types.join("node_modules/@types")).unwrap();
        std::fs::create_dir_all(root.join("packages/group/node_modules/@types")).unwrap();

        std::fs::write(
            pkg_excl.join("tsconfig.json"),
            r#"{"extends":"../../tsconfig.excl.json","include":["src/**/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_plain.join("tsconfig.json"),
            r#"{"compilerOptions":{"strict":true},"include":["src/**/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_empty_files.join("tsconfig.json"),
            r#"{"compilerOptions":{"strict":true},"files":[]}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_local_types.join("tsconfig.json"),
            r#"{"compilerOptions":{"strict":true},"include":["src/**/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_nested_types.join("tsconfig.json"),
            r#"{"compilerOptions":{"strict":true},"include":["src/**/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_explicit_excl.join("tsconfig.json"),
            r#"{"compilerOptions":{"strict":true,"outDir":"dist"},"include":["src/**/*"],"exclude":["tmp/**"]}"#,
        )
        .unwrap();

        let groups = plan_tsgo_groups(
            root,
            &[
                GroupedMemberInput {
                    index: 0,
                    path: pkg_excl,
                    tsgo_pin: None,
                },
                GroupedMemberInput {
                    index: 1,
                    path: pkg_plain,
                    tsgo_pin: None,
                },
                GroupedMemberInput {
                    index: 2,
                    path: pkg_empty_files,
                    tsgo_pin: None,
                },
                GroupedMemberInput {
                    index: 3,
                    path: pkg_local_types,
                    tsgo_pin: None,
                },
                GroupedMemberInput {
                    index: 4,
                    path: pkg_explicit_excl,
                    tsgo_pin: None,
                },
                GroupedMemberInput {
                    index: 5,
                    path: pkg_nested_types,
                    tsgo_pin: None,
                },
            ],
        );

        // pkg_plain (1) and pkg_explicit_excl (4) group together; pkg_excl (0)
        // has external exclude `**/fixtures/**` so it must NOT group with them;
        // pkg_empty_files (2), pkg_local_types (3), and pkg_nested_types (5,
        // which has an intermediate ancestor `node_modules/@types`) must be rejected.
        assert_eq!(groups.len(), 1, "groups: {groups:?}");
        assert_eq!(groups[0].member_indices, vec![1, 4]);
        assert!(
            !groups[0]
                .exclude
                .iter()
                .any(|p| p == "packages/explicit-excl/dist/**/*"),
            "explicit `exclude` must suppress implicit outDir exclusion, got {:?}",
            groups[0].exclude
        );
    }
}
