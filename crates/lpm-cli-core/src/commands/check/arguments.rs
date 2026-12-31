use crate::CheckEngine;
use lpm_common::LpmError;
use std::fs::OpenOptions;
use std::io::Read;
use std::ops::Range;
use std::path::{Path, PathBuf};

const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ARGUMENTS: usize = 65_536;
const MAX_DEPTH: usize = 16;

pub(super) struct ManagedCheckCache {
    pub(super) project_root: PathBuf,
    pub(super) file_name: String,
}

pub(super) struct Arguments {
    pub(super) values: Vec<String>,
    pub(super) watch: bool,
    pub(super) auto_build: bool,
    pub(super) info_only: bool,
    pub(super) managed_cache: Option<ManagedCheckCache>,
    _snapshots: Option<tempfile::TempDir>,
}

#[derive(Default)]
struct Audit {
    build: bool,
    watch: bool,
    incremental: bool,
    ts_build_info_file: bool,
    has_positional_files: bool,
    project: Option<String>,
    init: bool,
    clean: bool,
    help: bool,
    all: bool,
    version: bool,
    show_config: bool,
    incompatible_with_build: Option<String>,
    bytes: usize,
    tokens: usize,
    stack: Vec<PathBuf>,
    snapshots: Option<tempfile::TempDir>,
    next_snapshot: usize,
}

impl Arguments {
    pub(super) fn prepare(
        cwd: &Path,
        args: &[String],
        engine: CheckEngine,
    ) -> Result<Self, LpmError> {
        if matches!(engine, CheckEngine::Tsgo)
            && args
                .first()
                .is_some_and(|arg| matches!(arg.as_str(), "--api" | "--lsp"))
        {
            return Err(usage_error(
                "tsgo server modes are not supported by lpm check",
            ));
        }
        let mut audit = Audit {
            build: args
                .first()
                .is_some_and(|arg| matches!(option_name(arg).as_deref(), Some("b" | "build"))),
            ..Default::default()
        };
        let mut values = args.to_vec();
        audit.frame(cwd, &mut values, engine)?;
        let finite = if audit.build {
            audit.help
        } else {
            audit.version || audit.help || audit.all || audit.show_config
        };
        let info_only = if audit.build {
            audit.help
        } else {
            audit.version || audit.help || audit.show_config
        };
        if (!audit.build && audit.init) || (audit.build && audit.clean && !finite) {
            return Err(usage_error(
                "lpm check does not create configuration or clean build outputs; run the compiler directly for --init or --clean",
            ));
        }

        let mut auto_build = false;
        if !audit.build && !finite && !(audit.has_positional_files && audit.project.is_none()) {
            let config_target = resolve_tsconfig_target(cwd, audit.project.as_deref());
            if is_solution_tsconfig(&config_target) {
                if let Some(flag) = audit.incompatible_with_build.as_deref() {
                    return Err(usage_error(format!(
                        "cannot pass `{flag}` with a project-references tsconfig.json ({}); project references require `--build`, which does not accept compiler-only flags",
                        config_target.display()
                    )));
                }
                if audit.clean {
                    return Err(usage_error(
                        "lpm check does not create configuration or clean build outputs; run the compiler directly for --init or --clean",
                    ));
                }
                if let Some(project_target) = audit.project.as_deref() {
                    strip_project_flag(&mut values);
                    values.insert(0, "--build".into());
                    values.insert(1, project_target.to_owned());
                } else if config_target
                    .parent()
                    .is_some_and(|parent| !lpm_workspace::is_same_directory(parent, cwd))
                {
                    values.insert(0, "--build".into());
                    values.insert(
                        1,
                        lpm_common::symlink::windows_plain_path(&config_target)
                            .to_string_lossy()
                            .into_owned(),
                    );
                } else {
                    values.insert(0, "--build".into());
                }
                audit.build = true;
                auto_build = true;
            }
        }

        // A dangling value option can consume one flag. The second always sets noEmit.
        values.extend(["--noEmit".into(), "--noEmit".into()]);
        let managed_cache = if audit.incremental
            && !audit.ts_build_info_file
            && !audit.build
            && !finite
            && !(audit.has_positional_files && audit.project.is_none())
        {
            let user_home = dirs::home_dir();
            let project_root = lpm_workspace::find_package_root(cwd, user_home.as_deref())
                .unwrap_or_else(|| cwd.to_path_buf());
            let active_home = lpm_common::LpmRoot::from_env().ok();
            let collides_with_home = lpm_workspace::lpm_home_at_project_state(
                &project_root,
                active_home.as_ref(),
                user_home.as_deref(),
            )
            .is_some();
            if collides_with_home {
                None
            } else {
                let config_target = resolve_tsconfig_target(cwd, audit.project.as_deref());
                if tsconfig_sets_ts_build_info_file(&config_target) {
                    None
                } else {
                    let (cache_file, file_name) =
                        managed_tsbuildinfo_path(&project_root, cwd, engine, &config_target);
                    let cache_file_str = cache_file.to_str().ok_or_else(|| {
                        LpmError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "managed check cache path is not valid UTF-8: {}",
                                cache_file.display()
                            ),
                        ))
                    })?;
                    values.extend(["--tsBuildInfoFile".into(), cache_file_str.to_owned()]);
                    Some(ManagedCheckCache {
                        project_root,
                        file_name,
                    })
                }
            }
        } else {
            None
        };
        Ok(Self {
            values,
            watch: audit.watch && !finite,
            auto_build,
            info_only,
            managed_cache,
            _snapshots: audit.snapshots,
        })
    }
}

fn strip_project_flag(values: &mut Vec<String>) {
    let mut out = Vec::with_capacity(values.len());
    let mut idx = 0;
    while idx < values.len() {
        if let Some(name) = option_name(&values[idx])
            && matches!(name.as_str(), "p" | "project")
        {
            idx += 2;
            continue;
        }
        out.push(values[idx].clone());
        idx += 1;
    }
    *values = out;
}

fn is_build_compatible_option(name: &str) -> bool {
    matches!(
        name,
        "b" | "build"
            | "v"
            | "verbose"
            | "d"
            | "dry"
            | "f"
            | "force"
            | "c"
            | "clean"
            | "i"
            | "incremental"
            | "w"
            | "watch"
            | "preservewatchoutput"
            | "pretty"
            | "stopbuildonerrors"
            | "noemit"
            | "h"
            | "help"
            | "?"
            | "p"
            | "project"
    )
}

const MAX_TSCONFIG_EXTENDS_DEPTH: usize = 16;

fn is_solution_tsconfig(tsconfig_path: &Path) -> bool {
    let Some(root_value) = read_tsconfig_jsonc(tsconfig_path) else {
        return false;
    };
    let has_non_empty_references = root_value
        .get("references")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|refs| !refs.is_empty());
    if !has_non_empty_references {
        return false;
    }

    let mut visited = std::collections::HashSet::new();
    let (effective_files, effective_include) =
        resolve_effective_files_and_include(tsconfig_path, &root_value, &mut visited, 0);
    matches!(effective_files.as_deref(), Some([]))
        && matches!(effective_include.as_deref(), None | Some([]))
}

fn resolve_effective_files_and_include(
    tsconfig_path: &Path,
    value: &serde_json::Value,
    visited: &mut std::collections::HashSet<PathBuf>,
    depth: usize,
) -> (Option<Vec<String>>, Option<Vec<String>>) {
    let canon = tsconfig_path
        .canonicalize()
        .unwrap_or_else(|_| tsconfig_path.to_path_buf());
    if depth > MAX_TSCONFIG_EXTENDS_DEPTH || !visited.insert(canon) {
        return (None, None);
    }
    let mut files: Option<Vec<String>> = None;
    let mut include: Option<Vec<String>> = None;

    if let Some(extends_val) = value.get("extends") {
        let parents: Vec<&str> = match extends_val {
            serde_json::Value::String(single) => vec![single.as_str()],
            serde_json::Value::Array(items) => {
                items.iter().filter_map(serde_json::Value::as_str).collect()
            }
            _ => Vec::new(),
        };
        let base_dir = tsconfig_path.parent().unwrap_or_else(|| Path::new("."));
        for parent_spec in parents {
            if let Some(parent_path) = resolve_extends_tsconfig_path(base_dir, parent_spec)
                && let Some(parent_val) = read_tsconfig_jsonc(&parent_path)
            {
                let (p_files, p_include) = resolve_effective_files_and_include(
                    &parent_path,
                    &parent_val,
                    visited,
                    depth + 1,
                );
                if p_files.is_some() {
                    files = p_files;
                }
                if p_include.is_some() {
                    include = p_include;
                }
            }
        }
    }

    if let Some(own_files) = value.get("files").and_then(serde_json::Value::as_array) {
        files = Some(
            own_files
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect(),
        );
    }
    if let Some(own_include) = value.get("include").and_then(serde_json::Value::as_array) {
        include = Some(
            own_include
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect(),
        );
    }
    (files, include)
}

fn resolve_extends_tsconfig_path(base_dir: &Path, spec: &str) -> Option<PathBuf> {
    if !(spec.starts_with("./") || spec.starts_with("../") || spec.starts_with('/')) {
        return None;
    }
    let candidate = base_dir.join(spec);
    if candidate.is_file() {
        return Some(candidate);
    }
    if !spec.ends_with(".json") {
        let mut with_json = candidate.as_os_str().to_os_string();
        with_json.push(".json");
        let with_json = PathBuf::from(with_json);
        if with_json.is_file() {
            return Some(with_json);
        }
    }
    let nested = candidate.join("tsconfig.json");
    if nested.is_file() {
        return Some(nested);
    }
    None
}

fn read_tsconfig_jsonc(path: &Path) -> Option<serde_json::Value> {
    let (raw, _) =
        lpm_common::read_text_regular_file_capped_with_metadata(path, 256 * 1024).ok()?;
    let text = lpm_common::strip_utf8_bom_str(&raw);
    let cleaned = strip_jsonc_comments_and_trailing_commas(text);
    serde_json::from_str(&cleaned).ok()
}

fn strip_jsonc_comments_and_trailing_commas(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;
    while i < bytes.len() {
        let ch = input[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        if in_string {
            no_comments.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += ch_len;
            continue;
        }
        if ch == '"' {
            in_string = true;
            no_comments.push(ch);
            i += ch_len;
        } else if ch == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if ch == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            no_comments.push(ch);
            i += ch_len;
        }
    }

    // Strip trailing commas before `}` or `]`.
    let nc_bytes = no_comments.as_bytes();
    let mut out = String::with_capacity(no_comments.len());
    let mut j = 0;
    let mut in_str = false;
    let mut esc = false;
    while j < nc_bytes.len() {
        let ch = no_comments[j..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        if in_str {
            out.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            j += ch_len;
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push(ch);
            j += ch_len;
        } else if ch == ',' {
            let mut k = j + 1;
            while k < nc_bytes.len() && nc_bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < nc_bytes.len() && matches!(nc_bytes[k], b'}' | b']') {
                j += ch_len;
            } else {
                out.push(ch);
                j += ch_len;
            }
        } else {
            out.push(ch);
            j += ch_len;
        }
    }
    out
}

fn resolve_tsconfig_target(cwd: &Path, project_arg: Option<&str>) -> PathBuf {
    let canonical_cwd = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
    match project_arg {
        Some(arg) => {
            let joined = canonical_cwd.join(arg);
            let resolved = joined.canonicalize().unwrap_or(joined);
            if resolved.is_dir() {
                resolved.join("tsconfig.json")
            } else {
                resolved
            }
        }
        None => canonical_cwd
            .ancestors()
            .find_map(|dir| {
                let candidate = dir.join("tsconfig.json");
                candidate.is_file().then_some(candidate)
            })
            .unwrap_or_else(|| canonical_cwd.join("tsconfig.json")),
    }
}

fn tsconfig_sets_ts_build_info_file(tsconfig_path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(tsconfig_path) else {
        return false;
    };
    if !meta.is_file() || meta.len() > 256 * 1024 {
        return false;
    }
    let Ok(raw) = std::fs::read_to_string(tsconfig_path) else {
        return false;
    };
    let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    text.contains("\"tsBuildInfoFile\"")
}

fn managed_tsbuildinfo_path(
    project_root: &Path,
    cwd: &Path,
    engine: CheckEngine,
    config_target: &Path,
) -> (PathBuf, String) {
    use sha2::{Digest, Sha256};

    let canonical_root = project_root
        .canonicalize()
        .unwrap_or_else(|_| project_root.to_path_buf());
    let canonical_cwd = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());

    let mut hasher = Sha256::new();
    hasher.update(match engine {
        CheckEngine::Tsc => b"tsc\0" as &[u8],
        CheckEngine::Tsgo => b"tsgo\0" as &[u8],
    });
    hasher.update(canonical_cwd.to_string_lossy().as_bytes());
    hasher.update([0]);
    hasher.update(config_target.to_string_lossy().as_bytes());
    let digest = hex::encode(hasher.finalize());
    let file_name = format!("{}.tsbuildinfo", &digest[..16]);
    let plain_root = lpm_common::symlink::windows_plain_path(&canonical_root);
    let full_path = plain_root
        .join(".lpm")
        .join("cache")
        .join("check")
        .join(&file_name);
    (full_path, file_name)
}

impl Audit {
    fn frame(
        &mut self,
        cwd: &Path,
        args: &mut [String],
        engine: CheckEngine,
    ) -> Result<(), LpmError> {
        self.tokens = self.tokens.saturating_add(args.len());
        if self.tokens > MAX_ARGUMENTS {
            return Err(usage_error(
                "compiler arguments exceed the 65536-token limit",
            ));
        }
        let mut index = 0;
        while index < args.len() {
            if let Some(file) = args[index].strip_prefix('@') {
                args[index] = format!("@{}", snapshot_text(&self.response(cwd, file, engine)?)?);
                index += 1;
                continue;
            }
            let Some(name) = option_name(&args[index]) else {
                self.has_positional_files = true;
                index += 1;
                continue;
            };
            let next = args.get(index + 1).map(String::as_str);
            let boolean = match next {
                Some("false" | "null") => Some(false),
                Some("true") => Some(true),
                _ => None,
            };
            let value = boolean.unwrap_or(true);
            match name.as_str() {
                "watch" | "w" => self.watch = value,
                "incremental" | "i" if !self.build => self.incremental = value,
                "tsbuildinfofile" => self.ts_build_info_file = true,
                "project" | "p" => {
                    if let Some(target) = next {
                        self.project = Some(target.to_owned());
                    }
                }
                "init" => self.init = value,
                "clean" => self.clean = value,
                "help" | "h" | "?" => self.help = value,
                "all" => self.all = value,
                "version" | "v" if !self.build => self.version = value,
                "showconfig" => self.show_config = value,
                _ => {}
            }
            if !self.build
                && self.incompatible_with_build.is_none()
                && !is_build_compatible_option(&name)
            {
                self.incompatible_with_build = Some(args[index].clone());
            }
            let consumed = match arity(&name, engine) {
                Arity::Scalar => next.is_some(),
                Arity::List => next.is_some_and(|value| !value.trim_start().starts_with('-')),
                Arity::Config => {
                    next.is_some_and(|value| !value.is_empty() && !value.starts_with('-'))
                }
                Arity::Boolean => boolean.is_some(),
            };
            index += 1 + usize::from(consumed);
        }
        Ok(())
    }

    fn response(
        &mut self,
        cwd: &Path,
        file: &str,
        engine: CheckEngine,
    ) -> Result<PathBuf, LpmError> {
        if self.stack.len() >= MAX_DEPTH {
            return Err(usage_error(
                "compiler response files exceed the 16-level nesting limit",
            ));
        }
        let path = cwd.join(file);
        let canonical = path
            .canonicalize()
            .map_err(|e| unreadable_response_file(&path, &e))?;
        if self.stack.contains(&canonical) {
            return Err(usage_error(format!(
                "recursive compiler response file: {}",
                path.display()
            )));
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        let input = options
            .open(&canonical)
            .map_err(|e| unreadable_response_file(&path, &e))?;
        if !input.metadata()?.is_file() {
            return Err(LpmError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("response file is not a regular file: {}", path.display()),
            )));
        }
        let mut bytes = Vec::new();
        input
            .take((MAX_RESPONSE_BYTES - self.bytes + 1) as u64)
            .read_to_end(&mut bytes)?;
        self.bytes += bytes.len();
        if self.bytes > MAX_RESPONSE_BYTES {
            return Err(usage_error(
                "compiler response files exceed the 4 MiB input limit",
            ));
        }
        let text = decode_response(&bytes)?;
        let tokens = tokenize(&text)?;
        let mut args = tokens
            .iter()
            .map(|(_, value)| value.clone())
            .collect::<Vec<_>>();
        self.stack.push(canonical);
        self.frame(cwd, &mut args, engine)?;
        self.stack.pop();
        let mut captured = String::with_capacity(text.len() + 2);
        captured.push('\n');
        let mut offset = 0;
        for ((span, original), replacement) in tokens.iter().zip(&args) {
            if original != replacement {
                captured.push_str(&text[offset..span.start]);
                captured.push_str(&quote_response_token(replacement)?);
                offset = span.end;
            }
        }
        captured.push_str(&text[offset..]);
        // The pinned native compiler reads past an unquoted token at EOF without whitespace.
        captured.push('\n');
        if self.snapshots.is_none() {
            self.snapshots = Some(tempfile::Builder::new().prefix("lpm-check-").tempdir()?);
        }
        let dir = self.snapshots.as_ref().ok_or_else(|| {
            LpmError::Internal("response snapshot directory is unavailable".into())
        })?;
        let snapshot = dir.path().join(format!("{}.args", self.next_snapshot));
        self.next_snapshot += 1;
        std::fs::write(&snapshot, captured)?;
        Ok(snapshot)
    }
}

fn snapshot_text(path: &Path) -> Result<&str, LpmError> {
    path.to_str().ok_or_else(|| {
        LpmError::Internal("compiler response snapshots require a UTF-8 temporary directory".into())
    })
}

fn quote_response_token(value: &str) -> Result<String, LpmError> {
    if !value.bytes().any(|byte| byte <= b' ') {
        return Ok(value.to_owned());
    }
    if value.contains('"') {
        return Err(LpmError::Internal(
            "compiler response snapshots require a temporary directory without both quotes and whitespace"
                .into(),
        ));
    }
    Ok(format!("\"{value}\""))
}

fn option_name(value: &str) -> Option<String> {
    let name = value.strip_prefix('-')?;
    Some(name.strip_prefix('-').unwrap_or(name).to_ascii_lowercase())
}

enum Arity {
    Boolean,
    Scalar,
    List,
    Config,
}

fn arity(name: &str, engine: CheckEngine) -> Arity {
    match name {
        "generatecpuprofile"
        | "generatetrace"
        | "locale"
        | "project"
        | "p"
        | "target"
        | "t"
        | "module"
        | "m"
        | "jsx"
        | "outfile"
        | "outdir"
        | "rootdir"
        | "tsbuildinfofile"
        | "importsnotusedasvalues"
        | "moduleresolution"
        | "baseurl"
        | "sourceroot"
        | "maproot"
        | "jsxfactory"
        | "jsxfragmentfactory"
        | "jsximportsource"
        | "out"
        | "reactnamespace"
        | "charset"
        | "newline"
        | "declarationdir"
        | "maxnodemodulejsdepth"
        | "moduledetection"
        | "ignoredeprecations"
        | "watchfile"
        | "watchdirectory"
        | "fallbackpolling" => Arity::Scalar,
        "pprofdir" | "checkers" | "builders" | "watchinterval"
            if matches!(engine, CheckEngine::Tsgo) =>
        {
            Arity::Scalar
        }
        "lib" | "typeroots" | "types" | "modulesuffixes" | "customconditions"
        | "excludedirectories" | "excludefiles" => Arity::List,
        "paths" | "rootdirs" | "plugins" => Arity::Config,
        _ => Arity::Boolean,
    }
}

fn tokenize(text: &str) -> Result<Vec<(Range<usize>, String)>, LpmError> {
    let mut tokens = Vec::new();
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] <= b' ' {
            index += 1;
            continue;
        }
        let start = index;
        let value = if bytes[index] == b'"' {
            index += 1;
            let value_start = index;
            while index < bytes.len() && bytes[index] != b'"' {
                index += 1;
            }
            if index == bytes.len() {
                return Err(usage_error(
                    "unterminated quoted string in compiler response file",
                ));
            }
            let value = text[value_start..index].to_owned();
            index += 1;
            value
        } else {
            while index < bytes.len() && bytes[index] > b' ' {
                index += 1;
            }
            text[start..index].to_owned()
        };
        tokens.push((start..index, value));
        if tokens.len() > MAX_ARGUMENTS {
            return Err(usage_error(
                "compiler response file exceeds the 65536-token limit",
            ));
        }
    }
    Ok(tokens)
}

fn decode_response(bytes: &[u8]) -> Result<String, LpmError> {
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        let little = bytes[0] == 0xff;
        if !bytes.len().is_multiple_of(2) {
            return Err(usage_error("invalid UTF-16 compiler response file"));
        }
        let units = bytes[2..].as_chunks::<2>().0.iter().map(|&unit| {
            if little {
                u16::from_le_bytes(unit)
            } else {
                u16::from_be_bytes(unit)
            }
        });
        char::decode_utf16(units)
            .collect::<Result<String, _>>()
            .map_err(|_| usage_error("invalid UTF-16 compiler response file"))
    } else {
        String::from_utf8(
            bytes
                .strip_prefix(&[0xef, 0xbb, 0xbf])
                .unwrap_or(bytes)
                .to_vec(),
        )
        .map_err(|_| usage_error("invalid UTF-8 compiler response file"))
    }
}

/// A compiler argument, or a response file's contents, that `lpm check`
/// can't pass on.
fn usage_error(message: impl Into<String>) -> LpmError {
    LpmError::Usage {
        kind: lpm_common::UsageKind::ValueValidation,
        message: message.into(),
    }
}

fn unreadable_response_file(path: &Path, error: &std::io::Error) -> LpmError {
    LpmError::Io(std::io::Error::new(
        error.kind(),
        format!("cannot read response file {}: {error}", path.display()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_tsbuildinfo_path_omits_windows_verbatim_prefix_and_normalizes_project_dir() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("package.json"), r#"{"name":"t"}"#).unwrap();
        std::fs::write(root.join("tsconfig.json"), "{}").unwrap();

        let implicit = Arguments::prepare(root, &["-i".into()], CheckEngine::Tsc).unwrap();
        let explicit_dir = Arguments::prepare(
            root,
            &["-i".into(), "-p".into(), ".".into()],
            CheckEngine::Tsc,
        )
        .unwrap();

        let idx_implicit = implicit
            .values
            .iter()
            .position(|a| a == "--tsBuildInfoFile")
            .unwrap();
        let idx_explicit = explicit_dir
            .values
            .iter()
            .position(|a| a == "--tsBuildInfoFile")
            .unwrap();
        let implicit_path = &implicit.values[idx_implicit + 1];
        let explicit_path = &explicit_dir.values[idx_explicit + 1];

        assert!(!implicit_path.starts_with(r"\\?\"));
        assert_eq!(implicit_path, explicit_path);
    }

    #[test]
    fn managed_tsbuildinfo_skips_when_positional_files_or_tsconfig_override_present() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("package.json"), r#"{"name":"t"}"#).unwrap();
        std::fs::write(root.join("tsconfig.json"), "{}").unwrap();

        let positional =
            Arguments::prepare(root, &["-i".into(), "src/a.ts".into()], CheckEngine::Tsc).unwrap();
        assert!(positional.managed_cache.is_none());
        assert!(!positional.values.iter().any(|a| a == "--tsBuildInfoFile"));

        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"compilerOptions":{"tsBuildInfoFile":"./custom.tsbuildinfo"}}"#,
        )
        .unwrap();
        let with_tsconfig_field =
            Arguments::prepare(root, &["-i".into()], CheckEngine::Tsc).unwrap();
        assert!(with_tsconfig_field.managed_cache.is_none());
        assert!(
            !with_tsconfig_field
                .values
                .iter()
                .any(|a| a == "--tsBuildInfoFile")
        );
    }

    #[test]
    fn solution_tsconfig_prepends_build_and_rejects_incompatible_flags() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("package.json"), r#"{"name":"solution"}"#).unwrap();
        std::fs::write(
            root.join("tsconfig.base.json"),
            r#"{
              // Base disables files
              "files": [],
            }"#,
        )
        .unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{
              "extends": "./tsconfig.base.json",
              "references": [{ "path": "./tsconfig.app.json" }],
            }"#,
        )
        .unwrap();

        let prepared = Arguments::prepare(root, &[], CheckEngine::Tsc).unwrap();
        assert!(prepared.auto_build);
        assert_eq!(prepared.values.first().map(String::as_str), Some("--build"));
        assert!(prepared.values.iter().any(|v| v == "--noEmit"));

        let err = Arguments::prepare(root, &["--strict".into()], CheckEngine::Tsc)
            .err()
            .expect("compiler-only flag with solution tsconfig must error");
        assert!(
            err.to_string().contains("--strict") && err.to_string().contains("--build"),
            "unexpected error: {err}"
        );

        let inc_prepared = Arguments::prepare(root, &["--incremental".into()], CheckEngine::Tsc)
            .expect("--incremental must be accepted with solution tsconfig --build");
        assert!(inc_prepared.auto_build);
        assert_eq!(
            inc_prepared.values.first().map(String::as_str),
            Some("--build")
        );
        assert!(inc_prepared.values.iter().any(|v| v == "--incremental"));
        assert!(
            inc_prepared.managed_cache.is_none(),
            "--build mode must not inject --tsBuildInfoFile"
        );
    }

    #[test]
    fn solution_tsconfig_handles_nx_empty_include_extensionless_base_and_ancestor_cwd() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let nested = root.join("src/nested");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(root.join("package.json"), r#"{"name":"nx-solution"}"#).unwrap();
        std::fs::write(
            root.join("tsconfig.base.json"),
            r#"{"files": [], "include": []}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"extends": "./tsconfig.base", "references": [{"path": "./tsconfig.app.json"}]}"#,
        )
        .unwrap();

        let prepared = Arguments::prepare(&nested, &[], CheckEngine::Tsc).unwrap();
        assert!(prepared.auto_build);
        assert_eq!(prepared.values.first().map(String::as_str), Some("--build"));
        let expected_tsconfig = root.canonicalize().unwrap().join("tsconfig.json");
        let expected_display = expected_tsconfig.to_string_lossy();
        let expected_plain =
            lpm_common::plain_drive_path(expected_display.as_ref()).unwrap_or(&expected_display);
        assert_eq!(
            prepared.values.get(1).map(String::as_str),
            Some(expected_plain),
            "ancestor solution tsconfig path must be passed to --build"
        );
    }

    #[test]
    fn help_and_version_flags_mark_info_only() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("package.json"), r#"{"name":"t"}"#).unwrap();
        std::fs::write(root.join("tsconfig.json"), "{}").unwrap();

        let help = Arguments::prepare(root, &["--help".into()], CheckEngine::Tsc).unwrap();
        assert!(help.info_only);
        let version = Arguments::prepare(root, &["--version".into()], CheckEngine::Tsc).unwrap();
        assert!(version.info_only);
        let normal = Arguments::prepare(root, &[], CheckEngine::Tsc).unwrap();
        assert!(!normal.info_only);
    }
}
