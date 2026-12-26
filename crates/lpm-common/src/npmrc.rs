use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use thiserror::Error;

pub const NPMRC_INTERPOLATED_VALUE_CAP_BYTES: usize = 4 * 1024 * 1024;
pub const NPMRC_DIAGNOSTIC_LIMIT: usize = 100;

pub fn push_npmrc_diagnostic(
    diagnostics: &mut Vec<String>,
    source_label: &str,
    make_diagnostic: impl FnOnce() -> String,
) {
    match diagnostics.len() {
        0..NPMRC_DIAGNOSTIC_LIMIT => diagnostics.push(make_diagnostic()),
        NPMRC_DIAGNOSTIC_LIMIT => diagnostics.push(format!(
            "{source_label}: additional npm configuration diagnostics suppressed"
        )),
        _ => {}
    }
}

fn nonempty_env_os(name: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(name).filter(|value| !value.is_empty())
}

/// The home directory npm reads `~/.npmrc` from and expands `~` to, as
/// Node's `os.homedir()` gives it: on Windows `USERPROFILE` where set, which
/// Node reads before asking Windows for the profile folder, and elsewhere
/// `HOME`, as [`dirs::home_dir`] reads it.
pub fn npm_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    if let Some(profile) = nonempty_env_os("USERPROFILE") {
        return Some(PathBuf::from(profile));
    }
    dirs::home_dir()
}

pub fn npm_config_path(name: &str) -> Option<PathBuf> {
    npm_config_path_with_home(name, npm_home_dir().as_deref())
}

pub fn npm_config_path_with_home(name: &str, home: Option<&Path>) -> Option<PathBuf> {
    let uppercase = format!("NPM_CONFIG_{}", name.to_ascii_uppercase());
    let lowercase = format!("npm_config_{name}");
    nonempty_env_os(&uppercase)
        .or_else(|| nonempty_env_os(&lowercase))
        .map(PathBuf::from)
        .map(|path| expand_home_path(path, home))
}

pub fn npm_user_config_path(home: Option<&Path>) -> Option<PathBuf> {
    npm_config_path_with_home("userconfig", home)
        .or_else(|| home.map(|directory| directory.join(".npmrc")))
}

pub fn npm_global_config_path(home: Option<&Path>) -> PathBuf {
    let user_config = npm_user_config_path(home).and_then(|path| {
        crate::read_text_regular_file_capped_with_metadata(&path, crate::NPMRC_FILE_SIZE_CAP_BYTES)
            .ok()
    });
    npm_global_config_path_from_user_config(
        home,
        user_config
            .as_ref()
            .map(|(content, metadata)| (content.as_str(), metadata)),
    )
}

pub fn npm_global_config_path_from_user_config(
    home: Option<&Path>,
    user_config: Option<(&str, &std::fs::Metadata)>,
) -> PathBuf {
    if let Some(path) = npm_config_path_with_home("globalconfig", home) {
        return path;
    }

    let prefix = npm_config_path_with_home("prefix", home)
        .or_else(|| {
            user_config
                .filter(|(_, metadata)| npmrc_can_influence_config_discovery(metadata))
                .and_then(|(content, _)| npm_user_config_prefix(content))
        })
        .or_else(|| nonempty_env_os("PREFIX").map(PathBuf::from))
        .map_or_else(node_install_prefix, |path| expand_home_path(path, home));
    absolutize_path(prefix).join("etc/npmrc")
}

#[inline]
pub fn npmrc_can_influence_config_discovery(metadata: &std::fs::Metadata) -> bool {
    npmrc_layer_permissions_safe_for_routing(metadata, false)
}

/// Whether an `.npmrc` file's Unix permissions allow using its non-secret
/// routing and config directives. World-writable files are always refused.
/// Group-writable files are accepted for project layers (where git checkouts
/// under `umask 002` create `0664` files) and for user/global layers whose
/// group is a single-member user private group.
#[inline]
pub fn npmrc_layer_permissions_safe_for_routing(
    metadata: &std::fs::Metadata,
    is_project: bool,
) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o002 != 0 {
            return false;
        }
        if mode & 0o020 != 0 {
            return is_project || npmrc_is_private_user_group(metadata);
        }
        true
    }
    #[cfg(not(unix))]
    {
        let _ = (metadata, is_project);
        true
    }
}

/// Whether `metadata`'s owning group is a user private group (the owner's
/// primary group, named identically to the owner, with no other members).
#[cfg(unix)]
pub fn npmrc_is_private_user_group(metadata: &std::fs::Metadata) -> bool {
    use std::ffi::CStr;
    use std::os::unix::fs::MetadataExt as _;

    let uid = metadata.uid();
    let gid = metadata.gid();

    let mut pw = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut pw_buf = vec![0u8; 4096];
    let mut pw_ptr: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: `pw` and `pw_buf` are valid writable buffers of the stated
    // length, and `pw_ptr` receives either null or `&mut pw` on success.
    let pw_rc = unsafe {
        libc::getpwuid_r(
            uid,
            pw.as_mut_ptr(),
            pw_buf.as_mut_ptr().cast::<libc::c_char>(),
            pw_buf.len(),
            &mut pw_ptr,
        )
    };
    if pw_rc != 0 || pw_ptr.is_null() {
        return false;
    }
    // SAFETY: `getpwuid_r` succeeded with non-null `pw_ptr`, so `pw` is
    // initialized and `pw_name` points into `pw_buf` as a NUL-terminated string.
    let pw = unsafe { pw.assume_init() };
    if pw.pw_gid != gid || pw.pw_name.is_null() {
        return false;
    }
    // SAFETY: `pw.pw_name` is non-null and NUL-terminated in `pw_buf`.
    let owner_name = unsafe { CStr::from_ptr(pw.pw_name) }.to_bytes();

    let mut gr = std::mem::MaybeUninit::<libc::group>::uninit();
    let mut gr_buf = vec![0u8; 4096];
    let mut gr_ptr: *mut libc::group = std::ptr::null_mut();
    // SAFETY: `gr` and `gr_buf` are valid writable buffers of the stated
    // length, and `gr_ptr` receives either null or `&mut gr` on success.
    let gr_rc = unsafe {
        libc::getgrgid_r(
            gid,
            gr.as_mut_ptr(),
            gr_buf.as_mut_ptr().cast::<libc::c_char>(),
            gr_buf.len(),
            &mut gr_ptr,
        )
    };
    if gr_rc != 0 || gr_ptr.is_null() {
        return false;
    }
    // SAFETY: `getgrgid_r` succeeded with non-null `gr_ptr`, so `gr` is
    // initialized and its string/member pointers point into `gr_buf`.
    let gr = unsafe { gr.assume_init() };
    if gr.gr_name.is_null() {
        return false;
    }
    // SAFETY: `gr.gr_name` is non-null and NUL-terminated in `gr_buf`.
    let group_name = unsafe { CStr::from_ptr(gr.gr_name) }.to_bytes();
    if group_name != owner_name {
        return false;
    }
    if !gr.gr_mem.is_null() {
        let mut cursor = gr.gr_mem;
        // SAFETY: `gr_mem` is a NULL-terminated array of NUL-terminated C
        // strings inside `gr_buf`.
        unsafe {
            while !(*cursor).is_null() {
                let member = CStr::from_ptr(*cursor).to_bytes();
                if member != owner_name {
                    return false;
                }
                cursor = cursor.add(1);
            }
        }
    }
    true
}

fn npm_user_config_prefix(content: &str) -> Option<PathBuf> {
    let stripped = crate::strip_utf8_bom_str(content);
    let lines = stripped.as_bytes().split(|&b| matches!(b, b'\n' | b'\r'));
    let may_set_prefix = lines.into_iter().any(|line| {
        let Some(pos) = line.iter().position(|b| !b.is_ascii_whitespace()) else {
            return false;
        };
        let trimmed = &line[pos..];
        if matches!(trimmed[0], b';' | b'#' | b'[') {
            return false;
        }
        let key_side = match trimmed.iter().position(|&b| b == b'=') {
            Some(eq) => &trimmed[..eq],
            None => trimmed,
        };
        key_side.contains(&b'\\')
            || key_side
                .windows(b"prefix".len())
                .any(|w| w.eq_ignore_ascii_case(b"prefix"))
    });
    if !may_set_prefix {
        return None;
    }
    let mut warnings = Vec::new();
    parse_npmrc_ini_settings(stripped, "user npm config", &mut warnings)
        .into_iter()
        .find(|setting| setting.key.as_ref() == "prefix" && !setting.is_array)
        .and_then(|setting| {
            setting
                .values
                .last()
                .map(|value| value.value.trim().to_owned())
        })
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn expand_home_path(path: PathBuf, home: Option<&Path>) -> PathBuf {
    let Some(home) = home else {
        return path;
    };
    if path == Path::new("~") {
        return home.to_path_buf();
    }
    if let Ok(suffix) = path.strip_prefix("~")
        && suffix.components().next().is_some()
    {
        return home.join(suffix);
    }
    path
}

fn absolutize_path(path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        std::env::current_dir().map_or(path.clone(), |cwd| cwd.join(path))
    }
}

fn node_install_prefix() -> PathBuf {
    #[cfg(not(test))]
    {
        use std::ffi::OsString;
        use std::sync::{Mutex, OnceLock, PoisonError};

        type PrefixKey = (Option<OsString>, Option<OsString>, Option<OsString>);
        static CACHE: OnceLock<Mutex<Option<(PrefixKey, PathBuf)>>> = OnceLock::new();

        let key = (
            nonempty_env_os("NODE"),
            nonempty_env_os("PATH"),
            nonempty_env_os("DESTDIR"),
        );
        let mutex = CACHE.get_or_init(|| Mutex::new(None));
        {
            let guard = mutex.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((cached_key, cached_prefix)) = guard.as_ref()
                && *cached_key == key
            {
                return cached_prefix.clone();
            }
        }
        let computed = compute_node_install_prefix(&key.0, &key.1, &key.2);
        let mut guard = mutex.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = Some((key, computed.clone()));
        computed
    }
    #[cfg(test)]
    {
        compute_node_install_prefix(
            &nonempty_env_os("NODE"),
            &nonempty_env_os("PATH"),
            &nonempty_env_os("DESTDIR"),
        )
    }
}

fn compute_node_install_prefix(
    node_env: &Option<std::ffi::OsString>,
    path_env: &Option<std::ffi::OsString>,
    destdir_env: &Option<std::ffi::OsString>,
) -> PathBuf {
    #[cfg(windows)]
    let _ = destdir_env;
    let executable = node_env
        .as_ref()
        .map(PathBuf::from)
        .or_else(|| find_node_on_path_value(path_env.as_deref()))
        .and_then(|path| std::fs::canonicalize(&path).ok().or(Some(path)));
    if let Some(executable) = executable {
        #[cfg(windows)]
        if let Some(parent) = executable.parent() {
            return parent.to_path_buf();
        }
        #[cfg(not(windows))]
        if let Some(prefix) = executable.parent().and_then(Path::parent) {
            let prefix = prefix.to_path_buf();
            if let Some(destination) = destdir_env {
                return PathBuf::from(destination)
                    .join(prefix.strip_prefix("/").unwrap_or(&prefix));
            }
            return prefix;
        }
    }
    #[cfg(windows)]
    {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("C:\\"))
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/usr/local")
    }
}

fn find_node_on_path_value(path: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let path = path?;
    let executable_name = if cfg!(windows) { "node.exe" } else { "node" };
    std::env::split_paths(path)
        .map(|directory| directory.join(executable_name))
        .find(|candidate| candidate.is_file())
}

#[derive(Debug)]
pub struct NpmrcIniValue<'a> {
    pub value: Cow<'a, str>,
    pub line: usize,
    /// Whether the line had an `=`. A line without one is read as its key
    /// set to `true`, so its "key" may be anything pasted on a line of its
    /// own, such as a token.
    pub assigned: bool,
}

#[derive(Debug)]
pub struct NpmrcIniSetting<'a> {
    pub key: Arc<str>,
    pub values: smallvec::SmallVec<[NpmrcIniValue<'a>; 1]>,
    pub is_array: bool,
}

pub fn parse_npmrc_ini_settings<'a>(
    content: &'a str,
    source_label: &str,
    warnings: &mut Vec<String>,
) -> Vec<NpmrcIniSetting<'a>> {
    let mut settings = Vec::<NpmrcIniSetting>::new();
    let mut indices = HashMap::<Arc<str>, usize>::new();
    let mut in_section = false;

    let mut parse_line = |raw_line: &'a str, line_number: usize| {
        let trimmed = js_trim(raw_line);
        if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
            return;
        }
        if raw_line.starts_with('[')
            && raw_line
                .find(']')
                .is_some_and(|end| raw_line[end + 1..].trim().is_empty())
        {
            in_section = true;
            return;
        }
        if in_section {
            return;
        }

        let (raw_key, raw_value, assigned) = if let Some(eq_index) = raw_line.find('=') {
            (&raw_line[..eq_index], &raw_line[eq_index + 1..], true)
        } else {
            push_npmrc_diagnostic(warnings, source_label, || {
                format!(
                    "{source_label}:{line_number}: line has no '=' separator; interpreted as true"
                )
            });
            (raw_line, "true", false)
        };
        let decoded_key = decode_npmrc_ini_fragment(raw_key);
        let decoded_key = decoded_key.as_ref();
        let is_array = decoded_key.ends_with("[]") && decoded_key.len() > 2;
        let key = if is_array {
            &decoded_key[..decoded_key.len() - 2]
        } else {
            decoded_key
        };
        if key.is_empty() || key == "__proto__" {
            return;
        }
        let value = NpmrcIniValue {
            value: decode_npmrc_ini_fragment(raw_value),
            line: line_number,
            assigned,
        };

        if let Some(index) = indices.get(key).copied() {
            let setting = &mut settings[index];
            if is_array || setting.is_array {
                setting.is_array = true;
                setting.values.push(value);
            } else {
                setting.values.clear();
                setting.values.push(value);
            }
        } else {
            let key: Arc<str> = Arc::from(key);
            indices.insert(Arc::clone(&key), settings.len());
            settings.push(NpmrcIniSetting {
                key,
                values: smallvec::smallvec![value],
                is_array,
            });
        }
    };

    let bytes = content.as_bytes();
    let mut line_start = 0;
    let mut line_number = 1;
    let mut index = 0;
    loop {
        if index == bytes.len() {
            parse_line(&content[line_start..index], line_number);
            break;
        }
        if matches!(bytes[index], b'\r' | b'\n') {
            parse_line(&content[line_start..index], line_number);
            if bytes[index] == b'\r' && bytes.get(index + 1).is_some_and(|next| *next == b'\n') {
                index += 1;
            }
            index += 1;
            line_start = index;
            line_number += 1;
        } else {
            index += 1;
        }
    }

    settings
}

/// JavaScript's `String.prototype.trim`, which npm's `ini` parser applies to
/// every key and value. Unlike `str::trim`, it removes the byte order mark
/// U+FEFF, which an editor can leave at the start of `.npmrc`.
fn js_trim(value: &str) -> &str {
    value.trim_matches(|ch: char| ch.is_whitespace() || ch == '\u{feff}')
}

pub fn decode_npmrc_ini_fragment(value: &str) -> Cow<'_, str> {
    let value = js_trim(value);
    let quoted = value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')));
    if quoted {
        if value.starts_with('"') {
            return Cow::Owned(
                serde_json::from_str::<String>(value).unwrap_or_else(|_| value.to_string()),
            );
        }
        let inner = &value[1..value.len() - 1];
        return Cow::Owned(
            serde_json::from_str::<String>(inner).unwrap_or_else(|_| inner.to_string()),
        );
    }

    if !value
        .bytes()
        .any(|byte| matches!(byte, b'\\' | b';' | b'#'))
    {
        return Cow::Borrowed(value);
    }

    let mut decoded = String::with_capacity(value.len());
    let mut escaped = false;
    for ch in value.chars() {
        if escaped {
            if matches!(ch, '\\' | ';' | '#') {
                decoded.push(ch);
            } else {
                decoded.push('\\');
                decoded.push(ch);
            }
            escaped = false;
        } else if matches!(ch, ';' | '#') {
            break;
        } else if ch == '\\' {
            escaped = true;
        } else {
            decoded.push(ch);
        }
    }
    if escaped {
        decoded.push('\\');
    }
    let trimmed = js_trim(&decoded);
    let start = trimmed.as_ptr() as usize - decoded.as_ptr() as usize;
    let trimmed_len = trimmed.len();
    if start > 0 {
        decoded.drain(..start);
    }
    decoded.truncate(trimmed_len);
    Cow::Owned(decoded)
}

#[derive(Debug, Error)]
#[error("npm configuration environment expansion exceeds the {limit}-byte limit")]
pub struct NpmrcInterpolationError {
    limit: usize,
}

pub fn interpolate_npmrc_env<'a>(
    value: &'a str,
    env_lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<Cow<'a, str>, NpmrcInterpolationError> {
    if !value.contains("${") {
        return Ok(Cow::Borrowed(value));
    }
    if value.len() > NPMRC_INTERPOLATED_VALUE_CAP_BYTES {
        return Err(NpmrcInterpolationError {
            limit: NPMRC_INTERPOLATED_VALUE_CAP_BYTES,
        });
    }
    let mut environment = HashMap::<&str, Option<String>>::new();
    if !npmrc_interpolation_changes_value(value, env_lookup, &mut environment) {
        return Ok(Cow::Borrowed(value));
    }

    let mut out = String::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let slash_start = index;
        while index < bytes.len() && bytes[index] == b'\\' {
            index += 1;
        }
        let slash_count = index - slash_start;

        if index + 1 < bytes.len() && bytes[index] == b'$' && bytes[index + 1] == b'{' {
            let mut cursor = index + 2;
            let mut optional = false;
            let mut end = None;
            while cursor < bytes.len() {
                match bytes[cursor] {
                    b'}' => {
                        end = Some(cursor);
                        break;
                    }
                    b'?' if bytes.get(cursor + 1) == Some(&b'}') => {
                        optional = true;
                        end = Some(cursor + 1);
                        break;
                    }
                    b'$' | b'{' | b'?' => break,
                    _ => cursor += 1,
                }
            }
            if let Some(end) = end {
                let name_end = if optional { end - 1 } else { end };
                let name = &value[index + 2..name_end];
                if !name.is_empty() {
                    append_repeated(&mut out, '\\', slash_count / 2)?;
                    if slash_count % 2 == 1 {
                        append_capped(&mut out, &value[index..=end])?;
                    } else {
                        let replacement =
                            environment.entry(name).or_insert_with(|| env_lookup(name));
                        if let Some(replacement) = replacement {
                            append_capped(&mut out, replacement)?;
                        } else if !optional {
                            append_capped(&mut out, "${")?;
                            append_capped(&mut out, name)?;
                            append_capped(&mut out, "}")?;
                        }
                    }
                    index = end + 1;
                    continue;
                }
            }
        }

        append_repeated(&mut out, '\\', slash_count)?;
        if index >= bytes.len() {
            break;
        }
        let ch = value[index..]
            .chars()
            .next()
            .expect("index is within value");
        append_char_capped(&mut out, ch)?;
        index += ch.len_utf8();
    }
    Ok(Cow::Owned(out))
}

fn npmrc_interpolation_changes_value<'a>(
    value: &'a str,
    env_lookup: &dyn Fn(&str) -> Option<String>,
    environment: &mut HashMap<&'a str, Option<String>>,
) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index + 1 < bytes.len() {
        let slash_start = index;
        while index < bytes.len() && bytes[index] == b'\\' {
            index += 1;
        }
        let slash_count = index - slash_start;
        if index + 1 >= bytes.len() || bytes[index] != b'$' || bytes[index + 1] != b'{' {
            index = index.saturating_add(1);
            continue;
        }

        let mut cursor = index + 2;
        let mut optional = false;
        let mut end = None;
        while cursor < bytes.len() {
            match bytes[cursor] {
                b'}' => {
                    end = Some(cursor);
                    break;
                }
                b'?' if bytes.get(cursor + 1) == Some(&b'}') => {
                    optional = true;
                    end = Some(cursor + 1);
                    break;
                }
                b'$' | b'{' | b'?' => break,
                _ => cursor += 1,
            }
        }
        let Some(end) = end else {
            index += 2;
            continue;
        };
        let name_end = if optional { end - 1 } else { end };
        let name = &value[index + 2..name_end];
        if name.is_empty() {
            index = end + 1;
            continue;
        }
        if slash_count > 0 {
            return true;
        }
        let replacement = environment.entry(name).or_insert_with(|| env_lookup(name));
        match replacement {
            Some(replacement) if replacement != &value[index..=end] => return true,
            None if optional => return true,
            _ => {}
        }
        index = end + 1;
    }
    false
}

fn append_capped(out: &mut String, value: &str) -> Result<(), NpmrcInterpolationError> {
    if out.len().saturating_add(value.len()) > NPMRC_INTERPOLATED_VALUE_CAP_BYTES {
        return Err(NpmrcInterpolationError {
            limit: NPMRC_INTERPOLATED_VALUE_CAP_BYTES,
        });
    }
    out.push_str(value);
    Ok(())
}

fn append_char_capped(out: &mut String, value: char) -> Result<(), NpmrcInterpolationError> {
    if out.len().saturating_add(value.len_utf8()) > NPMRC_INTERPOLATED_VALUE_CAP_BYTES {
        return Err(NpmrcInterpolationError {
            limit: NPMRC_INTERPOLATED_VALUE_CAP_BYTES,
        });
    }
    out.push(value);
    Ok(())
}

fn append_repeated(
    out: &mut String,
    value: char,
    count: usize,
) -> Result<(), NpmrcInterpolationError> {
    let additional = value.len_utf8().saturating_mul(count);
    if out.len().saturating_add(additional) > NPMRC_INTERPOLATED_VALUE_CAP_BYTES {
        return Err(NpmrcInterpolationError {
            limit: NPMRC_INTERPOLATED_VALUE_CAP_BYTES,
        });
    }
    out.extend(std::iter::repeat_n(value, count));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        NPMRC_INTERPOLATED_VALUE_CAP_BYTES, expand_home_path, interpolate_npmrc_env,
        npm_config_path, parse_npmrc_ini_settings,
    };
    use std::borrow::Cow;
    use std::cell::Cell;

    #[test]
    fn npmrc_settings_ignore_a_byte_order_mark_as_npm_does() {
        let mut warnings = Vec::new();
        let settings = parse_npmrc_ini_settings(
            "\u{feff}//lpm.dev/api/registry/:_authToken=stale\n\u{feff}# comment\nfund = \u{feff}false\n",
            ".npmrc",
            &mut warnings,
        );

        let keys: Vec<_> = settings.iter().map(|setting| &*setting.key).collect();
        assert_eq!(keys, ["//lpm.dev/api/registry/:_authToken", "fund"]);
        assert_eq!(settings[0].values[0].value, "stale");
        assert_eq!(settings[1].values[0].value, "false");
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn npmrc_interpolation_bounds_expanded_output_and_caches_environment_lookups() {
        let lookups = Cell::new(0);
        let repeated = "${TOKEN}".repeat(5_000);
        let error = interpolate_npmrc_env(&repeated, &|name| {
            assert_eq!(name, "TOKEN");
            lookups.set(lookups.get() + 1);
            Some("x".repeat(NPMRC_INTERPOLATED_VALUE_CAP_BYTES / 4))
        })
        .expect_err("expanded npm configuration must be bounded");

        assert!(error.to_string().contains("4194304"));
        assert_eq!(lookups.get(), 1, "one variable must be read only once");
    }

    #[test]
    fn malformed_npmrc_interpolation_is_scanned_once_and_preserved() {
        let value = "${".repeat(512 * 1024);

        let expanded =
            interpolate_npmrc_env(&value, &|_| None).expect("malformed input is literal");

        assert_eq!(expanded, value);
        assert!(matches!(expanded, Cow::Borrowed(_)));
    }

    #[test]
    fn missing_required_interpolation_preserves_borrowed_storage() {
        let value = "registry=${MISSING}";

        let expanded = interpolate_npmrc_env(value, &|_| None).unwrap();

        assert!(matches!(expanded, Cow::Borrowed(_)));
        assert_eq!(expanded, value);
    }

    #[test]
    fn npmrc_ini_bounds_malformed_line_diagnostics() {
        let content = "missing-separator\n".repeat(1_000);
        let mut warnings = Vec::new();

        let _ = parse_npmrc_ini_settings(&content, "test.npmrc", &mut warnings);

        assert!(warnings.len() <= 101, "diagnostics were not bounded");
        assert!(
            warnings
                .last()
                .is_some_and(|warning| warning.contains("suppressed")),
            "the bounded output must disclose suppression: {warnings:?}"
        );
    }

    /// npm on Windows reads `~/.npmrc` from `USERPROFILE`, which Node's
    /// `os.homedir()` reads first, so a profile set apart from the account's
    /// own folder is the one lpm reads too; an empty one is passed over.
    #[cfg(windows)]
    #[test]
    fn npm_home_on_windows_is_the_profile_node_reads() {
        use super::npm_home_dir;

        let profile = tempfile::tempdir().unwrap();
        let earlier = std::env::var_os("USERPROFILE");
        unsafe { std::env::set_var("USERPROFILE", profile.path()) };
        let set = npm_home_dir();
        unsafe { std::env::set_var("USERPROFILE", "") };
        let empty = npm_home_dir();
        unsafe {
            match earlier {
                Some(value) => std::env::set_var("USERPROFILE", value),
                None => std::env::remove_var("USERPROFILE"),
            }
        }
        assert_eq!(set.as_deref(), Some(profile.path()));
        assert_eq!(empty, dirs::home_dir());
    }

    #[test]
    fn npm_config_path_ignores_an_empty_uppercase_value_before_lowercase_fallback() {
        let upper = std::env::var_os("NPM_CONFIG_LPM_TEST_PATH");
        let lower = std::env::var_os("npm_config_lpm_test_path");
        unsafe {
            std::env::set_var("NPM_CONFIG_LPM_TEST_PATH", "");
            std::env::set_var("npm_config_lpm_test_path", "/lower/npmrc");
        }

        let resolved = npm_config_path("lpm_test_path");

        unsafe {
            match upper {
                Some(value) => std::env::set_var("NPM_CONFIG_LPM_TEST_PATH", value),
                None => std::env::remove_var("NPM_CONFIG_LPM_TEST_PATH"),
            }
            match lower {
                Some(value) => std::env::set_var("npm_config_lpm_test_path", value),
                None => std::env::remove_var("npm_config_lpm_test_path"),
            }
        }
        assert_eq!(
            resolved.as_deref(),
            Some(std::path::Path::new("/lower/npmrc"))
        );
    }

    #[test]
    fn a_tilde_path_expands_against_the_given_home_only() {
        let home = std::path::Path::new(if cfg!(windows) {
            r"C:\Users\u"
        } else {
            "/home/u"
        });

        assert_eq!(
            expand_home_path("~/publish.npmrc".into(), Some(home)),
            home.join("publish.npmrc")
        );
        assert_eq!(expand_home_path("~".into(), Some(home)), home);
        assert_eq!(
            expand_home_path("~other/publish.npmrc".into(), Some(home)),
            std::path::Path::new("~other/publish.npmrc")
        );
        assert_eq!(
            expand_home_path("~/publish.npmrc".into(), None),
            std::path::Path::new("~/publish.npmrc")
        );
    }

    #[test]
    fn npmrc_ini_sections_do_not_promote_nested_settings_to_the_top_level() {
        let mut warnings = Vec::new();
        let settings = parse_npmrc_ini_settings(
            "[nested]\nregistry=https://attacker.example/\n",
            "test.npmrc",
            &mut warnings,
        );

        assert!(
            settings
                .iter()
                .all(|setting| setting.key.as_ref() != "registry"),
            "npm 12 parses assignments after a section header as nested values"
        );
    }

    #[test]
    fn npmrc_ini_treats_a_standalone_carriage_return_as_a_line_separator() {
        let mut warnings = Vec::new();
        let settings = parse_npmrc_ini_settings(
            "registry=https://first.example/\rregistry=https://second.example/\r",
            "test.npmrc",
            &mut warnings,
        );

        let registry = settings
            .iter()
            .find(|setting| setting.key.as_ref() == "registry")
            .expect("registry setting");
        assert_eq!(registry.values.len(), 1);
        assert_eq!(registry.values[0].value, "https://second.example/");
        assert_eq!(registry.values[0].line, 2);
    }
}
