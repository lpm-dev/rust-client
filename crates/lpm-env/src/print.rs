//! Format resolved environment variables for export.
//!
//! Supports multiple output formats for piping into other tools and CI systems.

use std::fmt::Write as _;

use serde::ser::SerializeMap as _;

/// POSIX env var name validation: first char `[A-Za-z_]`, rest
/// `[A-Za-z0-9_]`, non-empty. The same shape NodeJS / dotenv parsers
/// honour, and the one required for `eval $(lpm env print --format=shell)`
/// to stay safe — a key like `A; touch /tmp/pwn #` would otherwise
/// turn the documented eval flow into command execution.
///
/// Exported so vault / CLI / dotenv-import callers all reject the same
/// shape and surface the same error message to operators.
pub fn is_valid_env_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    let first = match chars.next() {
        Some(c) => c,
        None => return false,
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn looks_like_secret_token(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    const TOKEN_PREFIXES: &[&str] = &[
        "sk_live",
        "sk_test",
        "pk_live",
        "pk_test",
        "rk_live",
        "rk_test",
        "whsec_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat_",
        "glpat-",
        "xoxb",
        "xoxp",
        "xoxa",
        "xoxr",
        "xoxs",
        "xapp",
        "akia",
        "asia",
        "aida",
        "aroa",
        "aiza",
        "ya29",
        "eyj",
        "npm_",
        "pypi_",
        "hf_",
        "sg_",
        "sq0",
        "bearer",
        "basic",
    ];
    TOKEN_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

fn is_safe_typo_key_for_display(name: &str) -> bool {
    if name.is_empty() || name.len() > 24 || looks_like_secret_token(name) {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    // Only reveal short, separator-free identifier typos (e.g. `MY-VAR`, `APP.HOST`).
    // Never display anything containing spaces, colons, `=`, `/`, `@`, `+`, or mixed
    // upper+lower+digit high-entropy token shapes.
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return false;
    }
    let has_upper = name.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = name.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = name.chars().any(|c| c.is_ascii_digit());
    !(has_upper && has_lower && has_digit)
}

/// Produce a value-safe description of an invalid env var name without printing
/// credentials, URLs, or PEM/base64 material that may follow the offending character.
pub fn describe_invalid_env_var_name(name: &str) -> String {
    if name.is_empty() {
        return "<empty>".to_owned();
    }
    if name.chars().count() <= 32 {
        let shown = crate::show_hidden_characters(name);
        if !shown.marks.is_empty() {
            let cleaned = crate::remove_hidden_characters(name);
            let trimmed = crate::trim_ends(&cleaned);
            if is_valid_env_var_name(trimmed) && !looks_like_secret_token(trimmed) {
                return shown.text;
            }
        }
    }
    let mut bad_idx = None;
    let mut bad_char = None;
    for (idx, ch) in name.char_indices() {
        let valid = if idx == 0 {
            ch.is_ascii_alphabetic() || ch == '_'
        } else {
            ch.is_ascii_alphanumeric() || ch == '_'
        };
        if !valid {
            bad_idx = Some(idx);
            bad_char = Some(ch);
            break;
        }
    }
    let (Some(idx), Some(ch)) = (bad_idx, bad_char) else {
        return "<invalid>".to_owned();
    };
    let shown_char = crate::show_hidden_characters(&ch.to_string()).text;
    if is_safe_typo_key_for_display(name) {
        return format!("{name} (invalid character '{shown_char}')");
    }
    let valid_prefix = &name[..idx];
    let is_upper_snake_prefix = !valid_prefix.is_empty()
        && valid_prefix.len() <= 16
        && valid_prefix
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && valid_prefix.chars().any(|c| c.is_ascii_uppercase())
        && !looks_like_secret_token(valid_prefix);
    let safe_separator_prefix = matches!(ch, ':' | ' ' | '\t') && is_upper_snake_prefix;
    if safe_separator_prefix {
        format!("{valid_prefix}... (invalid character '{shown_char}')")
    } else {
        format!("<redacted> (invalid character '{shown_char}')")
    }
}

/// Output formats for resolved environment variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrintFormat {
    /// `export KEY="value"` — for `eval $(lpm env print --format=shell)`
    Shell,
    /// `KEY=value` — standard dotenv format
    Dotenv,
    /// `{"KEY": "value"}` — JSON object
    Json,
    /// `KEY=value` — Docker `--env-file` format (no quotes, no export)
    Docker,
    /// Shell script that masks secrets and appends values to `$GITHUB_ENV`.
    GithubActions,
}

impl PrintFormat {
    /// Parse a format string from CLI input.
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "shell" | "sh" => Some(Self::Shell),
            "dotenv" | "env" => Some(Self::Dotenv),
            "json" => Some(Self::Json),
            "docker" => Some(Self::Docker),
            "github-actions" | "github" | "gh" | "gha" => Some(Self::GithubActions),
            _ => None,
        }
    }

    /// List all supported format names (for help text).
    pub fn all_names() -> &'static str {
        "shell, dotenv, json, docker, github-actions"
    }
}

/// Format environment variables in the specified format.
///
/// Variables are sorted alphabetically for deterministic output.
/// Secret keys (from the `secrets` set) are masked in GitHub Actions format.
///
/// Keys that don't satisfy [`is_valid_env_var_name`] are dropped from
/// every format. An emitted `eval`-able shell line for a key like
/// `A; touch /tmp/pwn #` would otherwise execute arbitrary shell on
/// `eval $(lpm env print --format=shell)`; the equivalent dotenv /
/// Docker / GitHub Actions formats have analogous injection shapes.
pub fn format_env(
    vars: &std::collections::HashMap<String, String>,
    format: PrintFormat,
    secrets: &std::collections::HashSet<String>,
) -> String {
    match try_format_env(vars, format, secrets) {
        Ok(rendered) => rendered,
        Err(reason) => {
            tracing::warn!("{reason}");
            let mut sorted = sorted_valid_vars(vars);
            sorted.sort_unstable_by(|left, right| left.0.cmp(right.0));
            format_dotenv_lossy_fallback(&sorted)
        }
    }
}

/// Like [`format_env`], failing closed with an error naming the offending key
/// if `PrintFormat::Dotenv` cannot represent a value losslessly.
pub fn try_format_env(
    vars: &std::collections::HashMap<String, String>,
    format: PrintFormat,
    secrets: &std::collections::HashSet<String>,
) -> Result<String, String> {
    let mut sorted = sorted_valid_vars(vars);
    sorted.sort_unstable_by(|left, right| left.0.cmp(right.0));

    match format {
        PrintFormat::Shell => Ok(format_shell(&sorted)),
        PrintFormat::Dotenv => try_format_dotenv(&sorted),
        PrintFormat::Json => Ok(format_json(&sorted)),
        PrintFormat::Docker => Ok(format_docker(&sorted)),
        PrintFormat::GithubActions => Ok(format_github_actions(&sorted, secrets)),
    }
}

fn sorted_valid_vars(vars: &std::collections::HashMap<String, String>) -> Vec<(&str, &str)> {
    vars.iter()
        .filter(|(k, _)| {
            if is_valid_env_var_name(k) {
                true
            } else {
                let redacted = describe_invalid_env_var_name(k);
                tracing::warn!(
                    key = %redacted,
                    "lpm env print: skipping variable with invalid name (must match [A-Za-z_][A-Za-z0-9_]*)"
                );
                false
            }
        })
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect()
}

fn format_shell(vars: &[(&str, &str)]) -> String {
    let mut output = String::with_capacity(output_capacity(vars, 9));
    for (key, value) in vars {
        start_line(&mut output);
        output.push_str("export ");
        output.push_str(key);
        output.push('=');
        push_shell_quoted(&mut output, value);
    }
    output
}

fn try_format_dotenv(vars: &[(&str, &str)]) -> Result<String, String> {
    let mut entries = Vec::with_capacity(vars.len());
    let mut capacity = 0usize;
    for (index, &(key, value)) in vars.iter().enumerate() {
        let quotes = DotenvQuotes::try_of(value).ok_or_else(|| {
            format!(
                "cannot losslessly format environment variable `{key}` in dotenv syntax ({}; use JSON or shell output instead)",
                DotenvQuotes::unquotable_dotenv_reason(value),
            )
        })?;
        let escapes = match quotes {
            DotenvQuotes::Double => value
                .chars()
                .filter(|character| matches!(character, '"' | '\n' | '\r'))
                .count(),
            DotenvQuotes::None | DotenvQuotes::Single | DotenvQuotes::Backtick => 0,
        };
        capacity = capacity
            .saturating_add(usize::from(index > 0))
            .saturating_add(key.len())
            .saturating_add(1)
            .saturating_add(value.len())
            .saturating_add(escapes)
            .saturating_add(if quotes == DotenvQuotes::None { 0 } else { 2 });
        entries.push((key, value, quotes));
    }
    let mut output = String::with_capacity(capacity);
    for (key, value, quotes) in entries {
        start_line(&mut output);
        append_dotenv_entry_with_quotes(&mut output, key, value, quotes);
    }
    Ok(output)
}

fn format_dotenv_lossy_fallback(vars: &[(&str, &str)]) -> String {
    let mut output = String::with_capacity(output_capacity(vars, 4));
    for &(key, value) in vars {
        start_line(&mut output);
        let quotes = DotenvQuotes::try_of(value).unwrap_or(DotenvQuotes::Double);
        append_dotenv_entry_with_quotes(&mut output, key, value, quotes);
    }
    output
}

/// The quotes a value needs in a `.env` file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DotenvQuotes {
    None,
    /// Single-quoted literal value (supports multiline, preserves every byte literally).
    Single,
    /// Backtick-quoted literal value (supports multiline and single quotes, preserves every byte literally).
    Backtick,
    /// Double-quoted value with `\n`, `\r`, and `\"` escapes.
    Double,
}

impl DotenvQuotes {
    /// Whether putting `value` inside double quotes would corrupt it on re-parse
    /// because dotenv double-quoted parsing decodes `\n`, `\r`, and `\"` and
    /// treats a trailing `\` before `"` specially.
    pub fn has_double_quote_backslash_hazard(value: &str) -> bool {
        value.contains("\\n")
            || value.contains("\\r")
            || value.contains("\\\"")
            || value.ends_with('\\')
    }

    /// Choose a lossless dotenv quoting style for `value`, or `None` when no
    /// lossless dotenv quoting exists (e.g. a value combining `'`, `` ` ``, and
    /// a double-quote backslash hazard or `\r`).
    pub fn try_of(value: &str) -> Option<Self> {
        if !value.chars().any(|character| {
            character.is_whitespace() || matches!(character, '"' | '\'' | '`' | '#')
        }) {
            return Some(Self::None);
        }
        if Self::has_double_quote_backslash_hazard(value) {
            if !value.contains(['\'', '\r']) {
                return Some(Self::Single);
            }
            if !value.contains(['`', '\r']) {
                return Some(Self::Backtick);
            }
            return None;
        }
        if value.contains(['\\', '"']) && !value.contains(['\'', '\n', '\r']) {
            Some(Self::Single)
        } else {
            Some(Self::Double)
        }
    }

    /// Human-readable reason why [`Self::try_of`] returned `None` for `value`.
    pub fn unquotable_dotenv_reason(value: &str) -> &'static str {
        if value.contains('\r') {
            "value combines carriage returns with double-quote backslash sequences"
        } else {
            "value combines single quotes, backticks, and double-quote backslash sequences"
        }
    }

    pub fn of(value: &str) -> Self {
        Self::try_of(value).unwrap_or(Self::Double)
    }
}

pub(crate) fn append_dotenv_entry(output: &mut String, key: &str, value: &str) {
    let quotes = DotenvQuotes::of(value);
    append_dotenv_entry_with_quotes(output, key, value, quotes);
}

fn append_dotenv_entry_with_quotes(
    output: &mut String,
    key: &str,
    value: &str,
    quotes: DotenvQuotes,
) {
    output.push_str(key);
    output.push('=');
    match quotes {
        DotenvQuotes::None => output.push_str(value),
        DotenvQuotes::Single => {
            output.push('\'');
            output.push_str(value);
            output.push('\'');
        }
        DotenvQuotes::Backtick => {
            output.push('`');
            output.push_str(value);
            output.push('`');
        }
        DotenvQuotes::Double => {
            output.push('"');
            for character in value.chars() {
                match character {
                    '"' => output.push_str("\\\""),
                    '\n' => output.push_str("\\n"),
                    '\r' => output.push_str("\\r"),
                    other => output.push(other),
                }
            }
            output.push('"');
        }
    }
}

struct BorrowedSortedMap<'a>(&'a [(&'a str, &'a str)]);

impl serde::Serialize for BorrowedSortedMap<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (key, value) in self.0 {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

fn format_json(vars: &[(&str, &str)]) -> String {
    serde_json::to_string_pretty(&BorrowedSortedMap(vars)).unwrap_or_default()
}

fn format_docker(vars: &[(&str, &str)]) -> String {
    // M39: Docker --env-file format does NOT support escaped newlines
    // or multiline values. Refuse to emit values that contain `\n`/`\r`
    // so an attacker who controls a vault value cannot smuggle extra
    // KEY=value assignments into a downstream `docker run --env-file`.
    // Refusing (with an empty assignment) is safer than silent
    // truncation — the consuming pipeline sees the value go missing
    // and fails loudly rather than silently honouring injected vars.
    let mut output = String::with_capacity(output_capacity(vars, 4));
    for (key, value) in vars {
        start_line(&mut output);
        if value.contains('\n') || value.contains('\r') {
            let _ = write!(
                output,
                "# {key}: value contains newline — refused (would inject extra env-file lines)"
            );
        } else {
            output.push_str(key);
            output.push('=');
            output.push_str(value);
        }
    }
    output
}

fn format_github_actions(
    vars: &[(&str, &str)],
    secrets: &std::collections::HashSet<String>,
) -> String {
    let mut output = String::with_capacity(output_capacity(vars, 48));

    for (key, value) in vars {
        if secrets.contains(*key) {
            start_line(&mut output);
            output.push_str("printf '%s\\n' ");
            let escaped = value
                .replace('%', "%25")
                .replace('\r', "%0D")
                .replace('\n', "%0A");
            push_shell_quoted(&mut output, &format!("::add-mask::{escaped}"));
        }
    }

    for (key, value) in vars {
        start_line(&mut output);
        if value.contains('\n') || value.contains('\r') {
            // GHA multiline assignment shape:
            //   {KEY}<<__LPM_EOF__
            //   value-with-newlines
            //   __LPM_EOF__
            // The delimiter must not appear in the value; we use a
            // long random-ish constant rather than user input so a
            // crafted value can't terminate the heredoc early.
            const DELIM: &str = "__LPM_GHA_EOF__";
            if value.contains(DELIM) {
                let _ = write!(
                    output,
                    "# {key}: value contains internal delimiter — refused (would close the heredoc early)"
                );
            } else {
                output.push_str("{ printf '%s\\n' '");
                output.push_str(key);
                output.push_str("<<");
                output.push_str(DELIM);
                output.push_str("'; printf '%s\\n' ");
                push_shell_quoted(&mut output, value);
                output.push_str("; printf '%s\\n' '");
                output.push_str(DELIM);
                output.push_str("'; } >> \"$GITHUB_ENV\"");
            }
        } else {
            output.push_str("printf '%s\\n' '");
            output.push_str(key);
            output.push('=');
            push_single_quoted_contents(&mut output, value);
            output.push_str("' >> \"$GITHUB_ENV\"");
        }
    }

    output
}

/// Shell-quote a value: wrap in single quotes, escape existing single quotes.
#[cfg(test)]
fn shell_quote(value: &str) -> String {
    let mut output = String::with_capacity(value.len().saturating_add(2));
    push_shell_quoted(&mut output, value);
    output
}

fn push_shell_quoted(output: &mut String, value: &str) {
    if !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':' | '@'))
    {
        output.push_str(value);
        return;
    }
    output.push('\'');
    push_single_quoted_contents(output, value);
    output.push('\'');
}

fn push_single_quoted_contents(output: &mut String, value: &str) {
    let mut remainder = value;
    while let Some(index) = remainder.find('\'') {
        output.push_str(&remainder[..index]);
        output.push_str("'\\''");
        remainder = &remainder[index + 1..];
    }
    output.push_str(remainder);
}

fn start_line(output: &mut String) {
    if !output.is_empty() {
        output.push('\n');
    }
}

fn output_capacity(vars: &[(&str, &str)], overhead_per_entry: usize) -> usize {
    vars.iter().fold(0usize, |size, (key, value)| {
        size.saturating_add(key.len())
            .saturating_add(value.len())
            .saturating_add(overhead_per_entry)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    fn make_vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    /// M44: env var names that don't match POSIX shape are dropped
    /// from every emitted format. A pre-fix shell line for
    /// `A; touch /tmp/pwn #` would `eval` into command execution.
    #[test]
    fn shell_format_drops_keys_with_shell_metacharacters() {
        let vars = make_vars(&[
            ("VALID_KEY", "ok"),
            ("A; touch /tmp/pwn #", "evil"),
            ("X=$(id)", "evil"),
            ("WITH SPACE", "evil"),
        ]);
        let output = format_env(&vars, PrintFormat::Shell, &HashSet::new());
        assert!(
            output.contains("export VALID_KEY="),
            "valid key must survive: {output}"
        );
        for bad in ["A; touch /tmp/pwn #", "X=$(id)", "WITH SPACE"] {
            assert!(
                !output.contains(bad),
                "invalid key {bad:?} leaked into output: {output}"
            );
        }
    }

    #[test]
    fn dotenv_format_drops_keys_with_newlines_or_specials() {
        let vars = make_vars(&[("OK", "v"), ("BAD\nINJECT", "v"), ("1LEADING_DIGIT", "v")]);
        let output = format_env(&vars, PrintFormat::Dotenv, &HashSet::new());
        assert!(output.contains("OK=v"));
        assert!(!output.contains("BAD"));
        assert!(!output.contains("1LEADING_DIGIT"));
    }

    #[test]
    fn json_format_drops_invalid_keys() {
        let vars = make_vars(&[("OK", "v"), ("BAD KEY", "v")]);
        let output = format_env(&vars, PrintFormat::Json, &HashSet::new());
        assert!(output.contains("\"OK\""));
        assert!(!output.contains("BAD KEY"));
    }

    #[test]
    fn is_valid_env_var_name_canonical_shapes() {
        assert!(is_valid_env_var_name("FOO"));
        assert!(is_valid_env_var_name("foo"));
        assert!(is_valid_env_var_name("_hidden"));
        assert!(is_valid_env_var_name("API_KEY_2024"));
        assert!(!is_valid_env_var_name(""));
        assert!(!is_valid_env_var_name("1leading"));
        assert!(!is_valid_env_var_name("with-dash"));
        assert!(!is_valid_env_var_name("with space"));
        assert!(!is_valid_env_var_name("A;evil"));
        assert!(!is_valid_env_var_name("A\nB"));
    }

    #[test]
    fn parse_format_names() {
        assert_eq!(PrintFormat::parse("shell"), Some(PrintFormat::Shell));
        assert_eq!(PrintFormat::parse("sh"), Some(PrintFormat::Shell));
        assert_eq!(PrintFormat::parse("dotenv"), Some(PrintFormat::Dotenv));
        assert_eq!(PrintFormat::parse("env"), Some(PrintFormat::Dotenv));
        assert_eq!(PrintFormat::parse("json"), Some(PrintFormat::Json));
        assert_eq!(PrintFormat::parse("JSON"), Some(PrintFormat::Json));
        assert_eq!(PrintFormat::parse("docker"), Some(PrintFormat::Docker));
        assert_eq!(
            PrintFormat::parse("github-actions"),
            Some(PrintFormat::GithubActions)
        );
        assert_eq!(PrintFormat::parse("gha"), Some(PrintFormat::GithubActions));
        assert_eq!(PrintFormat::parse("gh"), Some(PrintFormat::GithubActions));
        assert_eq!(PrintFormat::parse("unknown"), None);
    }

    #[test]
    fn shell_format() {
        let vars = make_vars(&[("DB", "postgres://localhost"), ("PORT", "3000")]);
        let output = format_env(&vars, PrintFormat::Shell, &HashSet::new());
        assert!(output.contains("export DB="));
        assert!(output.contains("export PORT=3000"));
    }

    #[test]
    fn shell_quotes_values_with_spaces() {
        let vars = make_vars(&[("MSG", "hello world")]);
        let output = format_env(&vars, PrintFormat::Shell, &HashSet::new());
        assert!(output.contains("export MSG='hello world'"));
    }

    #[test]
    fn shell_quotes_empty_value() {
        let vars = make_vars(&[("EMPTY", "")]);
        let output = format_env(&vars, PrintFormat::Shell, &HashSet::new());
        assert!(output.contains("export EMPTY=''"));
    }

    #[test]
    fn dotenv_format() {
        let vars = make_vars(&[("KEY", "value"), ("SPACED", "hello world")]);
        let output = format_env(&vars, PrintFormat::Dotenv, &HashSet::new());
        assert!(output.contains("KEY=value"));
        assert!(output.contains("SPACED=\"hello world\""));
    }

    #[test]
    fn dotenv_writes_what_tools_cannot_unescape_between_single_quotes() {
        for (value, line) in [
            (r#"say "hello""#, r#"VAL='say "hello"'"#),
            (r"p\ss#word", r"VAL='p\ss#word'"),
            (r#"it's "fine""#, r#"VAL="it's \"fine\"""#),
            ("a \\ b\nc", r#"VAL="a \ b\nc""#),
            ("two words", r#"VAL="two words""#),
        ] {
            let output = format_env(
                &make_vars(&[("VAL", value)]),
                PrintFormat::Dotenv,
                &HashSet::new(),
            );
            assert_eq!(output.trim_end(), line, "{value}");
        }
    }

    #[test]
    fn dotenv_escapes_control_whitespace_without_splitting_assignments() {
        let vars = make_vars(&[("VAL", "\tleft\rright\nend\t")]);
        let output = format_env(&vars, PrintFormat::Dotenv, &HashSet::new());

        assert_eq!(output, "VAL=\"\tleft\\rright\\nend\t\"");
        assert_eq!(output.lines().count(), 1);
    }

    #[test]
    fn invalid_env_var_name_description_redacts_password_tokens_and_pem_material() {
        let colon_line = "DATABASE_URL: postgres://admin:SECRET_MARKER_42@db.example/app?sslmode";
        let described = describe_invalid_env_var_name(colon_line);
        assert!(described.contains("DATABASE_URL"), "{described}");
        assert!(described.contains("':'"), "{described}");
        assert!(!described.contains("SECRET_MARKER_42"), "{described}");
        assert!(!described.contains("db.example"), "{described}");

        let token_line = "sk_live_51Habcdef1234567890-extra";
        let token_described = describe_invalid_env_var_name(token_line);
        assert!(
            token_described.starts_with("<redacted>"),
            "token-like key must be fully redacted: {token_described}"
        );
        assert!(!token_described.contains("sk_live"), "{token_described}");
        assert!(!token_described.contains("51Habc"), "{token_described}");

        for secret_with_sep in [
            "sk_live_51Habc: secret_value",
            "ghp_1234567890: token_value",
            "ghp_1234567890 token_value",
            "AKIA1234567890: aws_key",
            "sk_live_abc-def",
        ] {
            let redacted = describe_invalid_env_var_name(secret_with_sep);
            assert!(
                redacted.starts_with("<redacted>"),
                "token-like prefix must be redacted regardless of separator ({secret_with_sep}): {redacted}"
            );
        }

        let typo_described = describe_invalid_env_var_name("MY-VAR");
        assert!(
            typo_described.contains("MY-VAR") && typo_described.contains("'-'"),
            "safe non-secret typo key should remain helpful: {typo_described}"
        );

        let pem_line = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC+/secretkey";
        let pem_described = describe_invalid_env_var_name(pem_line);
        assert!(
            pem_described.starts_with("<redacted>"),
            "base64/PEM line must be fully redacted: {pem_described}"
        );
        assert!(!pem_described.contains("MIIEvgIB"), "{pem_described}");
        assert!(!pem_described.contains("secretkey"), "{pem_described}");
    }

    #[test]
    fn try_format_env_dotenv_selects_lossless_quotes_and_rejects_unquotable_values() {
        let json_val = "{\n  \"msg\": \"line1\\nline2\"\n}";
        let win_quote = r"C:\Users\O'Brien\new\repo";
        let trailing_bs = r"it's\";
        let vars = make_vars(&[
            ("JSON_DOC", json_val),
            ("WIN_PATH", win_quote),
            ("TRAILING", trailing_bs),
        ]);
        let rendered = try_format_env(&vars, PrintFormat::Dotenv, &HashSet::new())
            .expect("all three values have lossless dotenv quoting");
        assert!(
            rendered.contains(&format!("JSON_DOC='{json_val}'")),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("WIN_PATH=`{win_quote}`")),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("TRAILING=`{trailing_bs}`")),
            "{rendered}"
        );

        let impossible = make_vars(&[("IMPOSSIBLE_KEY", "it's `quoted` and \\n literal")]);
        let err = try_format_env(&impossible, PrintFormat::Dotenv, &HashSet::new())
            .expect_err("unquotable value must fail closed");
        assert!(err.contains("IMPOSSIBLE_KEY"), "{err}");
        assert!(!err.contains("quoted"), "error must not print value: {err}");
        let cr_unquotable = make_vars(&[("CR_HAZARD", "line1\\nline2\rcarriage")]);
        let cr_err = try_format_env(&cr_unquotable, PrintFormat::Dotenv, &HashSet::new())
            .expect_err("CR + backslash hazard must fail closed");
        assert!(cr_err.contains("CR_HAZARD"), "{cr_err}");
        assert!(cr_err.contains("carriage returns"), "{cr_err}");
        assert!(
            !cr_err.contains("--format"),
            "dotenv format error must not reference nonexistent --format flag on export: {cr_err}"
        );
    }

    #[test]
    fn json_format() {
        let vars = make_vars(&[("A", "1"), ("B", "2")]);
        let output = format_env(&vars, PrintFormat::Json, &HashSet::new());
        let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed["A"], "1");
        assert_eq!(parsed["B"], "2");
    }

    #[test]
    fn docker_format() {
        let vars = make_vars(&[("PORT", "3000"), ("HOST", "0.0.0.0")]);
        let output = format_env(&vars, PrintFormat::Docker, &HashSet::new());
        assert!(output.contains("PORT=3000"));
        assert!(output.contains("HOST=0.0.0.0"));
        assert!(!output.contains("export"));
        assert!(!output.contains('"'));
    }

    #[test]
    fn github_actions_masks_secrets() {
        let vars = make_vars(&[("PUBLIC", "hello"), ("SECRET_KEY", "sk_test_abc123")]);
        let secrets: HashSet<String> = ["SECRET_KEY".to_string()].into();
        let output = format_env(&vars, PrintFormat::GithubActions, &secrets);
        assert!(output.contains("::add-mask::sk_test_abc123"));
        assert!(output.contains("printf '%s\\n' 'SECRET_KEY=sk_test_abc123' >> \"$GITHUB_ENV\""));
        assert!(output.contains("printf '%s\\n' 'PUBLIC=hello' >> \"$GITHUB_ENV\""));
        // PUBLIC should NOT be masked
        assert!(!output.contains("::add-mask::hello"));
    }

    #[test]
    fn github_actions_quotes_shell_sensitive_values() {
        let vars = make_vars(&[("EVIL", "$(whoami) > /tmp/pwned")]);
        let output = format_env(&vars, PrintFormat::GithubActions, &HashSet::new());

        assert!(
            output.contains("printf '%s\\n' 'EVIL=$(whoami) > /tmp/pwned' >> \"$GITHUB_ENV\""),
            "github-actions output must shell-quote env assignments: {output}"
        );
    }

    #[test]
    fn sorted_output() {
        let vars = make_vars(&[("ZEBRA", "z"), ("ALPHA", "a"), ("MIDDLE", "m")]);
        let output = format_env(&vars, PrintFormat::Shell, &HashSet::new());
        let alpha_pos = output.find("ALPHA").unwrap();
        let middle_pos = output.find("MIDDLE").unwrap();
        let zebra_pos = output.find("ZEBRA").unwrap();
        assert!(alpha_pos < middle_pos);
        assert!(middle_pos < zebra_pos);
    }

    #[test]
    fn shell_quote_special_chars() {
        assert_eq!(shell_quote("simple"), "simple");
        assert_eq!(shell_quote("has space"), "'has space'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("a/b:c@d"), "a/b:c@d");
    }

    /// M39: a vault value containing `\n` must not split into
    /// multiple dotenv assignments. Quoting + escape keeps it on
    /// one physical line.
    #[test]
    fn dotenv_escapes_newline_in_value() {
        let vars = make_vars(&[("KEY", "line1\nEVIL=injected")]);
        let output = format_env(&vars, PrintFormat::Dotenv, &HashSet::new());
        assert!(
            output.contains("KEY=\"line1\\nEVIL=injected\""),
            "newline must be escaped, got: {output}",
        );
        // And there must be exactly one assignment line — no
        // physical newline in the body.
        assert_eq!(output.lines().count(), 1);
    }

    /// Docker env-file format does NOT support escaped newlines.
    /// Refuse-with-comment is safer than letting the attacker
    /// inject extra env-file lines.
    #[test]
    fn docker_refuses_newline_value() {
        let vars = make_vars(&[("KEY", "line1\nEVIL=injected")]);
        let output = format_env(&vars, PrintFormat::Docker, &HashSet::new());
        assert!(output.contains("# KEY: value contains newline"));
        assert!(
            !output.contains("EVIL="),
            "must not emit the injected assignment, got: {output}",
        );
    }

    #[test]
    fn github_actions_uses_heredoc_for_multiline_value() {
        let vars = make_vars(&[("KEY", "line1\nline2")]);
        let output = format_env(&vars, PrintFormat::GithubActions, &HashSet::new());
        assert!(
            output.contains("KEY<<__LPM_GHA_EOF__") && output.contains("__LPM_GHA_EOF__"),
            "expected heredoc form, got: {output}",
        );
    }

    #[test]
    fn dotenv_format_keeps_literal_tabs_and_backslashes_for_dotenv_parity() {
        let vars = make_vars(&[("TAB", "a\tb"), ("BACKSLASH", "line1\nC:\\tools\\app")]);
        let output = format_env(&vars, PrintFormat::Dotenv, &HashSet::new());
        assert!(
            output.contains("TAB=\"a\tb\""),
            "literal tab must not be escaped as \\t, got: {output}"
        );
        assert!(
            output.contains("BACKSLASH=\"line1\\nC:\\tools\\app\""),
            "backslash must not be doubled inside double quotes, got: {output}"
        );
    }

    #[test]
    fn github_actions_escapes_multiline_secret_mask() {
        let vars = make_vars(&[("SECRET", "line1\nline2")]);
        let mut secrets = HashSet::new();
        secrets.insert("SECRET".to_string());
        let output = format_env(&vars, PrintFormat::GithubActions, &secrets);
        assert!(
            output.contains("::add-mask::line1%0Aline2"),
            "expected escaped mask for multiline secret, got: {output}",
        );
    }
}
