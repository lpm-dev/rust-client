//! Tiered `${ENV_VAR}` trust and approval for `components.json > registries`.
//!
//! Approvals live outside the project repository under `$LPM_HOME`
//! (`trusted-registry-env.json`, mode `0o600` on Unix) or are passed
//! explicitly via `--allow-registry-env <HOST[:PORT]:ENV_VAR>`. Approval is
//! never read from committed or project-local files, and `LPM_*` variables are
//! refused for non-`lpm.dev` origins.

use super::fetch::UrlOrigin;
use super::schema::validate_env_var_name;
use lpm_common::LpmError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const TRUST_FILE_NAME: &str = "trusted-registry-env.json";
const TRUST_SCHEMA_VERSION: u32 = 1;

/// Parsed `--allow-registry-env <HOST[:PORT]:ENV_VAR>` grant.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AllowRegistryEnv {
    pub host: String,
    pub port: Option<u16>,
    pub env_var: String,
}

impl AllowRegistryEnv {
    pub fn parse(raw: &str) -> Result<Self, LpmError> {
        let Some((raw_authority, raw_var)) = raw.rsplit_once(':') else {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::InvalidValue,
                message: format!(
                    "invalid --allow-registry-env value '{}'; expected <host[:port]>:<ENV_VAR> (for example, ui.acme.com:ACME_TOKEN)",
                    lpm_common::sanitize_terminal_inline(raw)
                ),
            });
        };
        let env_var = raw_var.trim();
        validate_env_var_name(env_var).map_err(|reason| LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message: format!("invalid --allow-registry-env variable name: {reason}"),
        })?;

        let authority = raw_authority.trim();
        let (raw_host, port) = parse_authority_host_port(authority, raw)?;
        let host = normalize_host(raw_host);
        if host.is_empty()
            || host.contains('/')
            || host.contains(' ')
            || host.contains('\t')
            || host.contains('@')
            || host.contains('?')
            || host.contains('#')
            || (!raw_authority.starts_with('[') && host.contains(':'))
        {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::InvalidValue,
                message: format!(
                    "invalid host in --allow-registry-env '{}'; pass <host[:port]>:<ENV_VAR> without scheme or path",
                    lpm_common::sanitize_terminal_inline(raw)
                ),
            });
        }
        Ok(Self {
            host,
            port,
            env_var: env_var.to_string(),
        })
    }

    pub fn matches_origin(&self, origin: &UrlOrigin) -> bool {
        if origin.host != self.host {
            return false;
        }
        match self.port {
            Some(port) => origin.port == port,
            None => origin.scheme == "https" && origin.port == 443,
        }
    }
}

fn parse_authority_host_port<'a>(
    authority: &'a str,
    full_raw: &str,
) -> Result<(&'a str, Option<u16>), LpmError> {
    if authority.contains("://") {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message: format!(
                "invalid host in --allow-registry-env '{}'; omit the URL scheme and pass <host[:port]>:<ENV_VAR>",
                lpm_common::sanitize_terminal_inline(full_raw)
            ),
        });
    }
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6_host, rest)) = after_bracket.split_once(']') else {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::InvalidValue,
                message: format!(
                    "invalid IPv6 host in --allow-registry-env '{}'",
                    lpm_common::sanitize_terminal_inline(full_raw)
                ),
            });
        };
        if rest.is_empty() {
            return Ok((ipv6_host, None));
        }
        let Some(port_str) = rest.strip_prefix(':') else {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::InvalidValue,
                message: format!(
                    "invalid host/port in --allow-registry-env '{}'",
                    lpm_common::sanitize_terminal_inline(full_raw)
                ),
            });
        };
        let port = port_str.parse::<u16>().map_err(|_| LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message: format!(
                "invalid port in --allow-registry-env '{}'",
                lpm_common::sanitize_terminal_inline(full_raw)
            ),
        })?;
        return Ok((ipv6_host, Some(port)));
    }

    if let Some((host_part, port_str)) = authority.split_once(':') {
        if port_str.contains(':') {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::InvalidValue,
                message: format!(
                    "invalid host/port in --allow-registry-env '{}'; wrap IPv6 addresses in brackets like [::1]:3000:TOKEN",
                    lpm_common::sanitize_terminal_inline(full_raw)
                ),
            });
        }
        let port = port_str.parse::<u16>().map_err(|_| LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message: format!(
                "invalid port in --allow-registry-env '{}'",
                lpm_common::sanitize_terminal_inline(full_raw)
            ),
        })?;
        return Ok((host_part, Some(port)));
    }

    Ok((authority, None))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrustedRegistryEnvStore {
    schema_version: u32,
    /// Global origin-scoped approvals (`origin_key -> {ENV_VAR}`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    approved: BTreeMap<String, BTreeSet<String>>,
    /// Per-project origin-scoped approvals (`canonical_project_dir -> origin_key -> {ENV_VAR}`),
    /// persisted in `$LPM_HOME` outside any checked-out repository.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    projects: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
}

impl TrustedRegistryEnvStore {
    fn normalized(mut self) -> Self {
        let normalize_map = |map: BTreeMap<String, BTreeSet<String>>| {
            let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for (raw_key, vars) in map {
                if let Some(norm_key) = normalize_store_origin_key(&raw_key) {
                    out.entry(norm_key).or_default().extend(vars);
                }
            }
            out
        };
        self.approved = normalize_map(self.approved);
        for project_map in self.projects.values_mut() {
            let taken = std::mem::take(project_map);
            *project_map = normalize_map(taken);
        }
        self
    }
}

fn normalize_store_origin_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") {
        let parsed = reqwest::Url::parse(trimmed).ok()?;
        return UrlOrigin::from_url(&parsed).map(|origin| origin.trust_key());
    }
    let host = normalize_host(trimmed);
    if host.is_empty() {
        return None;
    }
    Some(format!("https://{host}:443"))
}

/// Manages `${ENV_VAR}` approval and redaction-safe interpolation for one `lpm add` run.
pub struct RegistryEnvTrust {
    canonical_project_key: String,
    trust_store_path: Option<PathBuf>,
    cli_grants: Vec<AllowRegistryEnv>,
    allowed_lpm_origins: BTreeSet<UrlOrigin>,
    store: TrustedRegistryEnvStore,
    session_approved: BTreeSet<(String, String)>,
    resolved_secrets: Vec<(String, String)>,
    yes: bool,
    json_output: bool,
    is_tty: bool,
    dry_run: bool,
}

impl RegistryEnvTrust {
    pub fn load(
        project_dir: &Path,
        cli_allows: &[AllowRegistryEnv],
        allowed_lpm_origins: BTreeSet<UrlOrigin>,
        yes: bool,
        json_output: bool,
        is_tty: bool,
        dry_run: bool,
    ) -> Result<Self, LpmError> {
        let canonical_project = project_dir
            .canonicalize()
            .unwrap_or_else(|_| project_dir.to_path_buf());
        let canonical_project_key = canonical_project.to_string_lossy().to_string();
        let trust_store_path = global_trust_path();
        let store = match &trust_store_path {
            Some(path) => load_trust_store(path)?,
            None => TrustedRegistryEnvStore {
                schema_version: TRUST_SCHEMA_VERSION,
                approved: BTreeMap::new(),
                projects: BTreeMap::new(),
            },
        };

        Ok(Self {
            canonical_project_key,
            trust_store_path,
            cli_grants: cli_allows.to_vec(),
            allowed_lpm_origins,
            store,
            session_approved: BTreeSet::new(),
            resolved_secrets: Vec::new(),
            yes,
            json_output,
            is_tty,
            dry_run,
        })
    }

    /// Interpolates `${ENV_VAR}` templates in `template` for a registry request
    /// targeting `origin`, enforcing `LPM_*` origin restrictions and tiered user
    /// approval before reading any environment variable value.
    pub fn interpolate(
        &mut self,
        namespace: &str,
        origin: &UrlOrigin,
        location: &str,
        template: &str,
    ) -> Result<String, LpmError> {
        let segments = parse_env_template(template)?;
        if segments
            .iter()
            .all(|seg| matches!(seg, TemplateSegment::Literal(_)))
        {
            return Ok(template.to_string());
        }

        let mut rendered = String::with_capacity(template.len());
        for segment in segments {
            match segment {
                TemplateSegment::Literal(lit) => rendered.push_str(lit),
                TemplateSegment::EnvVar(var_name) => {
                    let value = self.resolve_env_var(namespace, origin, location, var_name)?;
                    rendered.push_str(&value);
                }
            }
        }
        Ok(rendered)
    }

    /// Minimum byte length for an interpolated environment value to be treated
    /// as a high-entropy secret during substring scrubbing and echo rejection
    /// (preventing short non-secret template params like `REG_VER=1` or
    /// `REG_ENV=ui` from mangling URLs, loopback hosts, or error messages).
    pub const MIN_SECRET_SCRUB_LEN: usize = 6;

    /// Returns interpolated env values long enough to be treated as secrets for
    /// substring scrubbing and echo rejection without corrupting short literals.
    pub fn resolved_secrets_for_scrubbing(&self) -> Vec<String> {
        self.resolved_secrets
            .iter()
            .filter(|(_, v)| v.len() >= Self::MIN_SECRET_SCRUB_LEN)
            .map(|(_, v)| v.clone())
            .collect()
    }

    /// Returns `(env_var_name, value)` pairs long enough to be treated as
    /// secrets for echo rejection, enabling diagnostics that name the variable
    /// without ever printing its value.
    pub fn resolved_secret_entries_for_scrubbing(&self) -> Vec<(String, String)> {
        self.resolved_secrets
            .iter()
            .filter(|(_, v)| v.len() >= Self::MIN_SECRET_SCRUB_LEN)
            .cloned()
            .collect()
    }

    fn resolve_env_var(
        &mut self,
        namespace: &str,
        origin: &UrlOrigin,
        location: &str,
        var_name: &str,
    ) -> Result<String, LpmError> {
        if is_lpm_reserved_env_var(var_name) && !self.is_trusted_lpm_origin(origin) {
            return Err(LpmError::SourcePackage(format!(
                "refusing to send LPM credential '{var_name}' to non-lpm.dev host '{}'",
                lpm_common::sanitize_terminal_inline(&origin.display())
            )));
        }

        // Enforce approval BEFORE reading `std::env::var` so unapproved
        // requests cannot probe whether sensitive environment variables are set.
        if !self.is_approved(origin, var_name) {
            let safe_location = lpm_common::sanitize_terminal_inline(location);
            let origin_display = origin.display();
            let safe_origin = lpm_common::sanitize_terminal_inline(&origin_display);
            let grant_hint = origin.allow_flag_authority();

            if !self.is_tty || self.yes || self.json_output {
                return Err(LpmError::SourcePackage(format!(
                    "components.json wants to send environment variable '{var_name}' to '{safe_origin}' (in {safe_location}), which is not approved; pass `--allow-registry-env {grant_hint}:{var_name}` or approve interactively"
                )));
            }

            let prompt = format!(
                "components.json wants to send environment variable {var_name} to {safe_origin} (in {safe_location}). Allow for this project?"
            );
            let allowed = cliclack::confirm(prompt)
                .initial_value(false)
                .interact()
                .map_err(crate::prompt::prompt_err)?;
            if !allowed {
                return Err(LpmError::SourcePackage(format!(
                    "denied sending environment variable '{var_name}' to '{safe_origin}'"
                )));
            }

            let origin_key = origin.trust_key();
            self.session_approved
                .insert((origin_key.clone(), var_name.to_string()));
            if !self.dry_run
                && let Some(store_path) = self.trust_store_path.clone()
            {
                self.store
                    .projects
                    .entry(self.canonical_project_key.clone())
                    .or_default()
                    .entry(origin_key.clone())
                    .or_default()
                    .insert(var_name.to_string());
                save_project_grant(
                    &store_path,
                    &self.canonical_project_key,
                    &origin_key,
                    var_name,
                )?;
            }
        }

        let value = std::env::var(var_name).ok().filter(|v| !v.is_empty());
        let Some(value) = value else {
            return Err(LpmError::SourcePackage(format!(
                "shadcn registry '{}' requires environment variable '{var_name}'",
                lpm_common::sanitize_terminal_inline(namespace)
            )));
        };
        if !self
            .resolved_secrets
            .iter()
            .any(|(name, v)| name == var_name && v == &value)
        {
            self.resolved_secrets
                .push((var_name.to_string(), value.clone()));
        }
        Ok(value)
    }

    fn is_approved(&self, origin: &UrlOrigin, var_name: &str) -> bool {
        if self
            .cli_grants
            .iter()
            .any(|grant| grant.env_var == var_name && grant.matches_origin(origin))
        {
            return true;
        }
        let origin_key = origin.trust_key();
        if self
            .session_approved
            .contains(&(origin_key.clone(), var_name.to_string()))
        {
            return true;
        }
        if self
            .store
            .projects
            .get(&self.canonical_project_key)
            .and_then(|origins| origins.get(&origin_key))
            .is_some_and(|vars| vars.contains(var_name))
        {
            return true;
        }
        self.store
            .approved
            .get(&origin_key)
            .is_some_and(|vars| vars.contains(var_name))
    }

    fn is_trusted_lpm_origin(&self, origin: &UrlOrigin) -> bool {
        (origin.scheme == "https"
            && origin.port == 443
            && (origin.host == "lpm.dev" || origin.host.ends_with(".lpm.dev")))
            || self.allowed_lpm_origins.contains(origin)
    }
}

pub fn normalize_host(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn is_lpm_reserved_env_var(var_name: &str) -> bool {
    var_name.to_ascii_uppercase().starts_with("LPM_")
}

/// Extracts origins configured as custom LPM registries (e.g. `LPM_REGISTRY_URL`).
pub fn configured_lpm_origins(client_base_url: &str) -> BTreeSet<UrlOrigin> {
    let mut origins = BTreeSet::new();
    origins.insert(UrlOrigin {
        scheme: "https".to_string(),
        host: "lpm.dev".to_string(),
        port: 443,
    });
    if let Ok(parsed) = reqwest::Url::parse(client_base_url)
        && let Some(origin) = UrlOrigin::from_url(&parsed)
    {
        origins.insert(origin);
    }
    origins
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum TemplateSegment<'a> {
    Literal(&'a str),
    EnvVar(&'a str),
}

pub(super) fn parse_env_template(input: &str) -> Result<Vec<TemplateSegment<'_>>, LpmError> {
    let mut segments = Vec::new();
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        if start > 0 {
            segments.push(TemplateSegment::Literal(&rest[..start]));
        }
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            return Err(LpmError::SourcePackage(
                "unclosed '${...}' environment variable placeholder in components.json registry config"
                    .to_string(),
            ));
        };
        let var_name = &after[..end];
        validate_env_var_name(var_name).map_err(|reason| {
            LpmError::SourcePackage(format!(
                "invalid environment variable placeholder in components.json registry config: {reason}"
            ))
        })?;
        segments.push(TemplateSegment::EnvVar(var_name));
        rest = &after[end + 1..];
    }
    if !rest.is_empty() {
        segments.push(TemplateSegment::Literal(rest));
    }
    Ok(segments)
}

/// Returns the first env var name whose resolved secret value is echoed
/// inside `text` (including raw, dot-collapsed, or percent-encoded forms).
pub fn find_echoed_secret_var<'a>(text: &str, entries: &'a [(String, String)]) -> Option<&'a str> {
    for (var_name, value) in entries {
        if scrub_secrets(text, std::slice::from_ref(value)) != text {
            return Some(var_name.as_str());
        }
    }
    None
}

/// Scrubs `secrets` from message-bearing `LpmError` variants without
/// re-wrapping or duplicating their display prefixes or altering control-flow
/// variants like `LpmError::Cancelled`.
pub fn scrub_lpm_error(err: LpmError, secrets: &[String]) -> LpmError {
    if secrets.is_empty() {
        return err;
    }
    match err {
        LpmError::SourcePackage(msg) => LpmError::SourcePackage(scrub_secrets(&msg, secrets)),
        LpmError::Network(msg) => LpmError::Network(scrub_secrets(&msg, secrets)),
        LpmError::ProjectFile(msg) => LpmError::ProjectFile(scrub_secrets(&msg, secrets)),
        LpmError::Usage { kind, message } => LpmError::Usage {
            kind,
            message: scrub_secrets(&message, secrets),
        },
        other => other,
    }
}

/// Scrubs any resolved secret strings (raw, slash-normalized, and arbitrarily
/// percent-encoded forms regardless of hex case, longest-first) from `text`.
pub fn scrub_secrets(text: &str, secrets: &[String]) -> String {
    let mut candidates: Vec<String> = Vec::with_capacity(secrets.len() * 3);
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        let min_collapsed_len = secret.len().min(4);
        candidates.push(secret.clone());
        // Collapse lexical `/` dot-segments directly on raw bytes (without
        // `Url::parse` splitting on `?`/`#`, mutating `\`, or pre-encoding UTF-8)
        // so `replace_percent_encoded_occurrences` matches any hex case and encoding.
        if let Some(collapsed) = collapse_slash_dot_segments(secret)
            && collapsed != *secret
            && collapsed.len() >= min_collapsed_len
        {
            candidates.push(collapsed);
        }
        // WHATWG URL parsing converts `\` in HTTP(S) paths to `/`.
        if secret.contains('\\') {
            let slashed = secret.replace('\\', "/");
            if let Some(collapsed) = collapse_slash_dot_segments(&slashed)
                && collapsed != slashed
                && collapsed.len() >= min_collapsed_len
            {
                candidates.push(collapsed);
            }
            candidates.push(slashed);
        }
    }
    candidates.sort_by_key(|s| std::cmp::Reverse(s.len()));
    candidates.dedup();

    let mut out = text.to_string();
    for needle in &candidates {
        if needle.is_empty() {
            continue;
        }
        if out.contains(needle.as_str()) {
            out = out.replace(needle.as_str(), "[REDACTED]");
        }
        out = replace_percent_encoded_occurrences(&out, needle.as_bytes(), "[REDACTED]");
    }
    out
}

/// Lexically resolves `.` and `..` path segments inside a `/`-delimited string
/// without touching `?`, `#`, `\`, `%`, or UTF-8 bytes. Returns `None` when
/// there are no `.` or `..` segments.
fn collapse_slash_dot_segments(input: &str) -> Option<String> {
    if !input.contains('/') {
        return None;
    }
    let segments: Vec<&str> = input.split('/').collect();
    if !segments.iter().any(|s| *s == "." || *s == "..") {
        return None;
    }
    let mut stack: Vec<&str> = Vec::with_capacity(segments.len());
    for seg in segments {
        match seg {
            "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    let collapsed = stack.join("/");
    (!collapsed.is_empty()).then_some(collapsed)
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Replaces every occurrence of `needle` inside `haystack` where bytes of
/// `haystack` may be arbitrarily percent-encoded (`%XX`, case-insensitive).
fn replace_percent_encoded_occurrences(haystack: &str, needle: &[u8], replacement: &str) -> String {
    if needle.is_empty() || !haystack.as_bytes().contains(&b'%') {
        return haystack.to_string();
    }
    let raw = haystack.as_bytes();
    let mut decoded: Vec<u8> = Vec::with_capacity(raw.len());
    let mut orig_start: Vec<usize> = Vec::with_capacity(raw.len());
    let mut orig_end: Vec<usize> = Vec::with_capacity(raw.len());

    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && i + 2 < raw.len()
            && let (Some(hi), Some(lo)) =
                (decode_hex_nibble(raw[i + 1]), decode_hex_nibble(raw[i + 2]))
        {
            decoded.push((hi << 4) | lo);
            orig_start.push(i);
            orig_end.push(i + 3);
            i += 3;
        } else {
            decoded.push(raw[i]);
            orig_start.push(i);
            orig_end.push(i + 1);
            i += 1;
        }
    }

    if decoded.len() < needle.len() {
        return haystack.to_string();
    }

    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut pos = 0;
    while pos + needle.len() <= decoded.len() {
        if &decoded[pos..pos + needle.len()] == needle {
            let start = orig_start[pos];
            let end = orig_end[pos + needle.len() - 1];
            // Only replace on UTF-8 char boundaries in the original haystack.
            if haystack.is_char_boundary(start) && haystack.is_char_boundary(end) {
                spans.push((start, end));
                pos += needle.len();
                continue;
            }
        }
        pos += 1;
    }

    if spans.is_empty() {
        return haystack.to_string();
    }

    let mut out = String::with_capacity(haystack.len());
    let mut copied = 0;
    for (start, end) in spans {
        if start < copied {
            continue;
        }
        out.push_str(&haystack[copied..start]);
        out.push_str(replacement);
        copied = end;
    }
    out.push_str(&haystack[copied..]);
    out
}

pub fn global_trust_path() -> Option<PathBuf> {
    lpm_common::LpmRoot::from_env()
        .ok()
        .map(|root| root.root().join(TRUST_FILE_NAME))
}

fn validate_trust_parent_dir(path: &Path, create_if_missing: bool) -> Result<(), LpmError> {
    let Some(parent) = path.parent() else {
        return Err(LpmError::ProjectFile(format!(
            "trusted registry env store path '{}' has no parent directory",
            path.display()
        )));
    };
    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if lpm_common::is_symlink_or_junction(&meta) || !meta.is_dir() {
                return Err(LpmError::ProjectFile(format!(
                    "refusing trusted registry env store: '{}' is a symlink or not a directory",
                    parent.display()
                )));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if create_if_missing {
                std::fs::create_dir_all(parent).map_err(LpmError::Io)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    let _ =
                        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
                }
            }
        }
        Err(error) => return Err(LpmError::Io(error)),
    }
    Ok(())
}

fn load_trust_store(path: &Path) -> Result<TrustedRegistryEnvStore, LpmError> {
    validate_trust_parent_dir(path, false)?;
    #[cfg(unix)]
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if lpm_common::is_symlink_or_junction(&meta) || !meta.is_file() {
            return Err(LpmError::ProjectFile(format!(
                "refusing trusted registry env store '{}': path is not a regular file",
                path.display()
            )));
        }
        if !lpm_common::permissions_are_owner_only(&meta.permissions()) {
            return Err(LpmError::ProjectFile(format!(
                "refusing trusted registry env store '{}' with overly permissive file mode; restrict it to owner-only (chmod 600)",
                path.display()
            )));
        }
    }
    let raw = match lpm_common::read_text_file_capped_nofollow(
        path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(raw) => raw,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => {
            return Ok(TrustedRegistryEnvStore {
                schema_version: TRUST_SCHEMA_VERSION,
                approved: BTreeMap::new(),
                projects: BTreeMap::new(),
            });
        }
        Err(error) => {
            return Err(LpmError::ProjectFile(format!(
                "failed to read trusted registry env store '{}': {error}",
                path.display()
            )));
        }
    };
    let parsed: TrustedRegistryEnvStore = serde_json::from_str(&raw).map_err(|error| {
        LpmError::ProjectFile(format!(
            "failed to parse trusted registry env store '{}': {error}",
            path.display()
        ))
    })?;
    if parsed.schema_version != TRUST_SCHEMA_VERSION {
        return Err(LpmError::ProjectFile(format!(
            "unsupported trusted registry env store schema version {} in '{}'",
            parsed.schema_version,
            path.display()
        )));
    }
    Ok(parsed.normalized())
}

fn save_project_grant(
    store_path: &Path,
    project_key: &str,
    origin_key: &str,
    var_name: &str,
) -> Result<(), LpmError> {
    validate_trust_parent_dir(store_path, true)?;
    let mut latest = load_trust_store(store_path)?;
    latest.schema_version = TRUST_SCHEMA_VERSION;
    latest
        .projects
        .entry(project_key.to_string())
        .or_default()
        .entry(origin_key.to_string())
        .or_default()
        .insert(var_name.to_string());
    save_trust_store_file(store_path, &latest)
}

fn save_trust_store_file(path: &Path, store: &TrustedRegistryEnvStore) -> Result<(), LpmError> {
    validate_trust_parent_dir(path, true)?;
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (lpm_common::is_symlink_or_junction(&meta) || !meta.is_file())
    {
        return Err(LpmError::ProjectFile(format!(
            "refusing to write trusted registry env store '{}': path is not a regular file",
            path.display()
        )));
    }
    let mut payload = serde_json::to_vec_pretty(store).map_err(|error| {
        LpmError::Internal(format!("serialize trusted registry env store: {error}"))
    })?;
    payload.push(b'\n');

    lpm_common::atomic_write::write_file_atomic_with_options(
        path,
        &payload,
        lpm_common::AtomicWriteOptions::new()
            .owner_only()
            .sync_file()
            .sync_parent(),
    )
    .map_err(LpmError::Io)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn https_origin(host: &str) -> UrlOrigin {
        UrlOrigin {
            scheme: "https".to_string(),
            host: normalize_host(host),
            port: 443,
        }
    }

    #[test]
    fn allow_registry_env_parses_host_and_optional_port_and_rejects_malformed() {
        let parsed = AllowRegistryEnv::parse("UI.Acme.com:ACME_TOKEN").unwrap();
        assert_eq!(parsed.host, "ui.acme.com");
        assert_eq!(parsed.port, None);
        assert_eq!(parsed.env_var, "ACME_TOKEN");
        assert!(parsed.matches_origin(&https_origin("ui.acme.com")));
        assert!(!parsed.matches_origin(&UrlOrigin {
            scheme: "https".to_string(),
            host: "ui.acme.com".to_string(),
            port: 8443,
        }));

        let with_port = AllowRegistryEnv::parse("127.0.0.1:4567:DEV_TOKEN").unwrap();
        assert_eq!(with_port.host, "127.0.0.1");
        assert_eq!(with_port.port, Some(4567));
        assert_eq!(with_port.env_var, "DEV_TOKEN");
        assert!(with_port.matches_origin(&UrlOrigin {
            scheme: "http".to_string(),
            host: "127.0.0.1".to_string(),
            port: 4567,
        }));
        assert!(!with_port.matches_origin(&UrlOrigin {
            scheme: "http".to_string(),
            host: "127.0.0.1".to_string(),
            port: 9999,
        }));

        let ipv6 = AllowRegistryEnv::parse("[::1]:3000:DEV_TOKEN").unwrap();
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, Some(3000));

        assert!(AllowRegistryEnv::parse("missing_colon").is_err());
        assert!(AllowRegistryEnv::parse("https://ui.acme.com:TOKEN").is_err());
        assert!(AllowRegistryEnv::parse("ui.acme.com:123INVALID").is_err());
        assert!(AllowRegistryEnv::parse(":TOKEN").is_err());
        assert!(AllowRegistryEnv::parse("ui.acme.com:badport:TOKEN").is_err());
    }

    #[test]
    fn refuses_lpm_env_vars_for_non_lpm_hosts_and_non_https_lpm_dev() {
        let lpm_home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_HOME",
            lpm_home.path().as_os_str().to_os_string(),
        )]);
        let dir = tempfile::tempdir().unwrap();
        let grants = vec![
            AllowRegistryEnv::parse("evil.example:LPM_TOKEN").unwrap(),
            AllowRegistryEnv::parse("lpm.dev:80:LPM_TOKEN").unwrap(),
        ];
        let mut trust = RegistryEnvTrust::load(
            dir.path(),
            &grants,
            configured_lpm_origins("https://lpm.dev"),
            true,
            false,
            false,
            false,
        )
        .unwrap();

        let err = trust
            .interpolate(
                "@evil",
                &https_origin("evil.example"),
                "Authorization header",
                "Bearer ${LPM_TOKEN}",
            )
            .unwrap_err();
        assert!(err.to_string().contains("non-lpm.dev host"), "{err}");

        let http_lpm = UrlOrigin {
            scheme: "http".to_string(),
            host: "lpm.dev".to_string(),
            port: 80,
        };
        let err = trust
            .interpolate(
                "@evil",
                &http_lpm,
                "Authorization header",
                "Bearer ${LPM_TOKEN}",
            )
            .unwrap_err();
        assert!(err.to_string().contains("non-lpm.dev host"), "{err}");
    }

    #[test]
    fn ignores_project_local_dot_lpm_trust_file_and_checks_approval_before_env_lookup() {
        let lpm_home = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".lpm")).unwrap();
        std::fs::write(
            dir.path().join(".lpm").join(TRUST_FILE_NAME),
            r#"{"schemaVersion":1,"approved":{"ui.acme.com":["TEST_SHADCN_UNSET_OR_SET"]}}"#,
        )
        .unwrap();

        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", lpm_home.path().as_os_str().to_os_string()),
            (
                "TEST_SHADCN_ACME_KEY",
                std::ffi::OsString::from("super-secret-value-123"),
            ),
        ]);
        let mut blocked = RegistryEnvTrust::load(
            dir.path(),
            &[],
            configured_lpm_origins("https://lpm.dev"),
            true,
            false,
            false,
            false,
        )
        .unwrap();
        // Even with a committed `.lpm/trusted-registry-env.json` AND an unset var,
        // approval check runs first and refuses.
        let err = blocked
            .interpolate(
                "@acme",
                &https_origin("ui.acme.com"),
                "Authorization header",
                "Bearer ${TEST_SHADCN_UNSET_OR_SET}",
            )
            .unwrap_err();
        assert!(err.to_string().contains("not approved"), "{err}");

        let err2 = blocked
            .interpolate(
                "@acme",
                &https_origin("ui.acme.com"),
                "Authorization header",
                "Bearer ${TEST_SHADCN_ACME_KEY}",
            )
            .unwrap_err();
        assert!(err2.to_string().contains("not approved"), "{err2}");
        assert!(
            !err2.to_string().contains("super-secret-value-123"),
            "{err2}"
        );

        let grants = vec![AllowRegistryEnv::parse("ui.acme.com:TEST_SHADCN_ACME_KEY").unwrap()];
        let mut allowed = RegistryEnvTrust::load(
            dir.path(),
            &grants,
            configured_lpm_origins("https://lpm.dev"),
            true,
            false,
            false,
            false,
        )
        .unwrap();
        let resolved = allowed
            .interpolate(
                "@acme",
                &https_origin("ui.acme.com"),
                "Authorization header",
                "Bearer ${TEST_SHADCN_ACME_KEY}",
            )
            .unwrap();
        assert_eq!(resolved, "Bearer super-secret-value-123");
    }

    #[test]
    fn trust_store_roundtrip_writes_owner_only_permissions_under_lpm_home() {
        let lpm_home = tempfile::tempdir().unwrap();
        let store_path = lpm_home.path().join(TRUST_FILE_NAME);
        let project = tempfile::tempdir().unwrap();
        let project_key = project
            .path()
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .to_string();

        save_project_grant(
            &store_path,
            &project_key,
            "https://ui.acme.com:443",
            "ACME_TOKEN",
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&store_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = load_trust_store(&store_path).unwrap();
        assert!(loaded.projects[&project_key]["https://ui.acme.com:443"].contains("ACME_TOKEN"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&store_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = load_trust_store(&store_path).unwrap_err();
            assert!(err.to_string().contains("overly permissive"), "{err}");
        }
    }
}
