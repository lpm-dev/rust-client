//! Save-spec decision logic for `lpm install`.
//!
//! When `lpm install <pkg>` mutates `package.json`, this module decides what
//! string lands in the manifest. The decision is a pure function of:
//!
//! - **What the user typed.** `lpm install zod` is treated very differently
//!   from `lpm install zod@4.3.6` or `lpm install zod@^4.3.0`. See
//!   [`UserSaveIntent`].
//! - **The resolved version.** The full install pipeline resolves the spec
//!   against the registry and lockfile; we feed the resolved
//!   [`lpm_semver::Version`] back into the helper after resolution so the
//!   `^resolvedVersion` default has a real number to work with. This is
//!   load-bearing for the "no `*` default" rule.
//! - **CLI flags.** `--exact`, `--tilde`, and `--save-prefix` override the
//!   default for the current invocation. See [`SaveFlags`].
//! - **User config.** `save-prefix` and `save-exact` from
//!   `~/.lpm/config.toml` (or `./lpm.toml` for project-level overrides) seed
//!   the defaults for bare installs. See [`SaveConfig`].
//!
//! ## Precedence (highest wins)
//!
//! 1. **Explicit user spec** in the `pkg@spec` argument
//!    ([`UserSaveIntent::Exact`], [`UserSaveIntent::Range`],
//!    [`UserSaveIntent::Wildcard`], [`UserSaveIntent::Workspace`]) — preserved
//!    verbatim, never reinterpreted.
//! 2. **CLI flag override** (`--exact`, `--tilde`, `--save-prefix`).
//! 3. **Prerelease-exact safety.** If the resolved version is a prerelease
//!    and no CLI flag forced something else, save the exact resolved version.
//!    the "Prerelease Policy" — prereleases should not auto-widen
//!    under a forgotten `save-prefix` config setting.
//! 4. **Config.** `save-exact = true`, then `save-prefix = "^|~|"`.
//! 5. **Default.** `^resolvedVersion`.

use lpm_common::LpmError;
use lpm_resolver::Specifier;
use lpm_semver::{Version, VersionReq};

// ─── Public API ─────────────────────────────────────────────────────

/// What the user typed when they ran `lpm install <spec>`.
///
/// Distinguishes "user provided no version, pick a sensible default" (`Bare`)
/// from "user provided an explicit version or range, preserve it" (every
/// other variant).
///
/// Constructed by [`parse_user_save_intent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserSaveIntent {
    /// `lpm install zod` — no version token at all. Save policy decides.
    Bare,
    /// `lpm install zod@4.3.6` — concrete version. Preserved verbatim.
    Exact(String),
    /// `lpm install zod@^4.3.0`, `~4.3.6`, `>=1.2`, `1.x`, etc.
    /// Any non-exact, non-wildcard, non-workspace range. Preserved verbatim.
    Range(String),
    /// `lpm install zod@latest` / `@beta` / `@next` — a dist-tag, not a
    /// version. The save spec is decided by the resolved version's stability
    /// (stable → caret default, prerelease → exact).
    DistTag(String),
    /// `lpm install zod@*` — explicit wildcard. Preserved as `*`.
    /// `*` is **only** allowed when the user asked for it.
    Wildcard,
    /// `workspace:*`, `workspace:^`, `workspace:~`, or `workspace:<range>`.
    /// Always preserved verbatim. does not change workspace
    /// protocol semantics.
    Workspace(String),
    /// Direct non-registry source resolved from a CLI argument (`../lib`,
    /// `./pkg.tgz`, `https://.../pkg.tgz`, `owner/repo#ref`). Written verbatim
    /// to `package.json`.
    Source(String),
}

/// Per-command CLI flag overrides for the save policy.
#[derive(Debug, Clone, Copy, Default)]
pub struct SaveFlags {
    /// `--exact`: write the exact resolved version with no prefix.
    pub exact: bool,
    /// `--tilde`: write `~resolvedVersion`.
    pub tilde: bool,
    /// `--save-prefix '<p>'`: write `<p>resolvedVersion`. Mutually exclusive
    /// with `--exact` and `--tilde`; clap enforces this at parse time.
    pub save_prefix: Option<SavePrefix>,
}

impl SaveFlags {
    /// Whether any of the per-command flags is set. Used by the stage step
    /// to decide whether to rewrite an existing dep entry: bare reinstalls
    /// (no flags) leave existing entries alone, but explicit flag overrides
    /// always force a rewrite per the "do rewrite when" rule.
    pub fn forces_rewrite(&self) -> bool {
        self.exact || self.tilde || self.save_prefix.is_some()
    }
}

/// Persistent save-policy config (loaded from `~/.lpm/config.toml` and/or
/// `./lpm.toml`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SaveConfig {
    pub save_prefix: Option<SavePrefix>,
    pub save_exact: bool,
}

/// The valid save prefixes — never `*`. `Empty` means "exact, no prefix".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SavePrefix {
    Caret,
    Tilde,
    Empty,
}

impl SavePrefix {
    pub const fn as_str(self) -> &'static str {
        match self {
            SavePrefix::Caret => "^",
            SavePrefix::Tilde => "~",
            SavePrefix::Empty => "",
        }
    }

    /// Parse a save-prefix. Accepts `^`, `~`, and `""` only. Rejects `*` —
    /// wildcards are an explicit-per-package opt-in, not a default save
    /// policy. The error is the bare message, for the caller to place: the
    /// `--save-prefix` flag's parser, or a config file's error naming the
    /// file.
    pub fn parse_value(s: &str) -> Result<Self, String> {
        match s {
            "^" => Ok(SavePrefix::Caret),
            "~" => Ok(SavePrefix::Tilde),
            "" => Ok(SavePrefix::Empty),
            "*" => Err(
                "save-prefix '*' is not allowed: wildcards must be requested per-package via `pkg@*`"
                    .into(),
            ),
            other => Err(format!(
                "invalid save-prefix '{other}': expected '^', '~', or empty"
            )),
        }
    }

    fn render(self, resolved: &Version) -> String {
        match self {
            SavePrefix::Caret => format!("^{resolved}"),
            SavePrefix::Tilde => format!("~{resolved}"),
            SavePrefix::Empty => resolved.to_string(),
        }
    }
}

/// Why a particular spec was chosen. Used for debug logging and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveSpecReason {
    /// User typed an exact version, preserved verbatim.
    PreservedUserExact,
    /// User typed a range, preserved verbatim.
    PreservedUserRange,
    /// User typed `@*`, preserved verbatim.
    PreservedUserWildcard,
    /// `workspace:*` etc — preserved verbatim, never reinterpreted.
    PreservedWorkspace,
    /// Non-registry source spec (local path, tarball, GitHub) — preserved verbatim.
    PreservedSource,
    /// Bare or dist-tag, resolved to a stable version, default `^resolved`.
    DefaultCaret,
    /// Bare or dist-tag resolved to a prerelease — saved exact for safety.
    PrereleaseExactSafety,
    /// `--exact` flag.
    FlagExact,
    /// `--tilde` flag.
    FlagTilde,
    /// `--save-prefix` flag.
    FlagSavePrefix,
    /// `save-exact = true` from config.
    ConfigSaveExact,
    /// `save-prefix` from config.
    ConfigSavePrefix,
}

/// The result of [`decide_saved_dependency_spec`].
//
// `reason` is used by tests and is intended for `--verbose` install output
// (Step 9 docs/UX). Until that lands the production callers in install.rs
// only consume `spec_to_write`, so dead-code flags `reason` as unread.
#[derive(Debug, Clone)]
pub struct SaveSpecDecision {
    pub spec_to_write: String,
    #[allow(dead_code)]
    pub reason: SaveSpecReason,
}

/// Parse a CLI install spec into `(name, intent)`.
///
/// Recognises:
/// - `zod` → `("zod", Bare)`
/// - `zod@4.3.6` → `("zod", Exact("4.3.6"))`
/// - `zod@^4.3.0` → `("zod", Range("^4.3.0"))`
/// - `zod@~4.3.6` → `("zod", Range("~4.3.6"))`
/// - `zod@1.x` → `("zod", Range("1.x"))`
/// - `zod@latest` → `("zod", DistTag("latest"))`
/// - `zod@*` → `("zod", Wildcard)`
/// - `@scope/name` → `("@scope/name", Bare)`
/// - `@scope/name@1.2.3` → `("@scope/name", Exact("1.2.3"))`
/// - `@scope/name@workspace:*` → `("@scope/name", Workspace("workspace:*"))`
///
/// Classification rule for the version token:
/// 1. `*` → [`UserSaveIntent::Wildcard`]
/// 2. `workspace:...` → [`UserSaveIntent::Workspace`]
/// 3. Parses as [`Version`] → [`UserSaveIntent::Exact`]
/// 4. Parses as [`lpm_semver::VersionReq`] → [`UserSaveIntent::Range`]
/// 5. Otherwise, accept a registry tag only after source-specifier validation.
///
/// Reject unknown protocols and source specifications that this CLI argument
/// path cannot preserve. Supported local workspace requests remain explicit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SaveSpecContext {
    Project,
    Global,
}

/// A non-registry source specification passed directly to `lpm install <spec>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliSourceSpec {
    /// Local directory or tarball path (`./lib`, `../lib`, `/abs/lib`,
    /// `./pkg.tgz`, `pkg.tgz`, `file:...`, `link:...`).
    Local { raw_path: String, is_link: bool },
    /// Remote HTTP(S) tarball URL (`https://example.com/pkg.tgz[#sha512-...]`).
    RemoteTarball {
        manifest_spec: String,
        url: String,
        integrity: Option<String>,
    },
    /// Public GitHub repository (`owner/repo[#ref]`, `github:owner/repo[#ref]`,
    /// `git+https://github.com/owner/repo[.git][#ref]`).
    GitHub {
        manifest_spec: String,
        url: String,
        refspec: Option<String>,
    },
}

/// Kind of non-registry CLI source attached to a [`PreparedPackageSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreparedSourceKind {
    LocalDir,
    LocalTarball,
    RemoteTarball,
    GitHub,
}

/// A CLI package request whose local dependency name and save intent are
/// already known (either parsed from a registry spec or discovered from a
/// CLI source spec's `package.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedPackageSpec {
    pub raw: String,
    pub name: String,
    pub intent: UserSaveIntent,
    pub source_kind: Option<PreparedSourceKind>,
}

impl PreparedPackageSpec {
    pub fn from_registry_spec(spec: &str) -> Result<Self, LpmError> {
        let (name, intent) = parse_user_save_intent(spec)?;
        Ok(Self {
            raw: spec.to_string(),
            name,
            intent,
            source_kind: None,
        })
    }

    pub fn from_source(
        raw: String,
        name: String,
        manifest_spec: String,
        source_kind: PreparedSourceKind,
    ) -> Result<Self, LpmError> {
        validate_discovered_source_package_name(&name)?;
        Ok(Self {
            raw,
            name,
            intent: UserSaveIntent::Source(manifest_spec),
            source_kind: Some(source_kind),
        })
    }

    pub fn is_source(&self) -> bool {
        self.source_kind.is_some() || matches!(self.intent, UserSaveIntent::Source(_))
    }

    pub fn is_local_source(&self) -> bool {
        matches!(
            self.source_kind,
            Some(PreparedSourceKind::LocalDir | PreparedSourceKind::LocalTarball)
        )
    }
}

/// Validate a package name discovered from a local directory, tarball, or
/// GitHub archive's `package.json` before writing it into the consumer's
/// `package.json`.
pub fn validate_discovered_source_package_name(name: &str) -> Result<(), LpmError> {
    crate::typosquat_guard::validate_package_name(name)?;
    lpm_lockfile::Lockfile::validate_package_name_and_version(name, "0.0.0").map_err(|error| {
        LpmError::InvalidPackageName(format!(
            "package manifest declares invalid package name '{}': {error}",
            lpm_common::sanitize_terminal_inline(name)
        ))
    })?;
    if name.len() > 214
        || name.starts_with('.')
        || name.starts_with('_')
        || name.contains("..")
        || name.contains(['\\', ':', '?', '#', '%'])
        || name.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(LpmError::InvalidPackageName(format!(
            "package manifest declares invalid package name '{}'",
            lpm_common::sanitize_terminal_inline(name)
        )));
    }
    if let Some(rest) = name.strip_prefix('@') {
        let Some((scope, pkg)) = rest.split_once('/') else {
            return Err(LpmError::InvalidPackageName(format!(
                "package manifest declares invalid scoped package name '{}'",
                lpm_common::sanitize_terminal_inline(name)
            )));
        };
        if scope.is_empty()
            || pkg.is_empty()
            || pkg.contains('/')
            || scope.starts_with('.')
            || pkg.starts_with('.')
        {
            return Err(LpmError::InvalidPackageName(format!(
                "package manifest declares invalid scoped package name '{}'",
                lpm_common::sanitize_terminal_inline(name)
            )));
        }
    } else if name.contains('/') {
        return Err(LpmError::InvalidPackageName(format!(
            "package manifest declares invalid package name '{}'",
            lpm_common::sanitize_terminal_inline(name)
        )));
    }
    Ok(())
}

fn strip_ascii_prefix_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &value[prefix.len()..])
}

fn url_has_sensitive_query_param(url: &reqwest::Url) -> Option<String> {
    const SENSITIVE_KEYS: &[&str] = &[
        "token",
        "access_token",
        "auth",
        "auth_token",
        "sig",
        "signature",
        "x-amz-signature",
        "x-amz-credential",
        "x-amz-security-token",
        "x-goog-signature",
        "x-goog-credential",
        "key",
        "api_key",
        "apikey",
        "secret",
        "password",
        "passwd",
        "jwt",
        "bearer",
        "sas",
        "sv",
        "se",
        "sp",
        "sr",
    ];
    for (k, _) in url.query_pairs() {
        let lower = k.to_ascii_lowercase();
        if SENSITIVE_KEYS.contains(&lower.as_str())
            || lower.ends_with("_token")
            || lower.ends_with("_secret")
            || lower.ends_with("_key")
            || lower.ends_with("_signature")
        {
            return Some(k.into_owned());
        }
    }
    None
}

/// Classify a CLI argument to `lpm install <spec>` as either a supported
/// non-registry source (`Ok(Some(..))`), a regular registry spec (`Ok(None)`),
/// or an unsupported / malformed source specifier (`Err(..)`).
pub fn classify_cli_source_spec(spec: &str) -> Result<Option<CliSourceSpec>, LpmError> {
    let redacted = lpm_resolver::spec_without_url_secrets(spec);
    let sanitized = lpm_common::sanitize_terminal_inline(&redacted);
    let usage = |message: String| LpmError::Usage {
        kind: lpm_common::UsageKind::InvalidValue,
        message,
    };

    if looks_like_scp_git_url(spec) {
        return Err(usage(format!(
            "git source '{sanitized}' is not supported; LPM only supports public GitHub repositories (`owner/repo`, `github:owner/repo`, or `git+https://github.com/owner/repo.git`)."
        )));
    }

    let (candidate_name, version_token) = split_name_and_version_token(spec);
    if version_token.is_some() && looks_like_registry_package_name(&candidate_name) {
        return Ok(None);
    }

    let lower = spec.to_ascii_lowercase();
    if lower.starts_with("portal:") {
        let rest = strip_ascii_prefix_ignore_case(&sanitized, "portal:").unwrap_or("./path");
        let suggested = format!("file:{rest}");
        return Err(usage(format!(
            "`portal:` specifier '{sanitized}' is not supported by LPM. \
             Use `file:` or `link:` instead: {}",
            format_manifest_entry_hint(&suggested)
        )));
    }
    if lower.starts_with("patch:") {
        return Err(usage(format!(
            "`patch:` specifier '{sanitized}' is not supported in `lpm install` or package.json dependencies. \
             Install the package normally and use `lpm patch` to manage patches."
        )));
    }
    if spec.starts_with("~/") {
        return Err(usage(format!(
            "local path '{sanitized}' uses `~`, which is not expanded in `package.json`. \
             Pass a relative or absolute path instead."
        )));
    }

    if let Some(rest) = spec.strip_prefix("file:") {
        if rest.is_empty() {
            return Err(usage("`file:` specifier requires a path.".into()));
        }
        return Ok(Some(CliSourceSpec::Local {
            raw_path: rest.to_string(),
            is_link: false,
        }));
    }
    if let Some(rest) = spec.strip_prefix("link:") {
        if rest.is_empty() {
            return Err(usage("`link:` specifier requires a path.".into()));
        }
        return Ok(Some(CliSourceSpec::Local {
            raw_path: rest.to_string(),
            is_link: true,
        }));
    }

    let is_windows_drive_path = spec.len() >= 3
        && spec.as_bytes()[0].is_ascii_alphabetic()
        && spec.as_bytes()[1] == b':'
        && matches!(spec.as_bytes()[2], b'\\' | b'/');
    let is_local_path = matches!(spec, "." | "..")
        || spec.starts_with("./")
        || spec.starts_with("../")
        || spec.starts_with('/')
        || spec.starts_with(".\\")
        || spec.starts_with("..\\")
        || is_windows_drive_path;
    if is_local_path {
        return Ok(Some(CliSourceSpec::Local {
            raw_path: spec.to_string(),
            is_link: false,
        }));
    }

    let is_http_url = lower.starts_with("http://") || lower.starts_with("https://");
    if is_http_url {
        let (url_before_hash, _) = spec.split_once('#').unwrap_or((spec, ""));
        let parsed = reqwest::Url::parse(url_before_hash).map_err(|_| {
            usage(format!(
                "invalid URL source '{sanitized}': expected a valid http(s) URL."
            ))
        })?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(usage(format!(
                "URL source '{sanitized}' contains embedded credentials, which cannot be saved into package.json."
            )));
        }
        if let Some(sensitive_key) = url_has_sensitive_query_param(&parsed) {
            return Err(usage(format!(
                "URL source '{sanitized}' contains sensitive query parameter '{}', which cannot be saved into package.json. Use a credential-free URL or configure authentication in `.npmrc`.",
                lpm_common::sanitize_terminal_inline(&sensitive_key)
            )));
        }
        if parsed.scheme() == "https"
            && parsed.host_str() == Some("github.com")
            && parsed.port().is_none()
        {
            let trimmed_path = parsed.path().trim_matches('/');
            let segments: Vec<&str> = trimmed_path.split('/').filter(|s| !s.is_empty()).collect();
            if segments.len() == 2 && parsed.query().is_none() {
                let owner = segments[0];
                let repo = segments[1].trim_end_matches(".git");
                let hash_suffix = spec
                    .split_once('#')
                    .map(|(_, frag)| format!("#{frag}"))
                    .unwrap_or_default();
                let git_spec = format!("git+https://github.com/{owner}/{repo}.git{hash_suffix}");
                if let Ok(Specifier::Git { url, refspec }) = Specifier::parse(&git_spec) {
                    return Ok(Some(CliSourceSpec::GitHub {
                        manifest_spec: git_spec,
                        url,
                        refspec,
                    }));
                }
            }
        }
        match Specifier::parse(spec) {
            Ok(Specifier::Tarball { url, integrity }) => {
                return Ok(Some(CliSourceSpec::RemoteTarball {
                    manifest_spec: spec.to_string(),
                    url,
                    integrity,
                }));
            }
            Ok(Specifier::Git { .. }) => {
                return Err(usage(format!(
                    "Git source '{sanitized}' is not supported; only public GitHub repositories are supported."
                )));
            }
            _ => {
                return Err(usage(format!(
                    "URL source '{sanitized}' is not a valid tarball URL."
                )));
            }
        }
    }

    if !spec.starts_with('@') && (lower.ends_with(".tgz") || lower.ends_with(".tar.gz")) {
        return Ok(Some(CliSourceSpec::Local {
            raw_path: spec.to_string(),
            is_link: false,
        }));
    }

    let is_git_or_host = lower.starts_with("git+")
        || lower.starts_with("git://")
        || lower.starts_with("ssh://")
        || lower.starts_with("github:")
        || lower.starts_with("gitlab:")
        || lower.starts_with("bitbucket:")
        || lower.starts_with("gist:");
    if is_git_or_host {
        if let Ok(Specifier::Git { url, refspec }) = Specifier::parse(spec)
            && url.starts_with("git+https://github.com/")
        {
            return Ok(Some(CliSourceSpec::GitHub {
                manifest_spec: spec.to_string(),
                url,
                refspec,
            }));
        }
        return Err(usage(format!(
            "git source '{sanitized}' is not supported; LPM only supports public GitHub repositories (`owner/repo`, `github:owner/repo`, or `git+https://github.com/owner/repo.git`)."
        )));
    }

    let is_unsupported_protocol = lower.starts_with("npm:")
        || lower.starts_with("jsr:")
        || lower.starts_with("catalog:")
        || lower.starts_with("workspace:");
    if is_unsupported_protocol {
        return Err(usage(format!(
            "source specifier '{sanitized}' cannot be passed directly to `lpm install`. \
             Declare it under `dependencies` in package.json and run `lpm install`."
        )));
    }

    if candidate_name.starts_with('@') {
        return Ok(None);
    }

    let before_version = spec.split('@').next().unwrap_or(spec);
    if before_version.contains('/')
        && !before_version.contains('\\')
        && !before_version.contains(':')
        && let Ok(Specifier::Git { url, refspec }) = Specifier::parse(spec)
        && url.starts_with("git+https://github.com/")
    {
        return Ok(Some(CliSourceSpec::GitHub {
            manifest_spec: format!("github:{spec}"),
            url,
            refspec,
        }));
    }

    if before_version.contains('/') || before_version.contains('\\') || before_version.contains(':')
    {
        return Err(usage(format!(
            "'{sanitized}' is not a valid package name or supported source specifier."
        )));
    }

    Ok(None)
}

/// Validate CLI `lpm install <specs>` arguments before touching manifests or
/// the network. Accepts both registry package specs and supported direct CLI
/// source specs (`../lib`, `./pkg.tgz`, remote tarball URLs, GitHub specs).
pub fn validate_cli_install_package_specs(specs: &[String]) -> Result<Vec<String>, LpmError> {
    let mut seen_registry: std::collections::HashMap<String, (UserSaveIntent, &str)> =
        std::collections::HashMap::with_capacity(specs.len());
    let mut seen_sources: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut validated = Vec::with_capacity(specs.len());
    for spec in specs {
        if classify_cli_source_spec(spec)?.is_some() {
            if seen_sources.insert(spec.as_str()) {
                validated.push(spec.clone());
            }
            continue;
        }
        let (name, intent) = parse_user_save_intent(spec)?;
        if let Some((prior_intent, prior_spec)) = seen_registry.get(&name) {
            if prior_intent != &intent {
                return Err(LpmError::Usage {
                    kind: lpm_common::UsageKind::ArgumentConflict,
                    message: format!(
                        "conflicting package requests for '{}': '{}' and '{}'. Request each package with one specification.",
                        lpm_common::sanitize_terminal_inline(&name),
                        lpm_common::sanitize_terminal_inline(prior_spec),
                        lpm_common::sanitize_terminal_inline(spec),
                    ),
                });
            }
        } else {
            seen_registry.insert(name, (intent, spec.as_str()));
            validated.push(spec.clone());
        }
    }
    Ok(validated)
}

pub fn normalize_prepared_package_specs(
    specs: &[PreparedPackageSpec],
) -> Result<Vec<PreparedPackageSpec>, LpmError> {
    let mut seen: std::collections::HashMap<String, (&UserSaveIntent, &str)> =
        std::collections::HashMap::with_capacity(specs.len());
    let mut normalized = Vec::with_capacity(specs.len());
    for spec in specs {
        if let Some((prior_intent, prior_spec)) = seen.get(&spec.name) {
            if *prior_intent != &spec.intent {
                let safe_prior = lpm_resolver::spec_without_url_secrets(prior_spec);
                let safe_curr = lpm_resolver::spec_without_url_secrets(&spec.raw);
                return Err(LpmError::Usage {
                    kind: lpm_common::UsageKind::ArgumentConflict,
                    message: format!(
                        "conflicting package requests for '{}': '{}' and '{}'. Request each package with one specification.",
                        lpm_common::sanitize_terminal_inline(&spec.name),
                        lpm_common::sanitize_terminal_inline(&safe_prior),
                        lpm_common::sanitize_terminal_inline(&safe_curr),
                    ),
                });
            }
        } else {
            seen.insert(spec.name.clone(), (&spec.intent, spec.raw.as_str()));
            normalized.push(spec.clone());
        }
    }
    Ok(normalized)
}

pub fn parse_user_save_intent(spec: &str) -> Result<(String, UserSaveIntent), LpmError> {
    reject_unsupported_cli_source_spec(spec, SaveSpecContext::Project)?;
    parse_save_intent(spec).map_err(SaveIntentError::into_usage)
}

/// Like [`parse_user_save_intent`], for global install/update commands where
/// `package.json` dependency edits do not apply.
pub fn parse_global_save_intent(spec: &str) -> Result<(String, UserSaveIntent), LpmError> {
    reject_unsupported_cli_source_spec(spec, SaveSpecContext::Global)?;
    parse_save_intent(spec).map_err(SaveIntentError::into_usage)
}

fn format_manifest_entry_hint(manifest_spec: &str) -> String {
    let encoded =
        serde_json::to_string(manifest_spec).unwrap_or_else(|_| format!("\"{manifest_spec}\""));
    format!("Add `\"<pkg>\": {encoded}` to `dependencies` in package.json and run `lpm install`.")
}

fn looks_like_scp_git_url(spec: &str) -> bool {
    if spec.starts_with('@') {
        return false;
    }
    let Some((user, rest)) = spec.split_once('@') else {
        return false;
    };
    if user.is_empty() || user.contains(['/', '\\', ':']) {
        return false;
    }
    let Some((host, path)) = rest.split_once(':') else {
        return false;
    };
    let repo_path = path.split_once('#').map_or(path, |(p, _)| p);
    !host.is_empty()
        && host.contains('.')
        && !host.contains(['/', '\\', '@'])
        && !repo_path.is_empty()
        && !repo_path.starts_with("//")
        && !repo_path.starts_with("./")
        && !repo_path.starts_with("../")
        && (repo_path.contains('/') || repo_path.ends_with(".git"))
}

fn suggest_github_https_git_spec(spec: &str) -> Option<String> {
    if spec.contains('?') {
        return None;
    }
    let (before_ref, git_ref) = match spec.split_once('#') {
        Some((before, reference)) => (before, Some(reference)),
        None => (spec, None),
    };
    if let Some(reference) = git_ref
        && (reference.is_empty()
            || !reference
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'@')))
    {
        return None;
    }

    let lower = before_ref.to_ascii_lowercase();
    let repo_path = if let Some(prefix_len) = lower
        .starts_with("git+ssh://")
        .then_some("git+ssh://".len())
        .or_else(|| lower.starts_with("ssh://").then_some("ssh://".len()))
    {
        let after_scheme = &before_ref[prefix_len..];
        let authority_end = after_scheme.find('/').unwrap_or(after_scheme.len());
        let authority_part = &after_scheme[..authority_end];
        let host_and_path = match authority_part.split_once('@') {
            Some((_, after_at)) => {
                if after_at.contains('@') {
                    return None;
                }
                &after_scheme[authority_part.len() - after_at.len()..]
            }
            None => after_scheme,
        };
        let host_lower = host_and_path.to_ascii_lowercase();
        if host_lower.starts_with("github.com/") {
            &host_and_path["github.com/".len()..]
        } else if host_lower.starts_with("github.com:") {
            let after_colon = &host_and_path["github.com:".len()..];
            if let Some(after_port) = after_colon.strip_prefix("22/") {
                after_port
            } else if after_colon.split_once('/').is_some_and(|(port, _)| {
                !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
            }) {
                return None;
            } else {
                after_colon
            }
        } else {
            return None;
        }
    } else if looks_like_scp_git_url(spec) {
        let (_, rest) = before_ref.split_once('@')?;
        let (host, path) = rest.split_once(':')?;
        if !host.eq_ignore_ascii_case("github.com") {
            return None;
        }
        path
    } else {
        return None;
    };

    let trimmed = repo_path.trim_start_matches('/');
    let trimmed = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let (owner, repo) = trimmed.split_once('/')?;
    let valid_segment = |segment: &str| {
        !segment.is_empty()
            && !matches!(segment, "." | "..")
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    if !valid_segment(owner) || !valid_segment(repo) {
        return None;
    }

    match git_ref {
        Some(reference) => Some(format!(
            "git+https://github.com/{owner}/{repo}.git#{reference}"
        )),
        None => Some(format!("git+https://github.com/{owner}/{repo}.git")),
    }
}

fn reject_unsupported_cli_source_spec(
    spec: &str,
    context: SaveSpecContext,
) -> Result<(), LpmError> {
    let redacted = lpm_resolver::spec_without_url_secrets(spec);
    let sanitized = lpm_common::sanitize_terminal_inline(&redacted);
    let command_hint = |project_msg: String, label: &str| -> LpmError {
        match context {
            SaveSpecContext::Project => LpmError::Usage {
                kind: lpm_common::UsageKind::InvalidValue,
                message: project_msg,
            },
            SaveSpecContext::Global => LpmError::Usage {
                kind: lpm_common::UsageKind::InvalidValue,
                message: format!(
                    "{label} '{sanitized}' is not supported by global install or update; specify a registry package name (such as `pkg` or `@scope/pkg@1.0.0`)."
                ),
            },
        }
    };

    let lower = spec.to_ascii_lowercase();
    if looks_like_scp_git_url(spec)
        || lower.starts_with("ssh://")
        || lower.starts_with("git+ssh://")
    {
        if let Some(https_spec) = suggest_github_https_git_spec(spec) {
            return Err(command_hint(
                format!(
                    "SSH git source '{sanitized}' is not supported by LPM. \
                     Use a public HTTPS GitHub URL in package.json instead: {}",
                    format_manifest_entry_hint(&https_spec)
                ),
                "SSH git source",
            ));
        }
        return Err(command_hint(
            format!(
                "SSH git source '{sanitized}' is not supported by LPM; \
                 only public `git+https://github.com/<owner>/<repo>.git` git dependencies are supported in package.json."
            ),
            "SSH git source",
        ));
    }

    let (candidate_name, version_token) = split_name_and_version_token(spec);
    if version_token.is_some() && looks_like_registry_package_name(&candidate_name) {
        return Ok(());
    }

    if lower.starts_with("portal:") {
        let rest = strip_ascii_prefix_ignore_case(&sanitized, "portal:").unwrap_or("<path>");
        let guidance = format_manifest_entry_hint(&format!("file:{rest}"));
        return Err(command_hint(
            format!(
                "`portal:` specifier '{sanitized}' is not supported by LPM. \
                 Use `file:` or `link:` instead: {guidance}"
            ),
            "`portal:` specifier",
        ));
    }

    if lower.starts_with("patch:") {
        return Err(command_hint(
            format!(
                "`patch:` specifier '{sanitized}' is not supported in `lpm install` or package.json dependencies. \
                 Install the package normally and use `lpm patch` to manage patches."
            ),
            "`patch:` specifier",
        ));
    }

    let is_windows_drive_path = spec.len() >= 3
        && spec.as_bytes()[0].is_ascii_alphabetic()
        && spec.as_bytes()[1] == b':'
        && matches!(spec.as_bytes()[2], b'\\' | b'/');
    let is_local_path = matches!(spec, "." | "..")
        || spec.starts_with("./")
        || spec.starts_with("../")
        || spec.starts_with('/')
        || spec.starts_with("~/")
        || spec.starts_with(".\\")
        || spec.starts_with("..\\")
        || is_windows_drive_path
        || spec.starts_with("file:")
        || spec.starts_with("link:");
    if is_local_path {
        if spec.starts_with("~/") {
            return Err(command_hint(
                format!(
                    "local path '{sanitized}' cannot be passed directly to `lpm install`. \
                     Add a `file:` entry using a relative or absolute path (without `~`) to `dependencies` in package.json and run `lpm install`."
                ),
                "local path",
            ));
        }
        let manifest_spec = if spec.starts_with("file:") || spec.starts_with("link:") {
            sanitized.as_ref().to_string()
        } else {
            format!("file:{sanitized}")
        };
        return Err(command_hint(
            format!(
                "local path '{sanitized}' cannot be passed directly to `lpm install`. {}",
                format_manifest_entry_hint(&manifest_spec)
            ),
            "local path",
        ));
    }

    let is_http_url = lower.starts_with("http://") || lower.starts_with("https://");
    let is_tarball = lower.ends_with(".tgz") || lower.ends_with(".tar.gz");
    if is_http_url || is_tarball {
        let manifest_spec = if is_http_url {
            sanitized.as_ref().to_string()
        } else {
            format!("file:{sanitized}")
        };
        return Err(command_hint(
            format!(
                "tarball or URL source '{sanitized}' cannot be passed directly to `lpm install`. {}",
                format_manifest_entry_hint(&manifest_spec)
            ),
            "tarball or URL source",
        ));
    }

    let is_git_or_host = lower.starts_with("git+")
        || lower.starts_with("git://")
        || lower.starts_with("github:")
        || lower.starts_with("gitlab:")
        || lower.starts_with("bitbucket:");
    if is_git_or_host {
        return Err(command_hint(
            format!(
                "git source '{sanitized}' cannot be passed directly to `lpm install`. {}",
                format_manifest_entry_hint(sanitized.as_ref())
            ),
            "git source",
        ));
    }

    let is_unsupported_protocol = lower.starts_with("npm:")
        || lower.starts_with("jsr:")
        || lower.starts_with("catalog:")
        || lower.starts_with("workspace:");
    if is_unsupported_protocol {
        return Err(command_hint(
            format!(
                "source specifier '{sanitized}' cannot be passed directly to `lpm install`. \
                 Declare it under `dependencies` in package.json and run `lpm install`."
            ),
            "source specifier",
        ));
    }

    if let Some(rest) = candidate_name.strip_prefix('@') {
        let slash_count = rest.bytes().filter(|&b| b == b'/').count();
        if slash_count != 1
            || rest.starts_with('/')
            || rest.ends_with('/')
            || rest.contains(['\\', ':'])
        {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::InvalidValue,
                message: format!(
                    "'{sanitized}' is not a valid scoped registry package name; expected `@scope/name`."
                ),
            });
        }
        return Ok(());
    }

    let before_version = spec.split('@').next().unwrap_or(spec);
    if before_version.contains('/') || before_version.contains('\\') || before_version.contains(':')
    {
        return Err(command_hint(
            format!(
                "'{sanitized}' is not a registry package name (it looks like a GitHub shorthand, path, or source specifier). {}",
                format_manifest_entry_hint(sanitized.as_ref())
            ),
            "non-registry specifier",
        ));
    }

    Ok(())
}

fn looks_like_registry_package_name(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with('-')
        || name.starts_with('.')
        || name.contains('\\')
        || name.contains(':')
        || name.chars().any(char::is_whitespace)
    {
        return false;
    }
    if let Some(rest) = name.strip_prefix('@') {
        let Some((scope, pkg)) = rest.split_once('/') else {
            return false;
        };
        !scope.is_empty()
            && !pkg.is_empty()
            && !pkg.contains('/')
            && !scope.starts_with('.')
            && !pkg.starts_with('.')
    } else {
        !name.contains('/')
    }
}

/// [`parse_user_save_intent`] for a spec that didn't come from the command
/// line, such as a dependency a package declares: the caller decides what
/// an unusable version token is.
pub fn parse_save_intent(spec: &str) -> Result<(String, UserSaveIntent), SaveIntentError> {
    let (name, version_token) = split_name_and_version_token(spec);
    if name.chars().any(char::is_whitespace) {
        return Err(SaveIntentError::Name(LpmError::InvalidPackageName(
            format!(
                "package name '{}' cannot contain whitespace",
                lpm_common::sanitize_terminal_inline(&name)
            ),
        )));
    }
    crate::typosquat_guard::validate_package_name(&name).map_err(SaveIntentError::Name)?;
    let intent = match version_token {
        None => UserSaveIntent::Bare,
        Some(token) => classify_version_token(token).map_err(SaveIntentError::VersionToken)?,
    };
    Ok((name, intent))
}

/// Why a package request couldn't be parsed.
#[derive(Debug)]
pub enum SaveIntentError {
    /// The name isn't a usable package name.
    Name(LpmError),
    /// The version token is a catalog reference, a package source, or not a
    /// version, range or tag.
    VersionToken(String),
}

impl SaveIntentError {
    /// The error for a package request typed on the command line.
    pub fn into_usage(self) -> LpmError {
        self.into_error(|message| LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message,
        })
    }

    /// The error with an unusable version token reported as `version_token`
    /// makes it.
    pub fn into_error(self, version_token: impl FnOnce(String) -> LpmError) -> LpmError {
        match self {
            Self::Name(error) => error,
            Self::VersionToken(message) => version_token(message),
        }
    }
}

/// Validate explicit package requests before mutation or registry access.
/// Equivalent requests keep their first position; conflicting save intents for
/// one local name cannot share a staged manifest entry.
pub fn normalize_explicit_package_specs(specs: &[String]) -> Result<Vec<String>, LpmError> {
    let mut seen: std::collections::HashMap<String, (UserSaveIntent, &str)> =
        std::collections::HashMap::with_capacity(specs.len());
    let mut normalized = Vec::with_capacity(specs.len());
    for spec in specs {
        let (name, intent) = parse_user_save_intent(spec)?;
        if let Some((prior_intent, prior_spec)) = seen.get(&name) {
            if prior_intent != &intent {
                return Err(LpmError::Usage {
                    kind: lpm_common::UsageKind::ArgumentConflict,
                    message: format!(
                        "conflicting package requests for '{}': '{}' and '{}'. Request each package with one specification.",
                        lpm_common::sanitize_terminal_inline(&name),
                        lpm_common::sanitize_terminal_inline(prior_spec),
                        lpm_common::sanitize_terminal_inline(spec),
                    ),
                });
            }
        } else {
            seen.insert(name, (intent, spec.as_str()));
            normalized.push(spec.clone());
        }
    }
    Ok(normalized)
}

/// Split a CLI install argument into `(name, Some(version_token))` or
/// `(name, None)` for the bare case.
///
/// Handles scoped packages (`@scope/name[@token]`) and unscoped
/// (`name[@token]`). For scoped packages the leading `@` is part of the
/// name, so the version separator is the *second* `@`.
fn split_name_and_version_token(spec: &str) -> (String, Option<&str>) {
    if let Some(rest) = spec.strip_prefix('@') {
        // Scoped: the first `@` is the scope marker; find the next `@` (if any)
        // for the version separator.
        match rest.find('@') {
            Some(at_pos) => {
                let split = at_pos + 1; // adjust back for the stripped '@'
                (spec[..split].to_string(), Some(&spec[split + 1..]))
            }
            None => (spec.to_string(), None),
        }
    } else {
        match spec.find('@') {
            Some(at_pos) => (spec[..at_pos].to_string(), Some(&spec[at_pos + 1..])),
            None => (spec.to_string(), None),
        }
    }
}

/// Classify a non-empty version token (the part after `@`) into a
/// `UserSaveIntent` variant.
///
/// The order matters: workspace + wildcard short-circuit, then exact-version
/// parse, then range parse, with dist-tag as the fallback for anything that
/// doesn't parse as semver. This mirrors npm's CLI semantics — `latest`,
/// `next`, `beta`, etc. are tags, never versions.
///
/// Source-shaped tokens cannot be tags on this path: accepting one would fetch
/// the local alias name and could silently replace the requested source.
fn classify_version_token(token: &str) -> Result<UserSaveIntent, String> {
    // Empty token after `@` (e.g. `zod@`) — treat as bare. This is a
    // degenerate user input but a valid one to recover from.
    if token.is_empty() {
        return Ok(UserSaveIntent::Bare);
    }
    if token == "*" {
        return Ok(UserSaveIntent::Wildcard);
    }
    if token.starts_with("workspace:") {
        return Ok(UserSaveIntent::Workspace(token.to_string()));
    }
    if Version::parse(token).is_ok() {
        return Ok(UserSaveIntent::Exact(token.to_string()));
    }
    if VersionReq::parse(token).is_ok() {
        return Ok(UserSaveIntent::Range(token.to_string()));
    }
    if token.trim().starts_with("catalog:") {
        return Err("catalog references are not accepted as package version tokens".into());
    }
    match Specifier::parse(token) {
        Ok(Specifier::SemverRange(_))
            if !token.contains([':', '/', '\\']) && !matches!(token, "." | "..") => {}
        Ok(_) => {
            return Err(format!(
                "unsupported package source in package version token '{}'",
                lpm_common::sanitize_terminal_inline(&lpm_resolver::spec_without_url_secrets(
                    token
                )),
            ));
        }
        Err(error) => {
            return Err(format!(
                "invalid version token '{}': {}",
                lpm_common::sanitize_terminal_inline(&lpm_resolver::spec_without_url_secrets(
                    token
                )),
                error.reason(),
            ));
        }
    }
    Ok(UserSaveIntent::DistTag(token.to_string()))
}

/// Compute the spec to write into `package.json` for a single dependency.
///
/// `intent` is what the user typed; `resolved` is what the resolver picked.
/// The full precedence chain (and why prerelease-exact safety sits between
/// flags and config) is documented in the module-level comment.
pub fn decide_saved_dependency_spec(
    intent: &UserSaveIntent,
    resolved: &Version,
    flags: SaveFlags,
    config: SaveConfig,
) -> SaveSpecDecision {
    // ── Tier 1: explicit user input wins everything. ─────────────
    // Wildcard, Workspace, Exact, and Range are all things the user
    // concretely typed at the command line; per the "preserve
    // explicit user intent" rule we never reinterpret them, regardless
    // of flags or config.
    match intent {
        UserSaveIntent::Wildcard => {
            return SaveSpecDecision {
                spec_to_write: "*".to_string(),
                reason: SaveSpecReason::PreservedUserWildcard,
            };
        }
        UserSaveIntent::Workspace(s) => {
            return SaveSpecDecision {
                spec_to_write: s.clone(),
                reason: SaveSpecReason::PreservedWorkspace,
            };
        }
        UserSaveIntent::Source(s) => {
            return SaveSpecDecision {
                spec_to_write: s.clone(),
                reason: SaveSpecReason::PreservedSource,
            };
        }
        UserSaveIntent::Exact(s) => {
            return SaveSpecDecision {
                spec_to_write: s.clone(),
                reason: SaveSpecReason::PreservedUserExact,
            };
        }
        UserSaveIntent::Range(s) => {
            return SaveSpecDecision {
                spec_to_write: s.clone(),
                reason: SaveSpecReason::PreservedUserRange,
            };
        }
        UserSaveIntent::Bare | UserSaveIntent::DistTag(_) => {
            // Fall through to the policy chain.
        }
    }

    // ── Tier 2: per-command CLI flags. ───────────────────────────
    // `--exact`, `--tilde`, `--save-prefix` are explicit per-invocation
    // opt-ins. They beat both safety defaults (prerelease) and config,
    // because the user just typed them — they unambiguously want this
    // behavior right now.
    if flags.exact {
        return SaveSpecDecision {
            spec_to_write: resolved.to_string(),
            reason: SaveSpecReason::FlagExact,
        };
    }
    if flags.tilde {
        return SaveSpecDecision {
            spec_to_write: format!("~{resolved}"),
            reason: SaveSpecReason::FlagTilde,
        };
    }
    if let Some(prefix) = flags.save_prefix {
        return SaveSpecDecision {
            spec_to_write: prefix.render(resolved),
            reason: SaveSpecReason::FlagSavePrefix,
        };
    }

    // ── Tier 3: prerelease-exact safety. ─────────────────────────
    // Prereleases are inherently less stable; saving `^4.4.0-beta.2`
    // invites surprise upgrades across unstable releases.  the     // "Prerelease Policy" makes this exact-by-default. Sits ABOVE
    // config so a forgotten `save-prefix = "^"` does not silently
    // widen prereleases.
    if resolved.is_prerelease() {
        return SaveSpecDecision {
            spec_to_write: resolved.to_string(),
            reason: SaveSpecReason::PrereleaseExactSafety,
        };
    }

    // ── Tier 4: persistent user config. ──────────────────────────
    // `save-exact = true` wins over `save-prefix` per the     // "Config interaction rule".
    if config.save_exact {
        return SaveSpecDecision {
            spec_to_write: resolved.to_string(),
            reason: SaveSpecReason::ConfigSaveExact,
        };
    }
    if let Some(prefix) = config.save_prefix {
        return SaveSpecDecision {
            spec_to_write: prefix.render(resolved),
            reason: SaveSpecReason::ConfigSavePrefix,
        };
    }

    // ── Tier 5: built-in default. ────────────────────────────────
    // `^resolvedVersion` — the load-bearing change. Replaces
    // the legacy `*` default.
    SaveSpecDecision {
        spec_to_write: format!("^{resolved}"),
        reason: SaveSpecReason::DefaultCaret,
    }
}

// ─── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    /// Test helper: unwrap the `Result` for the happy paths that pre-date
    /// the unknown-protocol error variant. Keeps the existing test bodies tight
    /// and routes new error-path tests through the raw `parse_user_save_intent`.
    fn parse_user_save_intent_unwrap(spec: &str) -> (String, super::UserSaveIntent) {
        super::parse_user_save_intent(spec).expect("test fixture: spec must parse")
    }

    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap_or_else(|e| panic!("test fixture: bad version {s}: {e}"))
    }

    // ─── parse_user_save_intent ─────────────────────────────────

    #[test]
    fn parse_unscoped_bare() {
        let (name, intent) = parse_user_save_intent_unwrap("zod");
        assert_eq!(name, "zod");
        assert_eq!(intent, UserSaveIntent::Bare);
    }

    #[test]
    fn parse_unscoped_exact() {
        let (name, intent) = parse_user_save_intent_unwrap("zod@4.3.6");
        assert_eq!(name, "zod");
        assert_eq!(intent, UserSaveIntent::Exact("4.3.6".into()));
    }

    #[test]
    fn parse_unscoped_caret_range() {
        let (name, intent) = parse_user_save_intent_unwrap("zod@^4.3.0");
        assert_eq!(name, "zod");
        assert_eq!(intent, UserSaveIntent::Range("^4.3.0".into()));
    }

    #[test]
    fn parse_unscoped_tilde_range() {
        let (name, intent) = parse_user_save_intent_unwrap("zod@~4.3.6");
        assert_eq!(name, "zod");
        assert_eq!(intent, UserSaveIntent::Range("~4.3.6".into()));
    }

    #[test]
    fn parse_unscoped_x_range() {
        let (name, intent) = parse_user_save_intent_unwrap("zod@1.x");
        assert_eq!(name, "zod");
        assert_eq!(intent, UserSaveIntent::Range("1.x".into()));
    }

    #[test]
    fn parse_unscoped_dist_tag_latest() {
        let (name, intent) = parse_user_save_intent_unwrap("zod@latest");
        assert_eq!(name, "zod");
        assert_eq!(intent, UserSaveIntent::DistTag("latest".into()));
    }

    #[test]
    fn parse_unscoped_dist_tag_beta() {
        let (name, intent) = parse_user_save_intent_unwrap("react@beta");
        assert_eq!(name, "react");
        assert_eq!(intent, UserSaveIntent::DistTag("beta".into()));
    }

    #[test]
    fn parse_unscoped_explicit_wildcard() {
        let (name, intent) = parse_user_save_intent_unwrap("zod@*");
        assert_eq!(name, "zod");
        assert_eq!(intent, UserSaveIntent::Wildcard);
    }

    #[test]
    fn parse_scoped_bare() {
        let (name, intent) = parse_user_save_intent_unwrap("@lpm.dev/owner.pkg");
        assert_eq!(name, "@lpm.dev/owner.pkg");
        assert_eq!(intent, UserSaveIntent::Bare);
    }

    #[test]
    fn parse_scoped_exact() {
        let (name, intent) = parse_user_save_intent_unwrap("@lpm.dev/owner.pkg@1.2.3");
        assert_eq!(name, "@lpm.dev/owner.pkg");
        assert_eq!(intent, UserSaveIntent::Exact("1.2.3".into()));
    }

    #[test]
    fn parse_scoped_caret_range() {
        let (name, intent) = parse_user_save_intent_unwrap("@scope/foo@^1.0.0");
        assert_eq!(name, "@scope/foo");
        assert_eq!(intent, UserSaveIntent::Range("^1.0.0".into()));
    }

    #[test]
    fn parse_scoped_workspace_star() {
        let (name, intent) = parse_user_save_intent_unwrap("@scope/foo@workspace:*");
        assert_eq!(name, "@scope/foo");
        assert_eq!(intent, UserSaveIntent::Workspace("workspace:*".into()));
    }

    #[test]
    fn parse_scoped_workspace_caret() {
        let (name, intent) = parse_user_save_intent_unwrap("@scope/foo@workspace:^");
        assert_eq!(name, "@scope/foo");
        assert_eq!(intent, UserSaveIntent::Workspace("workspace:^".into()));
    }

    #[test]
    fn parse_unscoped_workspace_exact_range() {
        let (name, intent) = parse_user_save_intent_unwrap("foo@workspace:1.2.3");
        assert_eq!(name, "foo");
        assert_eq!(intent, UserSaveIntent::Workspace("workspace:1.2.3".into()));
    }

    // ─── Unknown protocol on the CLI argv token ────────────────────────
    //
    // Pre-fix `parse_user_save_intent("foo@magic:bar")` returned
    // `DistTag("magic:bar")` and the resolver fell back to `latest`,
    // rewriting `package.json` to `"foo": "^1.0.0"` — silent corruption.
    // Now the token is routed through `Specifier::parse`; UnknownProtocol
    // and WindowsDriveLetterPath both propagate as a usage error.

    #[test]
    fn parse_rejects_unknown_protocol_token() {
        let err = super::parse_user_save_intent("foo@magic:bar").unwrap_err();
        assert!(
            matches!(
                err,
                LpmError::Usage {
                    kind: lpm_common::UsageKind::InvalidValue,
                    ..
                }
            ),
            "{err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("magic:"),
            "error must surface the offending prefix, got: {msg}"
        );
        assert!(
            msg.contains("unknown package specifier protocol"),
            "error must use the canonical phrasing, got: {msg}"
        );
    }

    #[test]
    fn a_version_token_is_refused_as_one_value_without_its_url_secrets() {
        for (spec, shown) in [
            (
                "widget@htps://example.invalid/x.tgz?token=abc'lpm-test-token",
                "'htps://example.invalid/x.tgz'",
            ),
            (
                "widget@htps://example.invalid/x.tgz?token=abc lpm-test-token",
                "'htps://example.invalid/x.tgz'",
            ),
            (
                "widget@github:https://example.invalid/x?sig=a'lpm-test-token",
                "'github:https://example.invalid/x'",
            ),
            (
                "widget@lpm-test-user:lpm-test-secret@example.invalid/x.tgz",
                "'…'",
            ),
            (
                "widget@https://lpm-test-user:lpm-test-secret@example.invalid/x?sig=a@lpm-test-token",
                "'https://…'",
            ),
            (
                "widget@https://lpm-test-user:abc/lpm-test-secret@example.invalid/x.tgz",
                "'https://…'",
            ),
            (
                "widget@git+https://lpm-test-user:pa#lpm-test-secret@example.invalid/r.git",
                "'git+https://…'",
            ),
            (
                "widget@lpm-test-user:lpm-test-secret@example.invalid/x.tgz?next=https://cdn.example.invalid/y",
                "'…'",
            ),
            (
                "widget@file:./vendor/releases://pkg@1.0.0.tgz",
                "'file:./vendor/releases://pkg@1.0.0.tgz'",
            ),
        ] {
            let error = super::parse_user_save_intent(spec).unwrap_err();
            assert_eq!(error.error_code(), "usage", "{spec}: {error}");
            let message = error.to_string();
            assert!(message.contains(shown), "{spec}: {message}");
            for secret in ["lpm-test-user", "lpm-test-secret", "lpm-test-token"] {
                assert!(!message.contains(secret), "{spec}: {message}");
            }
        }
    }

    #[test]
    fn parse_suggests_file_for_filee_typo_token() {
        let err = super::parse_user_save_intent("local@filee:./pkg").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("Did you mean 'file:'"),
            "Levenshtein suggestion must point to `file:`, got: {msg}"
        );
    }

    #[test]
    fn parse_rejects_windows_drive_letter_token() {
        let err = super::parse_user_save_intent(r"badpath@C:\path\to\dir").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("Windows drive-letter path"),
            "error must classify as Windows drive-letter, got: {msg}"
        );
        assert!(
            msg.contains("file:"),
            "error must hint at the `file:` prefix, got: {msg}"
        );
    }

    #[test]
    fn parse_rejects_flag_shaped_package_name() {
        let err = super::parse_user_save_intent("--legacy-peer-deps").unwrap_err();
        assert_eq!(err.error_code(), "invalid_package_name");
        assert!(
            err.to_string().contains("command-line flag"),
            "error must explain flag-shaped package names, got: {err}"
        );
    }

    #[test]
    fn parse_preserves_legitimate_dist_tags() {
        // Regression guard: `latest`, `beta`, `next`, custom tags — none
        // contain `:`, so the protocol guard never fires and they keep
        // their `DistTag` classification.
        for tag in ["latest", "beta", "next", "canary", "rc"] {
            let spec = format!("foo@{tag}");
            let (_, intent) = parse_user_save_intent_unwrap(&spec);
            assert_eq!(
                intent,
                UserSaveIntent::DistTag(tag.into()),
                "tag {tag:?} must classify as DistTag"
            );
        }
    }

    // ─── decide_saved_dependency_spec — matrix rows 1-11, 13 ────

    /// Row 1: bare install of a stable version → caret default.
    #[test]
    fn row1_bare_stable_default_caret() {
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::Bare,
            &v("4.3.6"),
            SaveFlags::default(),
            SaveConfig::default(),
        );
        assert_eq!(decision.spec_to_write, "^4.3.6");
        assert_eq!(decision.reason, SaveSpecReason::DefaultCaret);
    }

    /// Row 2: explicit exact version → preserved verbatim.
    #[test]
    fn row2_exact_user_input_preserved() {
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::Exact("4.3.6".into()),
            &v("4.3.6"),
            SaveFlags::default(),
            SaveConfig::default(),
        );
        assert_eq!(decision.spec_to_write, "4.3.6");
        assert_eq!(decision.reason, SaveSpecReason::PreservedUserExact);
    }

    /// Row 3: explicit caret range → preserved (NOT normalized to ^4.3.6).
    #[test]
    fn row3_caret_range_preserved_not_normalized() {
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::Range("^4.3.0".into()),
            &v("4.3.6"),
            SaveFlags::default(),
            SaveConfig::default(),
        );
        assert_eq!(
            decision.spec_to_write, "^4.3.0",
            "explicit ^4.3.0 must NOT be rewritten to ^4.3.6"
        );
        assert_eq!(decision.reason, SaveSpecReason::PreservedUserRange);
    }

    /// Row 4: explicit tilde range → preserved (NOT normalized to ^).
    #[test]
    fn row4_tilde_range_preserved() {
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::Range("~4.3.6".into()),
            &v("4.3.6"),
            SaveFlags::default(),
            SaveConfig::default(),
        );
        assert_eq!(decision.spec_to_write, "~4.3.6");
        assert_eq!(decision.reason, SaveSpecReason::PreservedUserRange);
    }

    /// Row 5: dist-tag `@latest` → resolved is stable → caret default.
    #[test]
    fn row5_dist_tag_latest_stable_caret_default() {
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::DistTag("latest".into()),
            &v("4.3.6"),
            SaveFlags::default(),
            SaveConfig::default(),
        );
        assert_eq!(decision.spec_to_write, "^4.3.6");
        assert_eq!(decision.reason, SaveSpecReason::DefaultCaret);
    }

    /// Row 6a: bare install resolving to a prerelease → exact (safety).
    #[test]
    fn row6_bare_prerelease_resolves_exact() {
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::Bare,
            &v("19.0.0-rc.1"),
            SaveFlags::default(),
            SaveConfig::default(),
        );
        assert_eq!(decision.spec_to_write, "19.0.0-rc.1");
        assert_eq!(decision.reason, SaveSpecReason::PrereleaseExactSafety);
    }

    /// Row 6b: dist-tag `@beta` resolves to a prerelease → exact.
    #[test]
    fn row6_dist_tag_beta_prerelease_exact() {
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::DistTag("beta".into()),
            &v("4.4.0-beta.2"),
            SaveFlags::default(),
            SaveConfig::default(),
        );
        assert_eq!(decision.spec_to_write, "4.4.0-beta.2");
        assert_eq!(decision.reason, SaveSpecReason::PrereleaseExactSafety);
    }

    /// Row 7: `--exact` flag on a bare install → exact resolved.
    #[test]
    fn row7_flag_exact_bare() {
        let flags = SaveFlags {
            exact: true,
            ..Default::default()
        };
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::Bare,
            &v("4.3.6"),
            flags,
            SaveConfig::default(),
        );
        assert_eq!(decision.spec_to_write, "4.3.6");
        assert_eq!(decision.reason, SaveSpecReason::FlagExact);
    }

    /// Row 8: `--tilde` flag on a bare install → tilde resolved.
    #[test]
    fn row8_flag_tilde_bare() {
        let flags = SaveFlags {
            tilde: true,
            ..Default::default()
        };
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::Bare,
            &v("4.3.6"),
            flags,
            SaveConfig::default(),
        );
        assert_eq!(decision.spec_to_write, "~4.3.6");
        assert_eq!(decision.reason, SaveSpecReason::FlagTilde);
    }

    /// Row 9: config `save-prefix='^'` is honored on bare installs.
    /// (Tilde here distinguishes config-driven from default-driven, since
    /// the default also produces caret.)
    #[test]
    fn row9_config_save_prefix_tilde_honored_on_bare() {
        let config = SaveConfig {
            save_prefix: Some(SavePrefix::Tilde),
            save_exact: false,
        };
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::Bare,
            &v("4.3.6"),
            SaveFlags::default(),
            config,
        );
        assert_eq!(decision.spec_to_write, "~4.3.6");
        assert_eq!(decision.reason, SaveSpecReason::ConfigSavePrefix);
    }

    /// Row 10: config `save-exact=true` overrides the default caret.
    #[test]
    fn row10_config_save_exact_overrides_default() {
        let config = SaveConfig {
            save_prefix: None,
            save_exact: true,
        };
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::Bare,
            &v("4.3.6"),
            SaveFlags::default(),
            config,
        );
        assert_eq!(decision.spec_to_write, "4.3.6");
        assert_eq!(decision.reason, SaveSpecReason::ConfigSaveExact);
    }

    /// Row 11: explicit user spec beats config and flags.
    /// `lpm install zod@^4.3.0 --exact` with `save-exact=true` config →
    /// still saves `^4.3.0` because the explicit user spec wins everything.
    #[test]
    fn row11_explicit_spec_beats_flags_and_config() {
        let flags = SaveFlags {
            exact: true,
            ..Default::default()
        };
        let config = SaveConfig {
            save_prefix: Some(SavePrefix::Caret),
            save_exact: true,
        };
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::Range("^4.3.0".into()),
            &v("4.3.6"),
            flags,
            config,
        );
        assert_eq!(decision.spec_to_write, "^4.3.0");
        assert_eq!(decision.reason, SaveSpecReason::PreservedUserRange);
    }

    /// Row 13: `0.x` bare install still gets a caret prefix.
    /// explicitly does NOT diverge from the npm/pnpm convention here.
    #[test]
    fn row13_zerox_bare_caret() {
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::Bare,
            &v("0.12.29"),
            SaveFlags::default(),
            SaveConfig::default(),
        );
        assert_eq!(decision.spec_to_write, "^0.12.29");
        assert_eq!(decision.reason, SaveSpecReason::DefaultCaret);
    }

    // ─── Precedence tests ───────────────────────────────────────

    /// `--exact` flag beats `--save-prefix` config (CLI > config).
    #[test]
    fn flag_exact_beats_config_save_prefix() {
        let flags = SaveFlags {
            exact: true,
            ..Default::default()
        };
        let config = SaveConfig {
            save_prefix: Some(SavePrefix::Caret),
            save_exact: false,
        };
        let decision =
            decide_saved_dependency_spec(&UserSaveIntent::Bare, &v("4.3.6"), flags, config);
        assert_eq!(decision.spec_to_write, "4.3.6");
        assert_eq!(decision.reason, SaveSpecReason::FlagExact);
    }

    /// `--tilde` flag beats `save-exact=true` config.
    #[test]
    fn flag_tilde_beats_config_save_exact() {
        let flags = SaveFlags {
            tilde: true,
            ..Default::default()
        };
        let config = SaveConfig {
            save_prefix: None,
            save_exact: true,
        };
        let decision =
            decide_saved_dependency_spec(&UserSaveIntent::Bare, &v("4.3.6"), flags, config);
        assert_eq!(decision.spec_to_write, "~4.3.6");
        assert_eq!(decision.reason, SaveSpecReason::FlagTilde);
    }

    /// `--save-prefix '~'` flag works for bare installs.
    #[test]
    fn flag_save_prefix_tilde_bare() {
        let flags = SaveFlags {
            save_prefix: Some(SavePrefix::Tilde),
            ..Default::default()
        };
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::Bare,
            &v("4.3.6"),
            flags,
            SaveConfig::default(),
        );
        assert_eq!(decision.spec_to_write, "~4.3.6");
        assert_eq!(decision.reason, SaveSpecReason::FlagSavePrefix);
    }

    /// Prerelease-exact safety sits ABOVE config: a forgotten
    /// `save-prefix = "^"` config must NOT auto-widen a prerelease.
    #[test]
    fn prerelease_exact_safety_overrides_config_save_prefix() {
        let config = SaveConfig {
            save_prefix: Some(SavePrefix::Caret),
            save_exact: false,
        };
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::Bare,
            &v("19.0.0-rc.1"),
            SaveFlags::default(),
            config,
        );
        assert_eq!(decision.spec_to_write, "19.0.0-rc.1");
        assert_eq!(decision.reason, SaveSpecReason::PrereleaseExactSafety);
    }

    /// Explicit `--tilde` flag wins over the prerelease-exact default,
    /// because per-command flags are higher precedence than safety defaults.
    /// The user explicitly opted in to widening for THIS install.
    #[test]
    fn flag_tilde_overrides_prerelease_exact_safety() {
        let flags = SaveFlags {
            tilde: true,
            ..Default::default()
        };
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::Bare,
            &v("19.0.0-rc.1"),
            flags,
            SaveConfig::default(),
        );
        assert_eq!(decision.spec_to_write, "~19.0.0-rc.1");
        assert_eq!(decision.reason, SaveSpecReason::FlagTilde);
    }

    // ─── Wildcard + workspace short-circuits ────────────────────

    /// Explicit `@*` is preserved verbatim regardless of resolved/flags/config.
    #[test]
    fn explicit_wildcard_preserved_verbatim() {
        let flags = SaveFlags {
            exact: true,
            ..Default::default()
        };
        let config = SaveConfig {
            save_prefix: Some(SavePrefix::Caret),
            save_exact: true,
        };
        let decision =
            decide_saved_dependency_spec(&UserSaveIntent::Wildcard, &v("4.3.6"), flags, config);
        assert_eq!(decision.spec_to_write, "*");
        assert_eq!(decision.reason, SaveSpecReason::PreservedUserWildcard);
    }

    /// Workspace protocol is preserved verbatim, regardless of everything.
    #[test]
    fn workspace_protocol_preserved_verbatim() {
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::Workspace("workspace:^".into()),
            &v("1.5.0"),
            SaveFlags::default(),
            SaveConfig::default(),
        );
        assert_eq!(decision.spec_to_write, "workspace:^");
        assert_eq!(decision.reason, SaveSpecReason::PreservedWorkspace);
    }

    /// Even with `--exact` and config overrides, workspace deps are preserved.
    #[test]
    fn workspace_protocol_ignores_flags_and_config() {
        let flags = SaveFlags {
            exact: true,
            ..Default::default()
        };
        let config = SaveConfig {
            save_prefix: Some(SavePrefix::Caret),
            save_exact: true,
        };
        let decision = decide_saved_dependency_spec(
            &UserSaveIntent::Workspace("workspace:*".into()),
            &v("1.5.0"),
            flags,
            config,
        );
        assert_eq!(decision.spec_to_write, "workspace:*");
        assert_eq!(decision.reason, SaveSpecReason::PreservedWorkspace);
    }

    #[test]
    fn repeated_specs_keep_first_order_and_scoped_local_names() {
        let specs = [
            "@scope/first",
            "second@1.0.0",
            "@scope/first@",
            "second@1.0.0",
        ]
        .map(str::to_owned);
        assert_eq!(
            normalize_explicit_package_specs(&specs).unwrap(),
            ["@scope/first", "second@1.0.0"]
        );
        let conflict = ["@scope/first@1.0.0", "@scope/first@2.0.0"].map(str::to_owned);
        assert!(matches!(
            normalize_explicit_package_specs(&conflict),
            Err(LpmError::Usage {
                kind: lpm_common::UsageKind::ArgumentConflict,
                ..
            })
        ));
    }

    #[test]
    fn source_tokens_are_not_interpreted_as_registry_tags() {
        for token in [
            "npm:real@1.0.0",
            "npm:@scope/real@1.0.0",
            "npm:",
            "jsr:@scope/real",
            "file:./local",
            "file:",
            "link:../local",
            "git+https://example.com/repo.git",
            "github:owner/repo",
            "owner/repo",
            "https://example.com/package.tgz",
            "https:invalid",
            "catalog:",
            "catalog:ui",
            "../local",
            "./local",
            "/tmp/local.tgz",
            r"..\local",
        ] {
            assert!(
                parse_user_save_intent(&format!("local@{token}")).is_err(),
                "{token}"
            );
        }
        for tag in ["latest", "next", "beta", "qa-2026", ".beta"] {
            assert_eq!(
                parse_user_save_intent(&format!("local@{tag}")).unwrap().1,
                UserSaveIntent::DistTag(tag.into())
            );
        }
        assert_eq!(
            parse_user_save_intent("@scope/local@workspace:*")
                .unwrap()
                .1,
            UserSaveIntent::Workspace("workspace:*".into())
        );
    }

    // ─── SavePrefix::parse_value ────────────────────────────────

    #[test]
    fn save_prefix_parse_caret() {
        assert_eq!(SavePrefix::parse_value("^").unwrap(), SavePrefix::Caret);
    }

    #[test]
    fn save_prefix_parse_tilde() {
        assert_eq!(SavePrefix::parse_value("~").unwrap(), SavePrefix::Tilde);
    }

    #[test]
    fn save_prefix_parse_empty() {
        assert_eq!(SavePrefix::parse_value("").unwrap(), SavePrefix::Empty);
    }

    #[test]
    fn save_prefix_parse_rejects_wildcard_with_a_bare_message() {
        let msg = SavePrefix::parse_value("*").unwrap_err();
        assert!(
            msg.starts_with("save-prefix '*' is not allowed"),
            "expected a bare wildcard rejection message, got: {msg}"
        );
    }

    #[test]
    fn save_prefix_parse_rejects_other_garbage() {
        assert!(SavePrefix::parse_value(">=").is_err());
        assert!(SavePrefix::parse_value("foo").is_err());
    }

    #[test]
    fn parse_user_save_intent_rejects_non_registry_sources_with_valid_manifest_guidance() {
        for (spec, expected_snippet) in [
            ("../lib", r#""file:../lib""#),
            ("./lib", r#""file:./lib""#),
            ("/abs/path/lib", r#""file:/abs/path/lib""#),
            ("file:../lib", r#""file:../lib""#),
            ("link:../lib", r#""link:../lib""#),
            ("./pkg.tgz", r#""file:./pkg.tgz""#),
            ("pkg.tgz", r#""file:pkg.tgz""#),
            ("foo.tar.gz", r#""file:foo.tar.gz""#),
            ("owner/repo", r#""owner/repo""#),
            ("owner/repo#main", r#""owner/repo#main""#),
            ("github:owner/repo", r#""github:owner/repo""#),
            (
                "git+https://github.com/owner/repo.git",
                r#""git+https://github.com/owner/repo.git""#,
            ),
            (
                "ssh://git@github.com/owner/repo.git",
                r#""git+https://github.com/owner/repo.git""#,
            ),
            (
                "git+ssh://git@github.com/owner/repo.git#v1.2.3",
                r#""git+https://github.com/owner/repo.git#v1.2.3""#,
            ),
            (
                "git@github.com:owner/repo.git",
                r#""git+https://github.com/owner/repo.git""#,
            ),
            (
                "git@github.com:owner/repo.git#main",
                r#""git+https://github.com/owner/repo.git#main""#,
            ),
            (
                "https://example.com/pkg.tgz",
                r#""https://example.com/pkg.tgz""#,
            ),
            (r"..\lib", r#""file:..\\lib""#),
            (r"C:\path\to\lib", r#""file:C:\\path\\to\\lib""#),
        ] {
            let err = parse_user_save_intent(spec)
                .expect_err(&format!("CLI spec '{spec}' must be rejected"));
            let msg = err.to_string();
            assert!(
                msg.contains("package.json") && msg.contains(expected_snippet),
                "rejection for '{spec}' must contain {expected_snippet}: {msg}"
            );
            assert!(
                !msg.contains(r#""git+ssh://"#),
                "rejection for '{spec}' must never suggest unsupported git+ssh URL: {msg}"
            );
        }

        for non_github_ssh in [
            "git@gitlab.com:owner/repo.git",
            "ssh://git@gitlab.com/owner/repo.git",
            "git+ssh://git@internal.example/team/repo.git#main",
        ] {
            let err = parse_user_save_intent(non_github_ssh)
                .expect_err(&format!("SSH spec '{non_github_ssh}' must be rejected"));
            let msg = err.to_string();
            assert!(
                msg.contains("not supported") && !msg.contains(r#""git+ssh://"#),
                "non-GitHub SSH spec '{non_github_ssh}' must state SSH is unsupported without suggesting git+ssh: {msg}"
            );
        }

        let portal_err = parse_user_save_intent("portal:../lib")
            .unwrap_err()
            .to_string();
        assert!(
            portal_err.contains("not supported") && portal_err.contains(r#""file:../lib""#),
            "{portal_err}"
        );

        for redacted_portal in [
            "portal:../@scope/pkg",
            "portal:a@b",
            "portal:../lib?x",
            "portal:../lib#v1",
        ] {
            let project_err = parse_user_save_intent(redacted_portal)
                .expect_err(&format!(
                    "project portal spec '{redacted_portal}' must fail"
                ))
                .to_string();
            assert!(
                project_err.contains("not supported") && project_err.contains(r#""file:<path>""#),
                "redacted portal spec '{redacted_portal}' must fall back to generic file guidance: {project_err}"
            );

            let global_err = super::parse_global_save_intent(redacted_portal)
                .expect_err(&format!("global portal spec '{redacted_portal}' must fail"))
                .to_string();
            assert!(
                !global_err.contains("package.json") && global_err.contains("global"),
                "global portal spec '{redacted_portal}' must not panic or mention package.json: {global_err}"
            );
        }

        let patch_err = parse_user_save_intent("patch:foo@1.0.0")
            .unwrap_err()
            .to_string();
        assert!(
            patch_err.contains("not supported") && patch_err.contains("lpm patch"),
            "{patch_err}"
        );

        let tilde_err = parse_user_save_intent("~/lib").unwrap_err().to_string();
        assert!(
            tilde_err.contains("without `~`") && !tilde_err.contains("file:~/lib"),
            "{tilde_err}"
        );

        for malformed_scoped in ["@scope/pkg/subdir", "@scope", "@scope/", "@/pkg"] {
            let err = parse_user_save_intent(malformed_scoped).expect_err(&format!(
                "malformed scoped spec '{malformed_scoped}' must fail"
            ));
            assert!(
                err.to_string().contains("@scope/name"),
                "unexpected error for '{malformed_scoped}': {err}"
            );
        }

        let global_err = super::parse_global_save_intent("./tool")
            .unwrap_err()
            .to_string();
        assert!(
            !global_err.contains("package.json") && global_err.contains("global"),
            "global install rejection must not tell users to edit package.json: {global_err}"
        );
    }

    #[test]
    fn classify_cli_source_spec_accepts_local_tarball_remote_and_github_sources() {
        use super::{CliSourceSpec, classify_cli_source_spec};

        assert_eq!(classify_cli_source_spec("zod").unwrap(), None);
        assert_eq!(classify_cli_source_spec("zod@^4.0.0").unwrap(), None);
        assert_eq!(classify_cli_source_spec("@scope/pkg@1.0.0").unwrap(), None);

        assert_eq!(
            classify_cli_source_spec("../lib").unwrap(),
            Some(CliSourceSpec::Local {
                raw_path: "../lib".into(),
                is_link: false,
            })
        );
        assert_eq!(
            classify_cli_source_spec("./pkg.tgz").unwrap(),
            Some(CliSourceSpec::Local {
                raw_path: "./pkg.tgz".into(),
                is_link: false,
            })
        );
        assert_eq!(
            classify_cli_source_spec("pkg.tar.gz").unwrap(),
            Some(CliSourceSpec::Local {
                raw_path: "pkg.tar.gz".into(),
                is_link: false,
            })
        );
        assert_eq!(
            classify_cli_source_spec("file:../lib").unwrap(),
            Some(CliSourceSpec::Local {
                raw_path: "../lib".into(),
                is_link: false,
            })
        );
        assert_eq!(
            classify_cli_source_spec("link:../lib").unwrap(),
            Some(CliSourceSpec::Local {
                raw_path: "../lib".into(),
                is_link: true,
            })
        );
        assert_eq!(
            classify_cli_source_spec("https://example.com/pkg.tgz#sha512-abc").unwrap(),
            Some(CliSourceSpec::RemoteTarball {
                manifest_spec: "https://example.com/pkg.tgz#sha512-abc".into(),
                url: "https://example.com/pkg.tgz".into(),
                integrity: Some("sha512-abc".into()),
            })
        );
        assert_eq!(
            classify_cli_source_spec("owner/repo#v1.2.3").unwrap(),
            Some(CliSourceSpec::GitHub {
                manifest_spec: "github:owner/repo#v1.2.3".into(),
                url: "git+https://github.com/owner/repo.git".into(),
                refspec: Some("v1.2.3".into()),
            })
        );
        assert_eq!(
            classify_cli_source_spec("github:owner/repo").unwrap(),
            Some(CliSourceSpec::GitHub {
                manifest_spec: "github:owner/repo".into(),
                url: "git+https://github.com/owner/repo.git".into(),
                refspec: None,
            })
        );
        assert_eq!(
            classify_cli_source_spec("https://github.com/owner/repo.git#main").unwrap(),
            Some(CliSourceSpec::GitHub {
                manifest_spec: "git+https://github.com/owner/repo.git#main".into(),
                url: "git+https://github.com/owner/repo.git".into(),
                refspec: Some("main".into()),
            })
        );
        assert_eq!(
            classify_cli_source_spec("https://github.com/owner/repo#v1.0.0").unwrap(),
            Some(CliSourceSpec::GitHub {
                manifest_spec: "git+https://github.com/owner/repo.git#v1.0.0".into(),
                url: "git+https://github.com/owner/repo.git".into(),
                refspec: Some("v1.0.0".into()),
            })
        );
        assert_eq!(
            classify_cli_source_spec("https://github.com:8443/owner/pkg.tgz").unwrap(),
            Some(CliSourceSpec::RemoteTarball {
                manifest_spec: "https://github.com:8443/owner/pkg.tgz".into(),
                url: "https://github.com:8443/owner/pkg.tgz".into(),
                integrity: None,
            })
        );

        for rejected in [
            "https://github.com:8443/owner/repo",
            "portal:../lib",
            "portal:user:pass@host/repo",
            "patch:foo@1.0.0",
            "~/lib",
            "https://user:pass@example.com/pkg.tgz",
            "https://example.com/pkg.tgz?token=secret-value",
            "https://example.com/pkg.tgz?X-Amz-Signature=deadbeef",
            "gitlab:owner/repo",
            "bitbucket:owner/repo",
            "git@github.com:owner/repo.git",
            "ssh://git@github.com/owner/repo.git",
            "npm:lodash@^4.17.21",
            "jsr:@std/path",
            "catalog:",
            "workspace:*",
        ] {
            let err = classify_cli_source_spec(rejected)
                .expect_err(&format!("expected '{rejected}' to be rejected"));
            assert!(
                !err.to_string().contains("secret-value") && !err.to_string().contains("deadbeef"),
                "rejection for '{rejected}' must not leak query secret: {err}"
            );
        }

        // Regression guard: credential-like portal: specs must not panic in either parser.
        assert!(parse_user_save_intent("portal:user:pass@host/repo").is_err());

        // Windows reserved device names must be rejected at discovery.
        assert!(super::validate_discovered_source_package_name("CON").is_err());
        assert!(super::validate_discovered_source_package_name("COM1").is_err());

        // Conflict error redacts URL credentials.
        let first = super::PreparedPackageSpec::from_source(
            "https://user:topsecret@example.com/a.tgz".into(),
            "dup-pkg".into(),
            "https://example.com/a.tgz".into(),
            super::PreparedSourceKind::RemoteTarball,
        )
        .unwrap();
        let second = super::PreparedPackageSpec::from_source(
            "https://user:othersecret@example.com/b.tgz".into(),
            "dup-pkg".into(),
            "https://example.com/b.tgz".into(),
            super::PreparedSourceKind::RemoteTarball,
        )
        .unwrap();
        let conflict = super::normalize_prepared_package_specs(&[first, second]).unwrap_err();
        let msg = conflict.to_string();
        assert!(
            !msg.contains("topsecret") && !msg.contains("othersecret"),
            "conflict error must redact URL credentials: {msg}"
        );
    }

    #[test]
    fn package_spec_rejects_whitespace_in_package_name_locally() {
        for bad in ["ms @2", " ms@2", "my pkg@1.0.0"] {
            let err = parse_save_intent(bad).unwrap_err();
            let lpm_err = err.into_usage();
            assert_eq!(
                lpm_err.error_code(),
                "invalid_package_name",
                "{bad}: {lpm_err}"
            );
            assert!(
                lpm_err.to_string().contains("whitespace"),
                "{bad}: {lpm_err}"
            );
        }
    }
}
