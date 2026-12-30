//! Manifest specifier classifier.
//!
//! Single classifier site so the resolver, manifest reader, and manifest
//! writer all agree on what each specifier shape means. Centralization
//! closes the back door where a new shape could land without going through
//! the parser and silently slip through.
//!
//! ## Recognized shapes (priority order — first match wins)
//!
//! | Form                                | Variant                                       |
//! |-------------------------------------|-----------------------------------------------|
//! | `""`, `"*"`, `"latest"`, `"^1.2.3"` | [`Specifier::SemverRange`]                    |
//! | `npm:<target>@<range>`              | [`Specifier::NpmAlias`]                       |
//! | `jsr:@scope/name[@range]`           | [`Specifier::NpmAlias`] to `@jsr/scope__name` |
//! | `workspace:<rest>`                  | [`Specifier::Workspace`]                      |
//! | `git+<url>[#refspec]`               | [`Specifier::Git`]                            |
//! | `git://<url>[#refspec]`             | [`Specifier::Git`] (URL gets `git+` prefix)   |
//! | `github:user/repo[#ref]`            | [`Specifier::Git`] (expanded to canonical)    |
//! | `gist:<id>[#ref]`                   | [`Specifier::Git`] (expanded)                 |
//! | `bitbucket:user/repo[#ref]`         | [`Specifier::Git`] (expanded)                 |
//! | `gitlab:user/repo[#ref]`            | [`Specifier::Git`] (expanded)                 |
//! | bare `user/repo[#ref]`              | [`Specifier::Git`] (expanded as `github:`)    |
//! | `https?://<url>[#sri]`              | [`Specifier::Tarball`]                        |
//! | `file:<path>`                       | [`Specifier::File`] (Tarball/Directory pre-stat) |
//! | `link:<path>`                       | [`Specifier::Link`]                           |
//! | else, parses as semver              | [`Specifier::SemverRange`]                    |
//!
//! `Specifier::File` cannot decide tarball-vs-directory at parse
//! time — that requires a filesystem stat and the path may not even
//! exist when the manifest is read (e.g., during cold install).
//! The resolver disambiguates post-resolve when it has access to the
//! filesystem.

use std::borrow::Cow;
use std::fmt;

/// Classified dependency specifier from a manifest's `dependencies`,
/// `devDependencies`, etc.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Specifier {
    /// Plain semver range or dist-tag — `^1.2.3`, `~1.0`, `1.2.3`,
    /// `>=1.0 <2.0`, `*`, `latest`. The string is preserved verbatim;
    /// classification into a [`crate::ranges::NpmRange`] happens
    /// downstream.
    SemverRange(String),
    /// `npm:<target>@<range>` — install `<target>` under a local alias.
    NpmAlias { target: String, range: String },
    /// `workspace:<rest>` — `*`, `^`, `~`, or any explicit range.
    /// Resolution happens in `lpm-workspace`; the string after the
    /// `workspace:` prefix is preserved here verbatim.
    Workspace(String),
    /// Remote HTTPS tarball. `integrity` is populated when the URL
    /// has an SRI suffix (`https://e.com/foo.tgz#sha512-...`); the
    /// manifest may also omit it (lockfile then carries
    /// trust-on-first-use under the permissive default; v1 strict
    /// mode requires manifest-declared integrity).
    Tarball {
        url: String,
        integrity: Option<String>,
    },
    /// `file:<path>` — could be a local tarball OR a local directory.
    /// Pre-stat: the resolver disambiguates after touching the
    /// filesystem.
    File { path: String },
    /// `link:<path>` — yarn/pnpm-style symlinked directory dep.
    /// Always a directory; never a tarball.
    Link { path: String },
    /// Git source. URL is normalized to npm-canonical `git+…` form
    /// regardless of input shape (shorthand, bare `user/repo`,
    /// `git://`, etc.). `refspec` is the post-`#` fragment when
    /// present (`#main`, `#v1.2.3`, `#abc123`, `#semver:^1.2.3`).
    Git {
        url: String,
        refspec: Option<String>,
    },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SpecifierParseError {
    #[error("npm: alias has empty target: {0:?}")]
    NpmAliasEmptyTarget(String),
    #[error("file: specifier has empty path")]
    FileEmptyPath,
    #[error("link: specifier has empty path")]
    LinkEmptyPath,
    #[error("git specifier has empty URL")]
    GitEmptyUrl,
    #[error("host shorthand has empty body: {0:?}")]
    HostShorthandEmptyBody(String),
    #[error("host shorthand is not user/repo shape: {0:?}")]
    HostShorthandInvalidShape(String),
    #[error("JSR package names must include a scope")]
    JsrMissingScope,
    #[error("invalid JSR package name '{pkg_name}'")]
    InvalidJsrPackageName { pkg_name: String },
    #[error("JSR specifier '{specifier}' is missing a package name")]
    JsrMissingPackageName { specifier: String },
    /// Input has a colon-shaped prefix that doesn't match any known
    /// protocol. Earlier parser behavior fell through to
    /// SemverRange and produced a confusing downstream node_semver
    /// error; this surfaces the actual problem at the parser boundary
    /// with the supported set + a close-match suggestion when one
    /// exists (Levenshtein ≤ 2).
    #[error(
        "unknown package specifier protocol '{prefix}'. {}{}",
        SUPPORTED_PROTOCOLS,
        protocol_suggestion(suggestion.as_deref())
    )]
    UnknownProtocol {
        prefix: String,
        suggestion: Option<String>,
    },
    /// Input looks like a Windows drive-letter path
    /// (`C:\foo`, `c:/bar`). npm-style manifests express path
    /// dependencies via the `file:` prefix even on Windows; raw drive
    /// letters would otherwise hit the unknown-protocol path with
    /// `C` / `c` as the prefix, which masks the actual fix.
    #[error("Windows drive-letter path '{0}' — {hint}", hint = WINDOWS_PATH_HINT)]
    WindowsDriveLetterPath(String),
    /// Home-relative `~/` paths are not expanded in `package.json`.
    #[error(
        "local path '{0}' uses `~`, which is not expanded in `package.json`; pass a relative or absolute path instead"
    )]
    UnsupportedTildePath(String),
}

const SUPPORTED_PROTOCOLS: &str = "Supported: npm:, jsr:, workspace:, file:, link:, catalog:, \
     git+http(s)://, git+ssh://, git+file://, git://, github:, gitlab:, bitbucket:, gist:, \
     http(s)://, or bare semver/dist-tag.";

const WINDOWS_PATH_HINT: &str = "declare path dependencies via the `file:` prefix \
     (e.g. `file:./relative` or `file:C:/absolute`)";

fn protocol_suggestion(suggestion: Option<&str>) -> String {
    suggestion.map_or_else(String::new, |prefix| format!(" Did you mean '{prefix}:'?"))
}

impl SpecifierParseError {
    /// What is wrong with the specifier, without repeating any of it: a
    /// specifier can hold a URL's credentials, so a message shows it beside
    /// this through [`crate::spec_without_url_secrets`].
    pub fn reason(&self) -> Cow<'static, str> {
        match self {
            Self::NpmAliasEmptyTarget(_) => Cow::Borrowed("npm: alias has empty target"),
            Self::FileEmptyPath
            | Self::LinkEmptyPath
            | Self::GitEmptyUrl
            | Self::JsrMissingScope => Cow::Owned(self.to_string()),
            Self::HostShorthandEmptyBody(_) => Cow::Borrowed("host shorthand has empty body"),
            Self::HostShorthandInvalidShape(_) => {
                Cow::Borrowed("host shorthand is not user/repo shape")
            }
            Self::InvalidJsrPackageName { .. } => Cow::Borrowed("invalid JSR package name"),
            Self::JsrMissingPackageName { .. } => {
                Cow::Borrowed("JSR specifier is missing a package name")
            }
            Self::UnknownProtocol { suggestion, .. } => Cow::Owned(format!(
                "unknown package specifier protocol. {SUPPORTED_PROTOCOLS}{}",
                protocol_suggestion(suggestion.as_deref())
            )),
            Self::WindowsDriveLetterPath(_) => {
                Cow::Owned(format!("Windows drive-letter path — {WINDOWS_PATH_HINT}"))
            }
            Self::UnsupportedTildePath(_) => Cow::Borrowed(
                "local path uses `~`, which is not expanded in `package.json`; pass a relative or absolute path instead",
            ),
        }
    }
}

/// Returns true when `s` is a bare local filesystem path without a `file:` prefix
/// (`./...`, `../...`, or `/...`).
#[inline]
pub fn is_bare_local_path(s: &str) -> bool {
    s.starts_with("./") || s.starts_with("../") || s.starts_with('/')
}

/// Returns the local filesystem path for an explicit `file:<path>` specifier
/// or a bare relative/absolute local path (`./`, `../`, `/`).
#[inline]
pub fn local_file_specifier_path(spec: &str) -> Option<&str> {
    let trimmed = spec.trim();
    if let Some(rest) = trimmed.strip_prefix("file:") {
        return (!rest.is_empty()).then_some(rest);
    }
    is_bare_local_path(trimmed).then_some(trimmed)
}

impl Specifier {
    /// Classify a manifest specifier string.
    ///
    /// Whitespace is trimmed. Empty / `*` / `latest` are treated as
    /// the wildcard semver range.
    pub fn parse(input: &str) -> Result<Self, SpecifierParseError> {
        let s = input.trim();

        // Empty + universal wildcards collapse to `*`.
        if s.is_empty() || s == "*" || s == "latest" {
            return Ok(Specifier::SemverRange("*".into()));
        }

        // npm:<target>@<range>
        if let Some(rest) = s.strip_prefix("npm:") {
            return parse_npm_alias_inline(rest);
        }

        // jsr:@scope/name[@range] -> npm:@jsr/scope__name@range
        if let Some(spec) = parse_jsr_specifier(s, None)? {
            return Ok(Specifier::NpmAlias {
                target: spec.npm_pkg_name,
                range: jsr_range_or_wildcard(spec.version_selector),
            });
        }

        // workspace:<rest>
        if let Some(rest) = s.strip_prefix("workspace:") {
            return Ok(Specifier::Workspace(rest.to_string()));
        }

        // git+… — preserve the prefix in the URL (npm canonical form).
        if let Some(after_prefix) = s.strip_prefix("git+") {
            let (url_no_prefix, refspec) = split_git_hash(after_prefix);
            if url_no_prefix.is_empty() {
                return Err(SpecifierParseError::GitEmptyUrl);
            }
            return Ok(Specifier::Git {
                url: format!("git+{url_no_prefix}"),
                refspec,
            });
        }

        // git://<url> — promote to `git+git://...` for canonical form.
        if s.starts_with("git://") {
            let (url, refspec) = split_git_hash(s);
            return Ok(Specifier::Git {
                url: format!("git+{url}"),
                refspec,
            });
        }

        // host shorthand: github:, gist:, bitbucket:, gitlab:
        if let Some(spec) = parse_host_shorthand(s)? {
            return Ok(spec);
        }

        // https://, http:// → Git (when `.git` or bare GitHub `owner/repo` URL) or Tarball
        if s.starts_with("https://") || s.starts_with("http://") {
            let (url, fragment) = split_at_hash(s);
            if is_http_git_url(url, fragment.as_deref()) {
                let normalized_url = url.trim_end_matches('/');
                return Ok(Specifier::Git {
                    url: format!("git+{normalized_url}"),
                    refspec: fragment.and_then(|f| match normalize_yarn_git_fragment(&f) {
                        Ok(value) => value,
                        Err(_) => Some(f),
                    }),
                });
            }
            // Treat fragment as integrity only when it matches a known
            // SRI algo prefix; otherwise leave it on the URL.
            let (final_url, integrity) = match fragment {
                Some(frag) if is_sri_fragment(&frag) => (url.to_string(), Some(frag)),
                Some(frag) => (format!("{url}#{frag}"), None),
                None => (url.to_string(), None),
            };
            return Ok(Specifier::Tarball {
                url: final_url,
                integrity,
            });
        }

        // file:<path>
        if let Some(rest) = s.strip_prefix("file:") {
            if rest.is_empty() {
                return Err(SpecifierParseError::FileEmptyPath);
            }
            return Ok(Specifier::File {
                path: rest.to_string(),
            });
        }

        // link:<path>
        if let Some(rest) = s.strip_prefix("link:") {
            if rest.is_empty() {
                return Err(SpecifierParseError::LinkEmptyPath);
            }
            return Ok(Specifier::Link {
                path: rest.to_string(),
            });
        }

        // Reject `~/` explicitly: home-relative tilde expansion is not supported in package.json.
        if s.starts_with("~/") {
            return Err(SpecifierParseError::UnsupportedTildePath(s.to_string()));
        }

        // Bare local paths (`./`, `../`, `/`) without an explicit `file:` prefix.
        if is_bare_local_path(s) {
            return Ok(Specifier::File {
                path: s.to_string(),
            });
        }

        // Bare `user/repo[#ref]` shorthand for github. Constraints to
        // disambiguate from semver: exactly one '/', both halves
        // non-empty, no spaces, no leading '@' (which would mean
        // a scoped npm package), and the LHS must NOT itself look
        // like a semver operator or version (`>=1.0/2.0` is not a
        // GitHub repo handle).
        if looks_like_github_shorthand(s) {
            return Ok(expand_github_shorthand(s));
        }

        // Catch colon-shaped protocol prefixes that none of the parser
        // arms above matched. Earlier parser behavior let `magic:bar`
        // and `filee:./foo` fall through to SemverRange and produced a
        // confusing downstream node_semver parse error; the guard
        // converts that into a clear `UnknownProtocol` at the parser
        // boundary with a close-match suggestion. Known-but-malformed
        // prefixes (e.g. `https:foo` without `//`) are left to fall
        // through — different bug, outside this guard's scope.
        if let Some(err) = detect_unknown_protocol(s) {
            return Err(err);
        }

        // Everything else: assume semver range. Validation against
        // node_semver happens in NpmRange::parse downstream; we just
        // capture the string verbatim. Specifier::parse never claims
        // the range is *valid* — only that it falls into the semver
        // bucket.
        Ok(Specifier::SemverRange(s.to_string()))
    }
}

/// Returns a human-readable kind label when `input` classifies as an exotic
/// (non-registry, non-workspace) dependency specifier such as git, tarball URL,
/// `file:`, or `link:`.
pub fn exotic_subdep_kind(input: &str) -> Option<&'static str> {
    fn classify(spec: &Specifier) -> Option<&'static str> {
        match spec {
            Specifier::Git { .. } => Some("git"),
            Specifier::Tarball { .. } => Some("tarball URL"),
            Specifier::File { .. } => Some("file:"),
            Specifier::Link { .. } => Some("link:"),
            Specifier::SemverRange(_) | Specifier::NpmAlias { .. } | Specifier::Workspace(_) => {
                None
            }
        }
    }

    match Specifier::parse(input).ok()? {
        Specifier::NpmAlias { range, .. } => Specifier::parse(&range)
            .ok()
            .and_then(|inner| classify(&inner)),
        other => classify(&other),
    }
}

// ── Unknown-protocol detection ──────────────────────────────────────────────

/// Known protocol prefix tokens (the part before `:` only — `git+http`
/// etc. counts as one token here even though the parser dispatches on
/// the `git+` prefix and accepts arbitrary URL tails after).
///
/// Used by [`detect_unknown_protocol`] for two things:
/// 1. **Whitelist check** — if `prefix` matches one of these tokens
///    exactly, the parser's arms upstream should have matched. Reaching
///    the guard means a malformed-known-protocol shape (`https:foo` w/o
///    `//`) — outside this guard's scope, falls through to SemverRange.
/// 2. **Suggestion source** — `closest_known_prefix` returns the
///    Levenshtein-nearest entry within distance 2 for "did you mean".
///
/// Keep alphabetical so tie-breaking in `closest_known_prefix` is
/// deterministic.
const KNOWN_PROTOCOL_PREFIXES: &[&str] = &[
    "bitbucket",
    "catalog",
    "file",
    "gist",
    "git",
    "git+file",
    "git+git",
    "git+http",
    "git+https",
    "git+ssh",
    "github",
    "gitlab",
    "http",
    "https",
    "jsr",
    "link",
    "npm",
    "workspace",
];

/// Normalize a manifest dependency's `jsr:` specifier into the npm alias
/// shape consumed by the resolver.
///
/// Version-only JSR specs such as `"@std/path": "jsr:^1.1.0"` need the
/// dependency key to provide the package name. Non-JSR specs return
/// `Ok(None)` so callers can cheaply apply this to an entire dependency map.
pub fn normalize_jsr_dependency(
    dep_name: &str,
    raw_spec: &str,
) -> Result<Option<String>, SpecifierParseError> {
    let Some(spec) = parse_jsr_specifier(raw_spec.trim(), Some(dep_name))? else {
        return Ok(None);
    };
    Ok(Some(format!(
        "npm:{}@{}",
        spec.npm_pkg_name,
        jsr_range_or_wildcard(spec.version_selector)
    )))
}

fn detect_unknown_protocol(s: &str) -> Option<SpecifierParseError> {
    let colon = s.find(':')?;
    let prefix = &s[..colon];
    if prefix.is_empty() {
        return None;
    }

    // Windows drive-letter exemption — `C:\foo` / `c:/foo`.
    // Empty drive content (`C:`) without a separator falls through to
    // the protocol-shape check, which then rejects on the uppercase
    // leading char.
    if prefix.len() == 1
        && prefix
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        && let Some(rest) = s.get(colon + 1..)
        && (rest.starts_with('\\') || rest.starts_with('/'))
    {
        return Some(SpecifierParseError::WindowsDriveLetterPath(s.to_string()));
    }

    // Protocol shape — `^[a-z][a-z0-9+-]*$`. Anything else is not a
    // protocol prefix and the colon is incidental (e.g. a `:` inside a
    // future grammar extension or an oddly-shaped dist-tag).
    let first = prefix.chars().next()?;
    if !first.is_ascii_lowercase() {
        return None;
    }
    if !prefix
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '+' || c == '-')
    {
        return None;
    }

    // Known-but-didn't-match — out of scope for #2, fall through.
    if KNOWN_PROTOCOL_PREFIXES.contains(&prefix) {
        return None;
    }

    Some(SpecifierParseError::UnknownProtocol {
        prefix: format!("{prefix}:"),
        suggestion: closest_known_prefix(prefix),
    })
}

/// Levenshtein-nearest entry from [`KNOWN_PROTOCOL_PREFIXES`] within
/// edit distance 2. Returns the alphabetically-first prefix when
/// multiple share the minimum distance — array is kept sorted so the
/// natural iteration order is deterministic.
fn closest_known_prefix(input: &str) -> Option<String> {
    KNOWN_PROTOCOL_PREFIXES
        .iter()
        .map(|p| (*p, levenshtein(input, p)))
        .filter(|&(_, d)| d <= 2)
        .min_by_key(|&(_, d)| d)
        .map(|(p, _)| p.to_string())
}

/// Iterative Levenshtein edit distance with two rolling rows. Inputs are
/// short ASCII protocol prefixes (≤9 chars each in the workspace), so
/// the `Vec<char>` collect cost is negligible vs. handling UTF-8
/// boundaries manually.
fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0usize; b.len() + 1];
    for i in 1..=a.len() {
        curr[0] = i;
        for j in 1..=b.len() {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            curr[j] = std::cmp::min(
                std::cmp::min(prev[j] + 1, curr[j - 1] + 1),
                prev[j - 1] + cost,
            );
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

// ── Helpers ──────────────────────────────────────────────────────────────────

fn parse_npm_alias_inline(rest: &str) -> Result<Specifier, SpecifierParseError> {
    // npm:<target>@<range>. Scoped targets (`@types/node`) split on
    // the LAST '@' — same convention as parse_npm_alias in ranges.rs.
    if rest.is_empty() {
        return Err(SpecifierParseError::NpmAliasEmptyTarget(format!(
            "npm:{rest}"
        )));
    }
    let (target, range) = match rest.rfind('@') {
        // No '@' anywhere → bare target with implicit '*' range
        // (matches existing parse_npm_alias `npm:foo` → `*`).
        None => (rest, "*"),
        // Leading '@' (scope marker) with no second '@' → bare scoped
        // target, e.g. `npm:@types/node` → target=`@types/node`.
        Some(0) if !rest[1..].contains('@') => (rest, "*"),
        // Otherwise split: target = before LAST '@', range = after.
        // idx > 0 in this arm — Some(0) with `rest[1..].contains('@')`
        // can't happen because rfind would have returned the later '@'.
        Some(idx) => {
            let r = &rest[idx + 1..];
            (&rest[..idx], if r.is_empty() { "*" } else { r })
        }
    };
    Ok(Specifier::NpmAlias {
        target: target.to_string(),
        range: range.to_string(),
    })
}

struct JsrSpec {
    npm_pkg_name: String,
    version_selector: Option<String>,
}

fn parse_jsr_specifier(
    raw_specifier: &str,
    alias: Option<&str>,
) -> Result<Option<JsrSpec>, SpecifierParseError> {
    let Some(rest) = raw_specifier.strip_prefix("jsr:") else {
        return Ok(None);
    };

    if rest.starts_with('@') {
        let Some(last_at) = rest.rfind('@') else {
            return Err(SpecifierParseError::JsrMissingPackageName {
                specifier: rest.to_string(),
            });
        };
        if last_at == 0 {
            return Ok(Some(JsrSpec {
                npm_pkg_name: jsr_to_npm_package_name(rest)?,
                version_selector: None,
            }));
        }
        let jsr_pkg_name = &rest[..last_at];
        return Ok(Some(JsrSpec {
            npm_pkg_name: jsr_to_npm_package_name(jsr_pkg_name)?,
            version_selector: Some(rest[last_at + 1..].to_string()),
        }));
    }

    if rest.contains('@') {
        return Err(SpecifierParseError::JsrMissingScope);
    }

    let Some(alias) = alias.filter(|alias| !alias.is_empty()) else {
        return Err(SpecifierParseError::JsrMissingPackageName {
            specifier: rest.to_string(),
        });
    };

    Ok(Some(JsrSpec {
        npm_pkg_name: jsr_to_npm_package_name(alias)?,
        version_selector: Some(rest.to_string()),
    }))
}

fn jsr_to_npm_package_name(jsr_pkg_name: &str) -> Result<String, SpecifierParseError> {
    let Some(after_at) = jsr_pkg_name.strip_prefix('@') else {
        return Err(SpecifierParseError::JsrMissingScope);
    };
    if !is_valid_old_npm_package_name(jsr_pkg_name) {
        return Err(SpecifierParseError::InvalidJsrPackageName {
            pkg_name: jsr_pkg_name.to_string(),
        });
    }
    let Some((scope, name)) = after_at.split_once('/') else {
        return Err(SpecifierParseError::InvalidJsrPackageName {
            pkg_name: jsr_pkg_name.to_string(),
        });
    };
    Ok(format!("@jsr/{scope}__{name}"))
}

fn jsr_range_or_wildcard(version_selector: Option<String>) -> String {
    match version_selector {
        Some(selector) if !selector.is_empty() => selector,
        _ => "*".to_string(),
    }
}

fn is_valid_old_npm_package_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    if name.starts_with('.') || name.starts_with('-') || name.starts_with('_') {
        return false;
    }
    if name.trim() != name {
        return false;
    }
    if matches_ignore_ascii_case(name, "node_modules")
        || matches_ignore_ascii_case(name, "favicon.ico")
    {
        return false;
    }
    if is_url_friendly(name) {
        return true;
    }
    if let Some((scope, pkg)) = match_scoped_npm_name(name) {
        if pkg.starts_with('.') {
            return false;
        }
        return is_url_friendly(scope) && is_url_friendly(pkg);
    }
    false
}

fn matches_ignore_ascii_case(input: &str, target: &str) -> bool {
    input.len() == target.len()
        && input
            .bytes()
            .zip(target.bytes())
            .all(|(a, b)| a.eq_ignore_ascii_case(&b))
}

fn is_url_friendly(s: &str) -> bool {
    s.chars().all(|ch| {
        ch.is_ascii_alphanumeric()
            || matches!(ch, '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')')
    })
}

fn match_scoped_npm_name(name: &str) -> Option<(&str, &str)> {
    let rest = name.strip_prefix('@')?;
    let (scope, pkg) = rest.split_once('/')?;
    if scope.is_empty() || pkg.is_empty() || pkg.contains('/') {
        return None;
    }
    Some((scope, pkg))
}

fn parse_host_shorthand(s: &str) -> Result<Option<Specifier>, SpecifierParseError> {
    // (prefix, host) pairs for the host-shorthand schemes that
    // require user/repo shape (everything except gist).
    const HOSTS: &[(&str, &str)] = &[
        ("github:", "github.com"),
        ("bitbucket:", "bitbucket.org"),
        ("gitlab:", "gitlab.com"),
    ];
    for (prefix, host) in HOSTS {
        if let Some(body) = s.strip_prefix(prefix) {
            if body.is_empty() {
                return Err(SpecifierParseError::HostShorthandEmptyBody(s.to_string()));
            }
            let (path, refspec) = split_git_hash(body);
            // Symmetry with bare `user/repo`: prefixed forms must
            // also be exactly `user/repo` shape, not multi-segment paths.
            if !is_user_repo_shape(path) {
                return Err(SpecifierParseError::HostShorthandInvalidShape(
                    s.to_string(),
                ));
            }
            let canonical_path = strip_dot_git(path);
            return Ok(Some(Specifier::Git {
                url: format!("git+https://{host}/{canonical_path}.git"),
                refspec,
            }));
        }
    }
    // gist: body is a single ID, not user/repo. Still strip a
    // trailing `.git` so `gist:abc.git` doesn't double-suffix.
    if let Some(body) = s.strip_prefix("gist:") {
        if body.is_empty() {
            return Err(SpecifierParseError::HostShorthandEmptyBody(s.to_string()));
        }
        let (id, refspec) = split_git_hash(body);
        let canonical_id = strip_dot_git(id);
        return Ok(Some(Specifier::Git {
            url: format!("git+https://gist.github.com/{canonical_id}.git"),
            refspec,
        }));
    }
    Ok(None)
}

/// Structural check: is `s` a `user/repo` handle?
///
/// Used by both the bare-shorthand path (with an additional
/// bad-lead-char check at [`looks_like_github_shorthand`] to
/// disambiguate from semver) and the prefixed-shorthand path
/// (where the prefix already disambiguates). Path-handle char set
/// matches GitHub/GitLab/Bitbucket repo-name rules: ASCII
/// alphanumerics plus `-`, `_`, `.`.
///
/// Rejects halves that look like a version literal — `1.0/2.0` would
/// otherwise pass every char check (digits + `.`) and silently expand
/// to a github URL. `looks_like_version_literal` rejects all-digits-and-dots
/// strings so a typo like `1.0/2.0` falls through to the semver bucket
/// and gets a parse error downstream rather than a network fetch against
/// `github.com/1.0/2.0.git`.
fn is_user_repo_shape(s: &str) -> bool {
    let Some((lhs, rhs)) = s.split_once('/') else {
        return false;
    };
    if lhs.is_empty() || rhs.is_empty() {
        return false;
    }
    if rhs.contains('/') {
        return false;
    }
    let valid_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    if !lhs.chars().all(valid_char) || !rhs.chars().all(valid_char) {
        return false;
    }
    if looks_like_version_literal(lhs) || looks_like_version_literal(rhs) {
        return false;
    }
    true
}

/// True when `s` is composed entirely of ASCII digits and `.` —
/// i.e. shaped like a version literal (`1`, `1.0`, `1.0.0`,
/// `1.2.3.4`). Real GitHub/GitLab/Bitbucket repo handles also
/// permit `.` (e.g. `node.js`), but those always include at least
/// one alphabetic character. Used by [`is_user_repo_shape`] to
/// keep typo'd version strings out of the github-shorthand bucket.
fn looks_like_version_literal(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || c == '.')
}

fn looks_like_github_shorthand(s: &str) -> bool {
    // Bare `user/repo[#ref]` — `is_user_repo_shape` plus a
    // bad-leading-char check to keep `>=1.0/2.0` from being
    // misclassified as a github handle.
    let head = s.split_once('#').map_or(s, |(h, _)| h);
    let bad_lead = matches!(
        head.chars().next(),
        Some('@' | '>' | '<' | '=' | '~' | '^' | '.' | '/')
    );
    if bad_lead {
        return false;
    }
    is_user_repo_shape(head)
}

fn expand_github_shorthand(s: &str) -> Specifier {
    // Pre-validated by looks_like_github_shorthand; this is the
    // expansion step. Strip `.git` before re-adding so an input of
    // `foo/bar.git` doesn't canonicalize to `foo/bar.git.git`.
    let (path, refspec) = split_git_hash(s);
    let canonical_path = strip_dot_git(path);
    Specifier::Git {
        url: format!("git+https://github.com/{canonical_path}.git"),
        refspec,
    }
}

/// Strip a trailing `.git` if present. Used during host-shorthand
/// expansion so the canonicalized URL has exactly one `.git`
/// suffix regardless of whether the user wrote `foo/bar` or
/// `foo/bar.git`.
fn strip_dot_git(s: &str) -> &str {
    s.strip_suffix(".git").unwrap_or(s)
}

fn split_at_hash(s: &str) -> (&str, Option<String>) {
    match s.split_once('#') {
        Some((before, after)) if !after.is_empty() => (before, Some(after.to_string())),
        Some((before, _empty)) => (before, None),
        None => (s, None),
    }
}

fn split_git_hash(s: &str) -> (&str, Option<String>) {
    let (before, after) = split_at_hash(s);
    let normalized = after.and_then(|frag| match normalize_yarn_git_fragment(&frag) {
        Ok(value) => value,
        // Preserve malformed Yarn selector fragments verbatim so the GitHub
        // source resolver surfaces an explicit error naming the dependency.
        Err(_) => Some(frag),
    });
    (before, normalized)
}

/// Normalize Yarn-style Git URL fragments (`#commit=<rev>`, `#head=<ref>`,
/// `#tag=<tag>`, with optional `&`-separated parameters).
///
/// - Rejects empty selectors (`#commit=`, `#head=`, `#tag=`).
/// - Prefers `commit=` over `head=` / `tag=` regardless of parameter order.
/// - Preserves branch vs tag ref namespaces (`refs/heads/...` vs `refs/tags/...`).
/// - Preserves `workspace=<name>` verbatim so the GitHub resolver rejects it
///   with an actionable error naming the dependency.
pub fn normalize_yarn_git_fragment(raw: &str) -> Result<Option<String>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let has_yarn_param = trimmed.split('&').any(|part| {
        part.starts_with("commit=")
            || part.starts_with("head=")
            || part.starts_with("tag=")
            || part.starts_with("workspace=")
    });
    if !has_yarn_param {
        return Ok(Some(trimmed.to_string()));
    }
    if trimmed
        .split('&')
        .any(|part| part.starts_with("workspace="))
    {
        return Ok(Some(trimmed.to_string()));
    }
    let mut commit: Option<String> = None;
    let mut head: Option<String> = None;
    let mut tag: Option<String> = None;
    for part in trimmed.split('&') {
        if let Some(val) = part.strip_prefix("commit=") {
            let val = val.trim();
            if val.is_empty() {
                return Err("empty Yarn Git `#commit=` selector");
            }
            commit = Some(val.to_string());
        } else if let Some(val) = part.strip_prefix("head=") {
            let val = val.trim();
            if val.is_empty() {
                return Err("empty Yarn Git `#head=` selector");
            }
            head = Some(if val.starts_with("refs/") {
                val.to_string()
            } else {
                format!("refs/heads/{val}")
            });
        } else if let Some(val) = part.strip_prefix("tag=") {
            let val = val.trim();
            if val.is_empty() {
                return Err("empty Yarn Git `#tag=` selector");
            }
            tag = Some(if val.starts_with("refs/") {
                val.to_string()
            } else {
                format!("refs/tags/{val}")
            });
        }
    }
    Ok(commit.or(head).or(tag))
}

fn is_valid_github_path_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_http_git_url(url: &str, fragment: Option<&str>) -> bool {
    if fragment.is_some_and(is_sri_fragment) {
        return false;
    }
    let Some(after_scheme) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    if after_scheme.contains('?') {
        return false;
    }
    let Some((authority, path)) = after_scheme.split_once('/') else {
        return false;
    };
    let trimmed_path = path.trim_end_matches('/');
    if let Some(stem) = trimmed_path.strip_suffix(".git") {
        let last = stem.rsplit('/').next().unwrap_or("");
        return !last.is_empty() && last != "." && last != "..";
    }
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = host_port.split_once(':').map_or(host_port, |(h, _)| h);
    if !host.eq_ignore_ascii_case("github.com") {
        return false;
    }
    let Some((owner, repo)) = trimmed_path.split_once('/') else {
        return false;
    };
    if repo.contains('/') {
        return false;
    }
    let repo_lower = repo.to_ascii_lowercase();
    if repo_lower.ends_with(".tgz") || repo_lower.ends_with(".tar.gz") {
        return false;
    }
    is_valid_github_path_segment(owner) && is_valid_github_path_segment(repo)
}

fn is_sri_fragment(frag: &str) -> bool {
    // SRI is `<algo>-<base64>`. We accept the algos npm/yarn/lpm
    // currently recognize.
    const ALGOS: &[&str] = &["sha512-", "sha384-", "sha256-", "sha1-", "md5-"];
    ALGOS.iter().any(|a| frag.starts_with(a))
}

// ── Display: round-trippable canonical form ─────────────────────────────────
// Display is for diagnostics; the lockfile stores parsed forms as
// `Source` strings, not raw `Specifier` strings. We still want a
// stable, parseable canonical form for log messages and tests.

impl fmt::Display for Specifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Specifier::SemverRange(r) => write!(f, "{r}"),
            Specifier::NpmAlias { target, range } => write!(f, "npm:{target}@{range}"),
            Specifier::Workspace(rest) => write!(f, "workspace:{rest}"),
            Specifier::Tarball {
                url,
                integrity: Some(i),
            } => write!(f, "{url}#{i}"),
            Specifier::Tarball {
                url,
                integrity: None,
            } => write!(f, "{url}"),
            Specifier::File { path } => write!(f, "file:{path}"),
            Specifier::Link { path } => write!(f, "link:{path}"),
            Specifier::Git {
                url,
                refspec: Some(r),
            } => write!(f, "{url}#{r}"),
            Specifier::Git { url, refspec: None } => write!(f, "{url}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Specifier {
        Specifier::parse(s).unwrap_or_else(|e| panic!("parse {s:?} failed: {e}"))
    }

    // ── SemverRange ──────────────────────────────────────────────────────────

    #[test]
    fn semver_caret() {
        assert_eq!(parse("^1.2.3"), Specifier::SemverRange("^1.2.3".into()));
    }

    #[test]
    fn semver_tilde() {
        assert_eq!(parse("~1.2"), Specifier::SemverRange("~1.2".into()));
    }

    #[test]
    fn semver_exact() {
        assert_eq!(parse("1.2.3"), Specifier::SemverRange("1.2.3".into()));
    }

    #[test]
    fn semver_or_range() {
        assert_eq!(
            parse("^1.0.0 || ^2.0.0"),
            Specifier::SemverRange("^1.0.0 || ^2.0.0".into())
        );
    }

    #[test]
    fn empty_string_is_wildcard() {
        assert_eq!(parse(""), Specifier::SemverRange("*".into()));
    }

    #[test]
    fn star_is_wildcard() {
        assert_eq!(parse("*"), Specifier::SemverRange("*".into()));
    }

    #[test]
    fn latest_is_wildcard() {
        assert_eq!(parse("latest"), Specifier::SemverRange("*".into()));
    }

    #[test]
    fn whitespace_is_trimmed() {
        assert_eq!(parse("  ^1.0.0  "), Specifier::SemverRange("^1.0.0".into()));
    }

    // ── NpmAlias ─────────────────────────────────────────────────────────────

    #[test]
    fn npm_alias_plain() {
        assert_eq!(
            parse("npm:strip-ansi@^6.0.1"),
            Specifier::NpmAlias {
                target: "strip-ansi".into(),
                range: "^6.0.1".into(),
            }
        );
    }

    #[test]
    fn npm_alias_scoped_splits_on_last_at() {
        assert_eq!(
            parse("npm:@types/node@^20.0.0"),
            Specifier::NpmAlias {
                target: "@types/node".into(),
                range: "^20.0.0".into(),
            }
        );
    }

    #[test]
    fn npm_alias_bare_target_implies_wildcard() {
        assert_eq!(
            parse("npm:foo"),
            Specifier::NpmAlias {
                target: "foo".into(),
                range: "*".into(),
            }
        );
    }

    #[test]
    fn npm_alias_scoped_bare_target_implies_wildcard() {
        assert_eq!(
            parse("npm:@types/node"),
            Specifier::NpmAlias {
                target: "@types/node".into(),
                range: "*".into(),
            }
        );
    }

    #[test]
    fn npm_alias_trailing_at_is_wildcard() {
        assert_eq!(
            parse("npm:foo@"),
            Specifier::NpmAlias {
                target: "foo".into(),
                range: "*".into(),
            }
        );
    }

    #[test]
    fn npm_alias_empty_body_errors() {
        assert!(matches!(
            Specifier::parse("npm:"),
            Err(SpecifierParseError::NpmAliasEmptyTarget(_))
        ));
    }

    // ── Workspace ────────────────────────────────────────────────────────────

    #[test]
    fn workspace_star() {
        assert_eq!(parse("workspace:*"), Specifier::Workspace("*".into()));
    }

    #[test]
    fn workspace_caret() {
        assert_eq!(parse("workspace:^"), Specifier::Workspace("^".into()));
    }

    #[test]
    fn workspace_tilde() {
        assert_eq!(parse("workspace:~"), Specifier::Workspace("~".into()));
    }

    #[test]
    fn workspace_explicit_range() {
        assert_eq!(
            parse("workspace:>=1.0.0"),
            Specifier::Workspace(">=1.0.0".into())
        );
    }

    // ── JSR protocol ────────────────────────────────────────────────────────

    #[test]
    fn jsr_scope_name_normalizes_to_npm_alias() {
        assert_eq!(
            parse("jsr:@std/path"),
            Specifier::NpmAlias {
                target: "@jsr/std__path".into(),
                range: "*".into(),
            }
        );
    }

    #[test]
    fn jsr_scope_name_and_selector_normalizes_to_npm_alias() {
        assert_eq!(
            parse("jsr:@std/path@^1.1.0"),
            Specifier::NpmAlias {
                target: "@jsr/std__path".into(),
                range: "^1.1.0".into(),
            }
        );
    }

    #[test]
    fn jsr_version_only_specifier_borrows_dependency_name() {
        assert_eq!(
            normalize_jsr_dependency("@std/path", "jsr:^1.1.0").unwrap(),
            Some("npm:@jsr/std__path@^1.1.0".to_string())
        );
    }

    #[test]
    fn jsr_package_without_scope_errors() {
        assert!(matches!(
            Specifier::parse("jsr:std/path@^1.0.0"),
            Err(SpecifierParseError::JsrMissingScope)
        ));
    }

    #[test]
    fn jsr_scope_without_name_errors() {
        assert!(matches!(
            Specifier::parse("jsr:@std"),
            Err(SpecifierParseError::InvalidJsrPackageName { .. })
        ));
        assert!(matches!(
            Specifier::parse("jsr:@std/"),
            Err(SpecifierParseError::InvalidJsrPackageName { .. })
        ));
        assert!(matches!(
            Specifier::parse("jsr:@std/@^1.0.0"),
            Err(SpecifierParseError::InvalidJsrPackageName { .. })
        ));
    }

    #[test]
    fn jsr_empty_scope_errors() {
        assert!(matches!(
            Specifier::parse("jsr:@/path"),
            Err(SpecifierParseError::InvalidJsrPackageName { .. })
        ));
    }

    #[test]
    fn jsr_path_separators_in_name_error_before_translation() {
        for input in [
            "jsr:@std/../path",
            "jsr:@std/path/extra",
            r"jsr:@std/path\extra",
            r"jsr:@s\td/path",
        ] {
            assert!(
                matches!(
                    Specifier::parse(input),
                    Err(SpecifierParseError::InvalidJsrPackageName { .. })
                ),
                "input: {input}"
            );
        }
    }

    #[test]
    fn jsr_version_only_specifier_without_alias_errors() {
        assert!(matches!(
            Specifier::parse("jsr:^1.1.0"),
            Err(SpecifierParseError::JsrMissingPackageName { .. })
        ));
    }

    // ── Git (git+ form) ──────────────────────────────────────────────────────

    #[test]
    fn git_https() {
        assert_eq!(
            parse("git+https://github.com/foo/bar.git"),
            Specifier::Git {
                url: "git+https://github.com/foo/bar.git".into(),
                refspec: None,
            }
        );
    }

    #[test]
    fn git_ssh() {
        assert_eq!(
            parse("git+ssh://git@github.com:foo/bar.git"),
            Specifier::Git {
                url: "git+ssh://git@github.com:foo/bar.git".into(),
                refspec: None,
            }
        );
    }

    #[test]
    fn git_with_refspec() {
        assert_eq!(
            parse("git+https://github.com/foo/bar.git#main"),
            Specifier::Git {
                url: "git+https://github.com/foo/bar.git".into(),
                refspec: Some("main".into()),
            }
        );
    }

    #[test]
    fn git_with_semver_refspec() {
        assert_eq!(
            parse("git+https://github.com/foo/bar.git#semver:^1.2.3"),
            Specifier::Git {
                url: "git+https://github.com/foo/bar.git".into(),
                refspec: Some("semver:^1.2.3".into()),
            }
        );
    }

    #[test]
    fn git_protocol_promotes_to_git_plus() {
        // `git://` with no `git+` prefix gets promoted to canonical form.
        assert_eq!(
            parse("git://github.com/foo/bar.git"),
            Specifier::Git {
                url: "git+git://github.com/foo/bar.git".into(),
                refspec: None,
            }
        );
    }

    #[test]
    fn git_empty_url_errors() {
        assert!(matches!(
            Specifier::parse("git+"),
            Err(SpecifierParseError::GitEmptyUrl)
        ));
    }

    // ── Host shorthand expansion ─────────────────────────────────────────────

    #[test]
    fn github_shorthand() {
        assert_eq!(
            parse("github:foo/bar"),
            Specifier::Git {
                url: "git+https://github.com/foo/bar.git".into(),
                refspec: None,
            }
        );
    }

    #[test]
    fn github_shorthand_with_ref() {
        assert_eq!(
            parse("github:foo/bar#main"),
            Specifier::Git {
                url: "git+https://github.com/foo/bar.git".into(),
                refspec: Some("main".into()),
            }
        );
    }

    #[test]
    fn bitbucket_shorthand() {
        assert_eq!(
            parse("bitbucket:foo/bar"),
            Specifier::Git {
                url: "git+https://bitbucket.org/foo/bar.git".into(),
                refspec: None,
            }
        );
    }

    #[test]
    fn gitlab_shorthand() {
        assert_eq!(
            parse("gitlab:foo/bar"),
            Specifier::Git {
                url: "git+https://gitlab.com/foo/bar.git".into(),
                refspec: None,
            }
        );
    }

    #[test]
    fn gist_shorthand() {
        assert_eq!(
            parse("gist:abc123"),
            Specifier::Git {
                url: "git+https://gist.github.com/abc123.git".into(),
                refspec: None,
            }
        );
    }

    #[test]
    fn github_empty_body_errors() {
        assert!(matches!(
            Specifier::parse("github:"),
            Err(SpecifierParseError::HostShorthandEmptyBody(_))
        ));
    }

    // ── Host shorthand: `.git` suffix is canonicalized, not duplicated ──────

    #[test]
    fn github_shorthand_with_dot_git_suffix() {
        // `github:foo/bar.git` must canonicalize to a single `.git`,
        // not `git+https://github.com/foo/bar.git.git`.
        assert_eq!(
            parse("github:foo/bar.git"),
            Specifier::Git {
                url: "git+https://github.com/foo/bar.git".into(),
                refspec: None,
            }
        );
    }

    #[test]
    fn bitbucket_shorthand_with_dot_git_suffix() {
        assert_eq!(
            parse("bitbucket:foo/bar.git"),
            Specifier::Git {
                url: "git+https://bitbucket.org/foo/bar.git".into(),
                refspec: None,
            }
        );
    }

    #[test]
    fn gitlab_shorthand_with_dot_git_suffix() {
        assert_eq!(
            parse("gitlab:foo/bar.git"),
            Specifier::Git {
                url: "git+https://gitlab.com/foo/bar.git".into(),
                refspec: None,
            }
        );
    }

    #[test]
    fn gist_shorthand_with_dot_git_suffix() {
        assert_eq!(
            parse("gist:abc123.git"),
            Specifier::Git {
                url: "git+https://gist.github.com/abc123.git".into(),
                refspec: None,
            }
        );
    }

    #[test]
    fn github_shorthand_dot_git_with_refspec() {
        // The `.git` strip happens BEFORE re-adding, even when a
        // refspec is appended.
        assert_eq!(
            parse("github:foo/bar.git#main"),
            Specifier::Git {
                url: "git+https://github.com/foo/bar.git".into(),
                refspec: Some("main".into()),
            }
        );
    }

    #[test]
    fn bare_user_repo_with_dot_git_suffix() {
        assert_eq!(
            parse("foo/bar.git"),
            Specifier::Git {
                url: "git+https://github.com/foo/bar.git".into(),
                refspec: None,
            }
        );
    }

    #[test]
    fn bare_user_repo_dot_git_with_refspec() {
        assert_eq!(
            parse("foo/bar.git#v1.0.0"),
            Specifier::Git {
                url: "git+https://github.com/foo/bar.git".into(),
                refspec: Some("v1.0.0".into()),
            }
        );
    }

    // ── Host shorthand: shape validation symmetric with bare form ───────────

    #[test]
    fn github_shorthand_multi_segment_path_errors() {
        // `github:foo/bar/baz` is not a valid user/repo handle —
        // must be rejected, not expanded to a 3-segment URL path.
        assert!(matches!(
            Specifier::parse("github:foo/bar/baz"),
            Err(SpecifierParseError::HostShorthandInvalidShape(_))
        ));
    }

    #[test]
    fn bitbucket_shorthand_multi_segment_path_errors() {
        assert!(matches!(
            Specifier::parse("bitbucket:foo/bar/baz"),
            Err(SpecifierParseError::HostShorthandInvalidShape(_))
        ));
    }

    #[test]
    fn gitlab_shorthand_multi_segment_path_errors() {
        assert!(matches!(
            Specifier::parse("gitlab:foo/bar/baz"),
            Err(SpecifierParseError::HostShorthandInvalidShape(_))
        ));
    }

    #[test]
    fn github_shorthand_no_slash_errors() {
        // `github:foo` has no `/` separator — not user/repo shape.
        assert!(matches!(
            Specifier::parse("github:foo"),
            Err(SpecifierParseError::HostShorthandInvalidShape(_))
        ));
    }

    #[test]
    fn github_shorthand_empty_lhs_errors() {
        assert!(matches!(
            Specifier::parse("github:/foo"),
            Err(SpecifierParseError::HostShorthandInvalidShape(_))
        ));
    }

    #[test]
    fn github_shorthand_empty_rhs_errors() {
        assert!(matches!(
            Specifier::parse("github:foo/"),
            Err(SpecifierParseError::HostShorthandInvalidShape(_))
        ));
    }

    #[test]
    fn github_shorthand_invalid_chars_errors() {
        assert!(matches!(
            Specifier::parse("github:foo/bar baz"),
            Err(SpecifierParseError::HostShorthandInvalidShape(_))
        ));
    }

    // ── Bare user/repo shorthand ─────────────────────────────────────────────

    #[test]
    fn bare_user_repo_treated_as_github() {
        assert_eq!(
            parse("foo/bar"),
            Specifier::Git {
                url: "git+https://github.com/foo/bar.git".into(),
                refspec: None,
            }
        );
    }

    #[test]
    fn bare_user_repo_with_ref() {
        assert_eq!(
            parse("foo/bar#v1.0.0"),
            Specifier::Git {
                url: "git+https://github.com/foo/bar.git".into(),
                refspec: Some("v1.0.0".into()),
            }
        );
    }

    #[test]
    fn scoped_npm_pkg_is_not_treated_as_repo_handle() {
        // `@types/node` looks like `<word>/<word>` but starts with '@'
        // → it's a scoped npm package name, not a github repo. Should
        // fall through to SemverRange (downstream code treats this as
        // a malformed semver range, but Specifier::parse just classifies).
        assert_eq!(
            parse("@types/node"),
            Specifier::SemverRange("@types/node".into())
        );
    }

    #[test]
    fn semver_with_slash_is_not_repo_handle() {
        // `>=1.0/2.0` shouldn't trigger github-shorthand; the leading
        // `>` is rejected.
        assert_eq!(
            parse(">=1.0/2.0"),
            Specifier::SemverRange(">=1.0/2.0".into())
        );
    }

    #[test]
    fn multi_slash_is_not_repo_handle() {
        // `a/b/c` has too many slashes — not a github handle.
        assert_eq!(parse("a/b/c"), Specifier::SemverRange("a/b/c".into()));
    }

    // ── Pure-version literals don't masquerade as repo handles ───────────────
    // A typo'd version range like `1.0/2.0` passes every char check
    // (digits + `.`) and would otherwise silently expand to a fake
    // github URL. Rejects shapes where either half is composed entirely
    // of digits and dots.

    #[test]
    fn bare_version_literal_pair_is_not_repo_handle() {
        assert_eq!(parse("1.0/2.0"), Specifier::SemverRange("1.0/2.0".into()));
    }

    #[test]
    fn bare_three_part_version_pair_is_not_repo_handle() {
        assert_eq!(
            parse("1.2.3/4.5.6"),
            Specifier::SemverRange("1.2.3/4.5.6".into())
        );
    }

    #[test]
    fn bare_lhs_version_rhs_repo_is_not_repo_handle() {
        // Asymmetric — only one half looks like a version. Still
        // surprising enough that classifying it as github shorthand
        // would be wrong; treat the whole thing as a (malformed)
        // semver range.
        assert_eq!(parse("1.0/foo"), Specifier::SemverRange("1.0/foo".into()));
    }

    #[test]
    fn bare_lhs_repo_rhs_version_is_not_repo_handle() {
        assert_eq!(parse("foo/1.0"), Specifier::SemverRange("foo/1.0".into()));
    }

    #[test]
    fn dotted_repo_handles_are_still_accepted() {
        // `node.js/foo` etc. — `.` mixed with letters still a valid
        // GitHub handle. The version-literal check requires
        // ALL-digit-and-dot, so this falls through cleanly.
        assert_eq!(
            parse("node.js/foo"),
            Specifier::Git {
                url: "git+https://github.com/node.js/foo.git".into(),
                refspec: None,
            }
        );
        assert_eq!(
            parse("foo/node.js"),
            Specifier::Git {
                url: "git+https://github.com/foo/node.js.git".into(),
                refspec: None,
            }
        );
    }

    #[test]
    fn github_shorthand_pure_version_pair_errors() {
        // Symmetric with the bare-shorthand check — a prefixed
        // `github:1.0/2.0` is also clearly not a real repo handle.
        // is_user_repo_shape's version-literal check catches it.
        assert!(matches!(
            Specifier::parse("github:1.0/2.0"),
            Err(SpecifierParseError::HostShorthandInvalidShape(_))
        ));
    }

    // ── Tarball ──────────────────────────────────────────────────────────────

    #[test]
    fn tarball_https_no_integrity() {
        assert_eq!(
            parse("https://example.com/foo-1.0.0.tgz"),
            Specifier::Tarball {
                url: "https://example.com/foo-1.0.0.tgz".into(),
                integrity: None,
            }
        );
    }

    #[test]
    fn tarball_http_no_integrity() {
        assert_eq!(
            parse("http://example.com/foo.tgz"),
            Specifier::Tarball {
                url: "http://example.com/foo.tgz".into(),
                integrity: None,
            }
        );
    }

    #[test]
    fn tarball_with_sri_integrity() {
        assert_eq!(
            parse("https://example.com/foo.tgz#sha512-abcdef"),
            Specifier::Tarball {
                url: "https://example.com/foo.tgz".into(),
                integrity: Some("sha512-abcdef".into()),
            }
        );
    }

    #[test]
    fn tarball_with_sha256_integrity() {
        assert_eq!(
            parse("https://example.com/foo.tgz#sha256-abc"),
            Specifier::Tarball {
                url: "https://example.com/foo.tgz".into(),
                integrity: Some("sha256-abc".into()),
            }
        );
    }

    #[test]
    fn tarball_non_sri_fragment_kept_in_url() {
        // A `#anchor` that isn't an SRI hash is preserved on the URL,
        // not treated as integrity.
        assert_eq!(
            parse("https://example.com/foo.tgz#anchor"),
            Specifier::Tarball {
                url: "https://example.com/foo.tgz#anchor".into(),
                integrity: None,
            }
        );
    }

    // ── File / Link ──────────────────────────────────────────────────────────

    #[test]
    fn file_relative_directory() {
        assert_eq!(
            parse("file:../packages/foo"),
            Specifier::File {
                path: "../packages/foo".into()
            }
        );
    }

    #[test]
    fn file_relative_tarball() {
        // Pre-stat: parse can't tell directory from tarball.
        assert_eq!(
            parse("file:./local/foo.tgz"),
            Specifier::File {
                path: "./local/foo.tgz".into()
            }
        );
    }

    #[test]
    fn file_empty_path_errors() {
        assert!(matches!(
            Specifier::parse("file:"),
            Err(SpecifierParseError::FileEmptyPath)
        ));
    }

    #[test]
    fn link_relative_directory() {
        assert_eq!(
            parse("link:../packages/foo"),
            Specifier::Link {
                path: "../packages/foo".into()
            }
        );
    }

    #[test]
    fn link_empty_path_errors() {
        assert!(matches!(
            Specifier::parse("link:"),
            Err(SpecifierParseError::LinkEmptyPath)
        ));
    }

    // ── Unknown protocol guard ───────────────────────────────────────────────
    //
    // Pre-fix, any `magic:bar`-shaped input fell through to SemverRange and
    // produced a confusing downstream parse error from node_semver
    // ("expected version, found 'magic:bar'"). The user couldn't tell that
    // their protocol was unrecognized vs. their version was malformed. The
    // guard intercepts the colon-shaped prefix and emits a helpful error
    // pointing at the supported set with a close-match suggestion.

    #[test]
    fn unknown_protocol_errors_with_no_suggestion() {
        let err = Specifier::parse("magic:bar").unwrap_err();
        match err {
            SpecifierParseError::UnknownProtocol { prefix, suggestion } => {
                assert_eq!(prefix, "magic:");
                assert_eq!(suggestion, None);
            }
            other => panic!("expected UnknownProtocol, got {other:?}"),
        }
    }

    #[test]
    fn unknown_protocol_suggests_file_for_filee_typo() {
        let err = Specifier::parse("filee:./bar").unwrap_err();
        match err {
            SpecifierParseError::UnknownProtocol { prefix, suggestion } => {
                assert_eq!(prefix, "filee:");
                assert_eq!(suggestion, Some("file".to_string()));
            }
            other => panic!("expected UnknownProtocol, got {other:?}"),
        }
    }

    #[test]
    fn unknown_protocol_suggests_npm_for_npmm_typo() {
        let err = Specifier::parse("npmm:foo@1.0").unwrap_err();
        match err {
            SpecifierParseError::UnknownProtocol {
                prefix: _,
                suggestion,
            } => assert_eq!(suggestion, Some("npm".to_string())),
            other => panic!("expected UnknownProtocol, got {other:?}"),
        }
    }

    #[test]
    fn unknown_protocol_suggests_workspace_for_workspac_typo() {
        let err = Specifier::parse("workspac:*").unwrap_err();
        match err {
            SpecifierParseError::UnknownProtocol {
                prefix: _,
                suggestion,
            } => assert_eq!(suggestion, Some("workspace".to_string())),
            other => panic!("expected UnknownProtocol, got {other:?}"),
        }
    }

    #[test]
    fn unknown_protocol_suggests_link_for_lik_typo() {
        let err = Specifier::parse("lik:./foo").unwrap_err();
        match err {
            SpecifierParseError::UnknownProtocol {
                prefix: _,
                suggestion,
            } => assert_eq!(suggestion, Some("link".to_string())),
            other => panic!("expected UnknownProtocol, got {other:?}"),
        }
    }

    #[test]
    fn unknown_protocol_error_message_lists_supported_set() {
        // The user-facing Display must enumerate the supported protocols
        // and include the suggestion when present. Pin both so a doc /
        // contract change here surfaces in code review.
        let err = Specifier::parse("filee:./bar").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("filee:"),
            "must surface the offending prefix, got: {msg}"
        );
        for keyword in ["npm:", "workspace:", "file:", "link:", "git+", "http(s)"] {
            assert!(
                msg.contains(keyword),
                "must list supported protocol '{keyword}', got: {msg}"
            );
        }
        assert!(
            msg.contains("Did you mean 'file:'"),
            "must include suggestion 'file:', got: {msg}"
        );
    }

    #[test]
    fn unknown_protocol_no_suggestion_omits_did_you_mean() {
        let err = Specifier::parse("magic:bar").unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.to_lowercase().contains("did you mean"),
            "must omit 'did you mean' when no close match, got: {msg}"
        );
    }

    // ── Windows drive-letter exemption ──────────────────────────────────────

    #[test]
    fn windows_drive_letter_backslash_errors_with_hint() {
        let err = Specifier::parse(r"C:\path\to\dir").unwrap_err();
        match err {
            SpecifierParseError::WindowsDriveLetterPath(input) => {
                assert_eq!(input, r"C:\path\to\dir");
            }
            other => panic!("expected WindowsDriveLetterPath, got {other:?}"),
        }
        let msg = SpecifierParseError::WindowsDriveLetterPath(r"C:\foo".to_string()).to_string();
        assert!(
            msg.contains("file:"),
            "must hint at `file:` prefix, got: {msg}"
        );
    }

    #[test]
    fn windows_drive_letter_forward_slash_errors_with_hint() {
        let err = Specifier::parse("c:/foo").unwrap_err();
        assert!(matches!(
            err,
            SpecifierParseError::WindowsDriveLetterPath(_)
        ));
    }

    // ── Known-but-malformed and false-positive guards ───────────────────────

    #[test]
    fn known_prefix_with_bad_tail_still_falls_through_today() {
        // `https:foo` (no `//`) is a malformed known protocol — out of
        // scope for the unknown-protocol fix. Pre-fix behavior is to
        // fall through to SemverRange; preserve that until a dedicated
        // malformed-known-protocol error is added.
        assert!(matches!(
            Specifier::parse("https:foo"),
            Ok(Specifier::SemverRange(_))
        ));
    }

    #[test]
    fn semver_with_no_colon_is_unaffected() {
        // The guard only fires for colon-shaped prefixes; pure semver
        // ranges (`^1.0`, `1.0.0`, ranges with `||`, dist-tags) never
        // contain `:` and must pass through unchanged.
        assert_eq!(parse("^1.0.0"), Specifier::SemverRange("^1.0.0".into()));
        assert_eq!(
            parse(">=1.0 <2.0"),
            Specifier::SemverRange(">=1.0 <2.0".into())
        );
        assert_eq!(parse("next"), Specifier::SemverRange("next".into()));
    }

    #[test]
    fn scoped_npm_name_has_no_colon_is_unaffected() {
        // `@types/node` has `/` not `:` — the guard never fires.
        assert_eq!(
            parse("@types/node"),
            Specifier::SemverRange("@types/node".into())
        );
    }

    #[test]
    fn leading_colon_is_not_a_protocol() {
        // `:foo` has empty prefix → not a protocol shape, falls through.
        assert_eq!(parse(":foo"), Specifier::SemverRange(":foo".into()));
    }

    #[test]
    fn uppercase_first_char_is_not_a_protocol() {
        // Protocol shape requires a lowercase ASCII leading char.
        // `MAGIC:bar` (uppercase) falls through to SemverRange so future
        // grammar changes that legitimately use uppercase identifiers
        // don't get misclassified.
        assert_eq!(
            parse("MAGIC:bar"),
            Specifier::SemverRange("MAGIC:bar".into())
        );
    }

    // ── Display round-trip ───────────────────────────────────────────────────

    #[test]
    fn display_round_trips_github_to_canonical() {
        // Display emits the canonical (post-expansion) form, not the
        // user's input. `github:foo/bar` round-trips as
        // `git+https://github.com/foo/bar.git` — that's correct: the
        // resolver works in canonical form.
        let parsed = parse("github:foo/bar");
        let displayed = parsed.to_string();
        assert_eq!(displayed, "git+https://github.com/foo/bar.git");
        let reparsed = parse(&displayed);
        assert_eq!(reparsed, parsed);
    }

    #[test]
    fn https_git_urls_parse_as_git_specifiers_not_tarballs() {
        assert_eq!(
            parse("https://github.com/owner/repo.git#v1.2.3"),
            Specifier::Git {
                url: "git+https://github.com/owner/repo.git".into(),
                refspec: Some("v1.2.3".into()),
            }
        );
        assert_eq!(
            parse("https://github.com/owner/repo.git"),
            Specifier::Git {
                url: "git+https://github.com/owner/repo.git".into(),
                refspec: None,
            }
        );
        assert_eq!(
            parse("https://github.com/owner/repo#main"),
            Specifier::Git {
                url: "git+https://github.com/owner/repo".into(),
                refspec: Some("main".into()),
            }
        );
        assert_eq!(
            parse("https://gitlab.com/owner/repo.git#main"),
            Specifier::Git {
                url: "git+https://gitlab.com/owner/repo.git".into(),
                refspec: Some("main".into()),
            }
        );

        assert_eq!(
            parse("https://github.com/owner/repo/"),
            Specifier::Git {
                url: "git+https://github.com/owner/repo".into(),
                refspec: None,
            }
        );
        assert_eq!(
            parse("https://github.com/12345/1.0"),
            Specifier::Git {
                url: "git+https://github.com/12345/1.0".into(),
                refspec: None,
            }
        );
        assert_eq!(
            parse("https://github.com/owner/.git"),
            Specifier::Tarball {
                url: "https://github.com/owner/.git".into(),
                integrity: None,
            }
        );
        assert_eq!(
            parse("https://github.com/owner/pkg.tgz"),
            Specifier::Tarball {
                url: "https://github.com/owner/pkg.tgz".into(),
                integrity: None,
            }
        );

        // Archive and tarball URLs remain tarballs.
        assert_eq!(
            parse("https://github.com/owner/repo/archive/refs/tags/v1.0.0.tar.gz"),
            Specifier::Tarball {
                url: "https://github.com/owner/repo/archive/refs/tags/v1.0.0.tar.gz".into(),
                integrity: None,
            }
        );
        assert_eq!(
            parse("https://example.com/pkg.tgz?ref=a.git"),
            Specifier::Tarball {
                url: "https://example.com/pkg.tgz?ref=a.git".into(),
                integrity: None,
            }
        );
    }

    #[test]
    fn display_round_trips_tarball_with_integrity() {
        let s = "https://e.com/foo.tgz#sha512-abc";
        let parsed = parse(s);
        assert_eq!(parsed.to_string(), s);
        assert_eq!(parse(&parsed.to_string()), parsed);
    }

    #[test]
    fn display_round_trips_workspace() {
        let s = "workspace:^1.2.3";
        let parsed = parse(s);
        assert_eq!(parsed.to_string(), s);
        assert_eq!(parse(&parsed.to_string()), parsed);
    }

    #[test]
    fn bare_relative_and_absolute_paths_parse_as_file_specifiers_and_tilde_is_rejected() {
        for raw in ["./local-pkg", "../sibling-pkg", "/abs/pkg"] {
            assert_eq!(
                parse(raw),
                Specifier::File {
                    path: raw.to_string(),
                }
            );
            assert_eq!(local_file_specifier_path(raw), Some(raw));
        }
        assert_eq!(
            Specifier::parse("~/home-pkg"),
            Err(SpecifierParseError::UnsupportedTildePath(
                "~/home-pkg".to_string()
            ))
        );
        assert_eq!(local_file_specifier_path("~/home-pkg"), None);
        assert!(matches!(parse("~1.2.3"), Specifier::SemverRange(_)));
    }

    #[test]
    fn yarn_git_fragments_normalize_precedence_namespaces_and_reject_empty_selectors() {
        assert_eq!(
            parse("https://github.com/org/repo.git#commit=abc123&prepare=true"),
            Specifier::Git {
                url: "git+https://github.com/org/repo.git".into(),
                refspec: Some("abc123".into()),
            }
        );
        assert_eq!(
            parse("git+https://github.com/org/repo.git#head=main&commit=abc123"),
            Specifier::Git {
                url: "git+https://github.com/org/repo.git".into(),
                refspec: Some("abc123".into()),
            }
        );
        assert_eq!(
            parse("git+https://github.com/org/repo.git#head=main"),
            Specifier::Git {
                url: "git+https://github.com/org/repo.git".into(),
                refspec: Some("refs/heads/main".into()),
            }
        );
        assert_eq!(
            parse("github:org/repo#tag=v1.2.3"),
            Specifier::Git {
                url: "git+https://github.com/org/repo.git".into(),
                refspec: Some("refs/tags/v1.2.3".into()),
            }
        );
        assert_eq!(
            parse("git+https://github.com/org/repo.git#head=main&workspace=pkg-a"),
            Specifier::Git {
                url: "git+https://github.com/org/repo.git".into(),
                refspec: Some("head=main&workspace=pkg-a".into()),
            }
        );
        assert!(normalize_yarn_git_fragment("commit=").is_err());
        assert!(normalize_yarn_git_fragment("head=").is_err());
        assert!(normalize_yarn_git_fragment("tag=").is_err());
        // Malformed empty selector is kept verbatim so github_source rejects it explicitly.
        assert_eq!(
            parse("git+https://github.com/org/repo.git#commit="),
            Specifier::Git {
                url: "git+https://github.com/org/repo.git".into(),
                refspec: Some("commit=".into()),
            }
        );
    }
}
