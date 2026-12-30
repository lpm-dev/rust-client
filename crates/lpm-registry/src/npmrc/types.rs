use base64::Engine as _;
use secrecy::{ExposeSecret, SecretString};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

/// Worker has a batch endpoint that npm-compatible registries don't.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryKind {
    /// Plain npm-compatible registry (custom from `.npmrc`, or
    /// `registry.npmjs.org` itself).
    NpmCompatible,
    /// The LPM Worker — supports `batch-metadata-deep`. Used only when
    /// `RouteMode::Proxy` is in effect for non-`@lpm.dev/*` packages.
    LpmWorker,
}

/// A registry target — base URL plus dispatch-kind marker.
///
/// The `base_url` is canonicalized (no trailing slash) so URL composition
/// is just `format!("{base}/{name}")` everywhere. `Arc<str>` so cloning a
/// `RegistryTarget` into per-request dispatch is cheap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryTarget {
    pub base_url: Arc<str>,
    pub kind: RegistryKind,
}

impl RegistryTarget {
    /// Build a target from a raw `.npmrc` URL value. Strips one trailing
    /// slash if present so downstream `format!("{base}/{name}")` produces
    /// `https://npm.example.com/react`, not `…//react`.
    pub(crate) fn from_npmrc_url(raw: &str) -> Result<Self, &'static str> {
        let url = reqwest::Url::parse(raw)
            .map_err(|_| "invalid registry URL: expected an HTTP(S) URL with a host")?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
            return Err("invalid registry URL: expected an HTTP(S) URL with a host");
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(lpm_http::URL_CREDENTIALS_REFUSAL);
        }
        let trimmed = raw.trim_end_matches('/');
        Ok(Self {
            base_url: Arc::from(trimmed),
            kind: RegistryKind::NpmCompatible,
        })
    }
}

/// PEM-decoded root certificate bytes plus where they came from. The
/// `source` / `line` plumb through `TlsOverrides::extra_roots` so when
/// `reqwest::Certificate::from_pem` rejects bytes at builder time the
/// error message can cite which `.npmrc` layer/line contributed them.
#[derive(Clone, Debug)]
pub struct TaggedRoot {
    /// Raw PEM bytes — one or more `-----BEGIN CERTIFICATE-----` blocks.
    /// Cryptographic validation deferred to `reqwest::Certificate::from_pem`
    /// at builder time; parse time only verifies the marker is present.
    pub pem_bytes: Arc<Vec<u8>>,
    /// Source label (file path or test stub).
    pub source: String,
    /// 1-indexed line number of the contributing `cafile=` / `ca=` line.
    pub line: usize,
}

/// Bool-valued setting tagged with its contributing source. Used for
/// `strict_ssl` so the install-start warning can cite where the setting
/// came from (`"strict-ssl=false in /Users/me/.npmrc:3 — TLS verification
/// disabled for this install"`).
#[derive(Clone, Debug)]
pub struct TaggedBool {
    pub value: bool,
    pub source: String,
    pub line: usize,
}

/// `package-import-method` setting tagged with its contributing source.
#[derive(Clone, Debug)]
pub struct TaggedPackageImportMethod {
    pub value: lpm_common::PackageImportMethod,
    pub source: String,
    pub line: usize,
}

/// How `replace-registry-host` rewrites registry tarball URLs before download.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum ReplaceRegistryHost {
    Always,
    Npmjs,
    Host {
        raw: Arc<str>,
        host_lower: Arc<str>,
        port: Option<u16>,
    },
    #[default]
    Never,
}

impl ReplaceRegistryHost {
    pub fn parse_npmrc(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("always") {
            return Some(Self::Always);
        }
        if trimmed.eq_ignore_ascii_case("npmjs") {
            return Some(Self::Npmjs);
        }
        if trimmed.eq_ignore_ascii_case("never") {
            return Some(Self::Never);
        }
        if trimmed.is_empty()
            || !trimmed.is_ascii()
            || trimmed
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@'))
        {
            return None;
        }
        // Extract any explicit `:port` before WHATWG URL parsing so explicit default
        // ports like `:443` remain pinned instead of being elided.
        let (host_raw, port) = if trimmed.starts_with('[') {
            let close = trimmed.find(']')?;
            let host_part = &trimmed[..=close];
            let rest = &trimmed[close + 1..];
            let port = if rest.is_empty() {
                None
            } else {
                let port_str = rest.strip_prefix(':')?;
                if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let p = port_str.parse::<u16>().ok()?;
                if p == 0 {
                    return None;
                }
                Some(p)
            };
            (host_part, port)
        } else if let Some((host_part, port_str)) = trimmed.rsplit_once(':') {
            if host_part.contains(':')
                || port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let p = port_str.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            (host_part, Some(p))
        } else {
            (trimmed, None)
        };

        if host_raw.is_empty() {
            return None;
        }
        let host_probe = format!("https://{host_raw}/");
        let parsed = reqwest::Url::parse(&host_probe).ok()?;
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.path() != "/"
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return None;
        }
        let host_trimmed = host_raw.strip_suffix('.').unwrap_or(host_raw);
        let parsed_host = parsed.host_str()?.trim_end_matches('.');
        let is_valid_host = if host_raw.starts_with('[') {
            parsed_host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .is_some_and(|inner| inner.parse::<std::net::Ipv6Addr>().is_ok())
        } else if host_trimmed.parse::<std::net::Ipv4Addr>().is_ok() {
            true
        } else {
            // Reject integer/hex/octal IPv4 shorthands (e.g. `123456`, `0x7f000001`)
            // that WHATWG URL normalizes into an IPv4 address, while accepting
            // single-label and dotted internal hostnames (e.g. `verdaccio`, `nexus`, `my_nexus.corp`).
            parsed_host.parse::<std::net::Ipv4Addr>().is_err()
                && !host_trimmed.is_empty()
                && host_trimmed.bytes().any(|b| b.is_ascii_alphabetic())
                && host_trimmed.split('.').all(|label| {
                    !label.is_empty()
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
        };
        if !is_valid_host {
            return None;
        }
        let host_lower: Arc<str> = Arc::from(parsed_host.to_ascii_lowercase());
        let canonical_raw: Arc<str> = match port {
            Some(p) => Arc::from(format!("{host_lower}:{p}")),
            None => Arc::clone(&host_lower),
        };
        Some(Self::Host {
            raw: canonical_raw,
            host_lower,
            port,
        })
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Always => "always",
            Self::Npmjs => "npmjs",
            Self::Host { raw, .. } => raw.as_ref(),
            Self::Never => "never",
        }
    }

    pub fn matches_url(&self, source: &reqwest::Url) -> bool {
        let Some(source_host) = source.host_str().map(|h| h.trim_end_matches('.')) else {
            return false;
        };
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Npmjs => source_host.eq_ignore_ascii_case("registry.npmjs.org"),
            Self::Host {
                host_lower, port, ..
            } => {
                if !source_host.eq_ignore_ascii_case(host_lower.as_ref()) {
                    return false;
                }
                match port {
                    Some(expected_port) => source.port_or_known_default() == Some(*expected_port),
                    None => true,
                }
            }
        }
    }
}

/// `replace-registry-host` setting tagged with its contributing source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaggedReplaceRegistryHost {
    pub value: ReplaceRegistryHost,
    pub source: String,
    pub line: usize,
}

/// Filesystem path tagged with its contributing source — used for
/// `certfile=` / `keyfile=` (global and per-origin). Path is stored
/// verbatim from `.npmrc`; the loader resolves and reads at client-
/// build time so per-origin entries the install never reaches don't
/// turn into ambient-config preconditions.
///
/// **Relative-path resolution.** When the user writes
/// `certfile=corp-ca.pem` in `~/.npmrc`, they expect the file to be
/// found next to `~/.npmrc`, not next to `${PWD}`. `source_dir`
/// carries the directory of the contributing `.npmrc` file so
/// [`Self::resolve`] can compose `<source_dir>/<path>` for relative
/// `path` values. `None` means the source is a non-file label (test
/// stub) or the loader should resolve against `${PWD}`.
#[derive(Clone, Debug)]
pub struct TaggedPath {
    pub path: PathBuf,
    pub source: String,
    pub line: usize,
    /// Directory of the `.npmrc` file that contained this entry, when
    /// known. Used by [`Self::resolve`] for relative paths.
    pub source_dir: Option<PathBuf>,
}

impl TaggedPath {
    /// Resolve to an absolute path the loader can stat/read.
    ///
    /// - If `path` is already absolute, return it verbatim.
    /// - Else if `source_dir` is `Some`, return `source_dir.join(path)`.
    /// - Else return `path` (loader will resolve against `${PWD}`,
    ///   matching npm's behavior for paths whose source is unknown).
    ///
    /// Resolves relative to the source file's directory so `certfile=corp.pem`
    /// in `~/.npmrc` finds the cert next to `~/.npmrc`, not `${PWD}`.
    pub fn resolve(&self) -> PathBuf {
        if self.path.is_absolute() {
            return self.path.clone();
        }
        if let Some(dir) = self.source_dir.as_ref() {
            return dir.join(&self.path);
        }
        self.path.clone()
    }
}

/// Per-origin TLS settings parsed from `//host[:port]/:cafile=` /
/// `:certfile=` / `:keyfile=`. Empty by default; only origins with at
/// least one TLS key set get an entry in [`TlsOverrides::per_origin`].
///
/// **Deferred-read contract.** Unlike global `cafile=`, per-origin
/// `cafile=` stores only the path here — the loader reads the PEM at
/// client-build time for the matching origin. This keeps unrelated
/// `.npmrc` entries (e.g., a stale corporate registry path on a
/// shared `~/.npmrc`) from breaking installs that never touch the
/// configured origin. Same scoping rule applies to `certfile` /
/// `keyfile`.
///
/// **Identity atomicity.** `certfile` and `keyfile` must both be set
/// or both absent. If only one is set, the loader emits a fatal
/// error citing the present line — but only when this origin is
/// actually built into a client (eager or lazy). Configured-but-
/// unreached half-configs do not abort the install.
#[derive(Default, Clone, Debug)]
pub struct OriginTlsOverrides {
    /// Extra root certificates from `//host/:cafile=<path>`. Stored
    /// as path-only (deferred-read) — the loader stat+reads at
    /// build time and surfaces IO errors cited at this line.
    pub cafiles: Vec<TaggedPath>,
    /// Per-origin mTLS client certificate file. Pairs with `keyfile`
    /// — see struct doc for the atomicity contract.
    pub certfile: Option<TaggedPath>,
    /// Per-origin mTLS private key file. Pairs with `certfile`.
    pub keyfile: Option<TaggedPath>,
}

impl OriginTlsOverrides {
    /// Whether this origin has any TLS settings configured. Used by
    /// the per-origin client builder to skip building a separate client
    /// for an origin whose entry exists only because `merge_over` created
    /// it empty.
    pub fn is_empty(&self) -> bool {
        self.cafiles.is_empty() && self.certfile.is_none() && self.keyfile.is_none()
    }

    /// Merge `other` ON TOP OF `self` per field. Used when a higher-
    /// precedence `.npmrc` layer adds keys for the same origin a
    /// lower-precedence layer already covered.
    pub(super) fn merge_over(&mut self, other: OriginTlsOverrides) {
        if !other.cafiles.is_empty() {
            self.cafiles = other.cafiles;
        }
        if other.certfile.is_some() {
            self.certfile = other.certfile;
        }
        if other.keyfile.is_some() {
            self.keyfile = other.keyfile;
        }
    }
}

/// TLS overrides parsed from `.npmrc`. The split between global and
/// per-origin is intentional:
///
/// - **Global** (`extra_roots`, `strict_ssl`, `identity_certfile`,
///   `identity_keyfile`) applies to every request from the default
///   client. Wrong here breaks every fetch, so wrong values are
///   surfaced at parse/finalize time and abort the install.
///
/// - **Per-origin** (`per_origin`) applies only to clients built for
///   matching origins. Wrong here is surfaced at client-build time
///   for that specific origin, not globally — so an unrelated bad
///   entry in a shared `~/.npmrc` never breaks an unrelated install.
///
/// The consumer is `RegistryClient::with_tls_overrides_for`, which builds
/// the default client from the global surface and per-origin clients eagerly
/// for the request set's reached origins (lazy for the rest).
#[derive(Default, Debug, Clone)]
pub struct TlsOverrides {
    /// Extra root certificates from `cafile=<path>` and `ca=<pem>`.
    /// Accumulates across layers; lower-precedence layers come first
    /// (insertion order). Stored as raw PEM bytes so this module stays
    /// decoupled from the TLS stack.
    pub extra_roots: Vec<TaggedRoot>,

    /// Additive root certificates from `NODE_EXTRA_CA_CERTS`. Unlike
    /// `extra_roots`, these extend the bundled Mozilla trust store when no
    /// `.npmrc` CA override is configured, or extend the `.npmrc` CA set when
    /// `cafile=` / `ca=` is also present.
    pub additive_roots: Vec<TaggedRoot>,

    /// `strict-ssl=false` → `Some(TaggedBool { value: false, .. })`.
    /// Explicit `strict-ssl=true` → `Some(TaggedBool { value: true, .. })`.
    /// Default (line not present anywhere) → `None`.
    ///
    /// Recording explicit `=true` as `Some(true)` rather than collapsing
    /// to `None` is intentional: it lets a higher-precedence layer flip
    /// an earlier `=false` cleanly under the `merge_over` rule below.
    /// The install-start security warning fires only on the explicit
    /// `Some(false)` case; the `None` and `Some(true)` cases are silent.
    ///
    /// Merge shape (matches `default_registry`): higher-explicit wins;
    /// higher-silent doesn't clear lower. A user's `~/.npmrc strict-ssl=false`
    /// persists across projects unless a project explicitly says `=true`.
    pub strict_ssl: Option<TaggedBool>,

    /// Global mTLS client certificate file (`certfile=<path>`). Pairs
    /// with [`Self::identity_keyfile`]. Atomicity: both must be set
    /// or both absent — `finalize()` enforces this with a fatal
    /// `cfg.errors` entry citing the present line.
    pub identity_certfile: Option<TaggedPath>,

    /// Global mTLS private key file (`keyfile=<path>`). Pairs with
    /// [`Self::identity_certfile`].
    pub identity_keyfile: Option<TaggedPath>,

    /// Per-origin TLS settings, keyed by `//host[:port]/`. Looked up
    /// via [`NpmrcConfig::tls_for_origin`] with the same `(host,
    /// Some(port))` → `(host, None)` fallback rule the auth path uses.
    pub per_origin: HashMap<OriginKey, OriginTlsOverrides>,
}

impl TlsOverrides {
    /// Whether certificates are checked against the default roots alone: no
    /// extra roots, no `strict-ssl=false` and no per-origin settings.
    pub fn uses_default_trust(&self) -> bool {
        self.is_empty()
    }
}

pub(crate) fn validate_pem_root_with_prefix(
    pem_bytes: &[u8],
    prefix: &str,
) -> Result<Vec<Vec<u8>>, lpm_common::LpmError> {
    use base64::Engine as _;
    let text = std::str::from_utf8(pem_bytes).map_err(|e| {
        lpm_common::LpmError::Cert(format!("{prefix}: PEM is not valid UTF-8: {e}"))
    })?;
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    if !text.contains(BEGIN) {
        return Err(lpm_common::LpmError::Cert(format!(
            "{prefix}: no '{BEGIN}' marker"
        )));
    }
    let mut cursor = text;
    let mut block_no: usize = 0;
    let mut ders = Vec::new();
    while let Some(begin_off) = cursor.find(BEGIN) {
        block_no += 1;
        let after_begin = &cursor[begin_off + BEGIN.len()..];
        let end_off = after_begin.find(END).ok_or_else(|| {
            lpm_common::LpmError::Cert(format!("{prefix} block #{block_no}: no '{END}' marker"))
        })?;
        let body: String = after_begin[..end_off]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if body.is_empty() {
            return Err(lpm_common::LpmError::Cert(format!(
                "{prefix} block #{block_no}: empty certificate body"
            )));
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&body)
            .map_err(|e| {
                lpm_common::LpmError::Cert(format!(
                    "{prefix} block #{block_no}: certificate body is not valid base64: {e}"
                ))
            })?;
        if decoded.is_empty() {
            return Err(lpm_common::LpmError::Cert(format!(
                "{prefix} block #{block_no}: certificate body decodes to zero bytes"
            )));
        }
        ders.push(decoded);
        cursor = &after_begin[end_off + END.len()..];
    }
    Ok(ders)
}

impl TlsOverrides {
    pub(crate) fn is_empty(&self) -> bool {
        self.extra_roots.is_empty()
            && self.additive_roots.is_empty()
            && !matches!(self.strict_ssl.as_ref(), Some(setting) if !setting.value)
            && self.identity_certfile.is_none()
            && self.identity_keyfile.is_none()
            && self.per_origin.is_empty()
    }

    pub fn has_non_additive_overrides(&self) -> bool {
        !self.extra_roots.is_empty()
            || matches!(self.strict_ssl.as_ref(), Some(setting) if !setting.value)
            || self.identity_certfile.is_some()
            || self.identity_keyfile.is_some()
            || !self.per_origin.is_empty()
    }

    /// Compute a canonical SHA-256 fingerprint of all effective TLS overrides
    /// for security-preserving workspace equivalence grouping.
    ///
    /// Returns `Ok(None)` when no custom TLS overrides are active, `Ok(Some(digest))`
    /// when every configured TLS input can be uniquely identified, or `Err(())`
    /// when a configured file path is relative without a resolved anchor and
    /// cannot be canonicalized unambiguously.
    pub(crate) fn workspace_fingerprint(&self) -> Result<Option<[u8; 32]>, ()> {
        use sha2::{Digest, Sha256};

        if self.is_empty() {
            return Ok(None);
        }

        let mut hasher = Sha256::new();
        hasher.update(b"lpm-tls-workspace-v1\0");

        let strict_ssl_disabled = matches!(self.strict_ssl.as_ref(), Some(t) if !t.value);
        hasher.update([u8::from(strict_ssl_disabled)]);

        hasher.update((self.extra_roots.len() as u64).to_le_bytes());
        for root in &self.extra_roots {
            let bytes = root.pem_bytes.as_ref();
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }

        hasher.update((self.additive_roots.len() as u64).to_le_bytes());
        for root in &self.additive_roots {
            let bytes = root.pem_bytes.as_ref();
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }

        hash_optional_tagged_path(&mut hasher, self.identity_certfile.as_ref())?;
        hash_optional_tagged_path(&mut hasher, self.identity_keyfile.as_ref())?;

        let mut per_origin: Vec<(&OriginKey, &OriginTlsOverrides)> = self
            .per_origin
            .iter()
            .filter(|(_, overrides)| !overrides.is_empty())
            .collect();
        per_origin.sort_unstable_by(|(left, _), (right, _)| {
            left.host_lower
                .cmp(&right.host_lower)
                .then_with(|| left.port.cmp(&right.port))
        });
        hasher.update((per_origin.len() as u64).to_le_bytes());
        for (origin, overrides) in per_origin {
            hasher.update((origin.host_lower.len() as u64).to_le_bytes());
            hasher.update(origin.host_lower.as_bytes());
            match origin.port {
                Some(port) => {
                    hasher.update([1u8]);
                    hasher.update(port.to_le_bytes());
                }
                None => hasher.update([0u8]),
            }
            hasher.update((overrides.cafiles.len() as u64).to_le_bytes());
            for cafile in &overrides.cafiles {
                hash_tagged_path(&mut hasher, cafile)?;
            }
            hash_optional_tagged_path(&mut hasher, overrides.certfile.as_ref())?;
            hash_optional_tagged_path(&mut hasher, overrides.keyfile.as_ref())?;
        }

        Ok(Some(hasher.finalize().into()))
    }
}

fn hash_optional_tagged_path(
    hasher: &mut sha2::Sha256,
    path: Option<&TaggedPath>,
) -> Result<(), ()> {
    use sha2::Digest as _;

    match path {
        Some(tagged) => {
            hasher.update([1u8]);
            hash_tagged_path(hasher, tagged)
        }
        None => {
            hasher.update([0u8]);
            Ok(())
        }
    }
}

fn hash_tagged_path(hasher: &mut sha2::Sha256, tagged: &TaggedPath) -> Result<(), ()> {
    use sha2::Digest as _;

    let resolved = tagged.resolve();
    let canonical = match std::fs::canonicalize(&resolved) {
        Ok(canonical) => canonical,
        Err(_) if resolved.is_absolute() => resolved,
        Err(_) => return Err(()),
    };
    let path_bytes = canonical.as_os_str().as_encoded_bytes();
    hasher.update((path_bytes.len() as u64).to_le_bytes());
    hasher.update(path_bytes);

    match std::fs::metadata(&canonical) {
        Ok(metadata) => {
            hasher.update([1u8]);
            hasher.update(metadata.len().to_le_bytes());
            if let Ok(modified) = metadata.modified()
                && let Ok(duration) = modified.duration_since(std::time::UNIX_EPOCH)
            {
                hasher.update([1u8]);
                hasher.update(duration.as_secs().to_le_bytes());
                hasher.update(duration.subsec_nanos().to_le_bytes());
            } else {
                hasher.update([0u8]);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                hasher.update(metadata.dev().to_le_bytes());
                hasher.update(metadata.ino().to_le_bytes());
                hasher.update(metadata.ctime().to_le_bytes());
                hasher.update(metadata.ctime_nsec().to_le_bytes());
            }
        }
        Err(_) => {
            hasher.update([0u8]);
        }
    }
    Ok(())
}

/// Origin key for auth lookup: case-insensitive host + optional port.
///
/// `port` is `Option<u16>`:
/// - `None` — port was unspecified in the npmrc key (`//host/`). The
///   stored entry matches request URLs without an explicit non-default port.
/// - `Some(p)` — port was explicit (`//host:p/`). The stored entry
///   matches only that exact port.
///
/// Scheme is intentionally absent — npm's nerf-dart auth keys
/// (`//host[:port]/`) are scheme-agnostic. The `--insecure` flag
/// governs the http/https decision separately at request-build time.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OriginKey {
    pub host_lower: String,
    pub port: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AuthScope {
    pub origin: OriginKey,
    pub path_prefix: Arc<str>,
}

impl AuthScope {
    pub fn from_origin(origin: OriginKey) -> Self {
        Self {
            origin,
            path_prefix: Arc::from("/"),
        }
    }

    pub(super) fn from_npmrc_scope(scope: &str) -> Option<Self> {
        // A query or fragment is no part of a request's path, so no request
        // matches a scope that has one, and it may hold a token.
        if scope.contains(['?', '#']) {
            return None;
        }
        let (host_port, path) = scope.split_once('/').unwrap_or((scope, ""));
        let origin = OriginKey::from_host_port_str(host_port, None)?;
        let path_prefix = if path.is_empty() {
            Arc::from("/")
        } else {
            let mut normalized = String::with_capacity(path.len() + 2);
            normalized.push('/');
            normalized.push_str(path.trim_matches('/'));
            normalized.push('/');
            Arc::from(normalized)
        };
        Some(Self {
            origin,
            path_prefix,
        })
    }

    pub(super) fn from_request_url(url: &str) -> Option<Self> {
        let parsed = reqwest::Url::parse(url).ok()?;
        let origin = OriginKey::from_parsed_url(&parsed)?;
        let path = parsed.path();
        let path_prefix = if path.is_empty() || path == "/" {
            Arc::from("/")
        } else {
            let mut normalized = String::with_capacity(path.len() + 2);
            normalized.push('/');
            normalized.push_str(path.trim_matches('/'));
            normalized.push('/');
            Arc::from(normalized)
        };
        Some(Self {
            origin,
            path_prefix,
        })
    }

    pub(super) fn matches(&self, origin: &OriginKey, path: &str) -> bool {
        self.origin == *origin
            && lpm_common::path_matches_base_scope(path, self.path_prefix.as_ref())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ScopeSet {
    by_origin: HashMap<OriginKey, HashSet<Arc<str>>>,
}

impl ScopeSet {
    pub(super) fn insert(&mut self, scope: AuthScope) {
        self.by_origin
            .entry(scope.origin)
            .or_default()
            .insert(scope.path_prefix);
    }

    pub(super) fn matches(&self, scope: &AuthScope) -> bool {
        self.by_origin.get(&scope.origin).is_some_and(|prefixes| {
            prefixes.iter().any(|trusted_prefix| {
                lpm_common::path_matches_base_scope(
                    scope.path_prefix.as_ref(),
                    trusted_prefix.as_ref(),
                )
            })
        })
    }

    pub(super) fn has_origin(&self, origin: &OriginKey) -> bool {
        self.by_origin.contains_key(origin)
    }
}

/// Trusted registry endpoints that a project-local `.npmrc` may bind
/// allowlisted `${VAR}` credential references to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct TrustedProjectAuthScopes {
    /// Registry endpoints explicitly listed in `LPM_TRUSTED_REGISTRIES`.
    /// Authorizes allowlisted custom-suffix token variables on canonical hosts
    /// as well as custom registries.
    pub(super) explicit: ScopeSet,
    /// Registry endpoints authorized implicitly by registry env overrides
    /// (`LPM_REGISTRY`, `NPM_CONFIG_REGISTRY`, `npm_config_registry`) or
    /// lower-precedence global/user `.npmrc` layers.
    pub(super) general: ScopeSet,
    /// Active effective LPM registry scope (`--registry`, or `LPM_REGISTRY_URL`
    /// when `--registry` is not passed), trusted only for `LPM_TOKEN` and
    /// `LPM_REGISTRY_TOKEN`.
    pub(super) lpm_only: ScopeSet,
}

impl TrustedProjectAuthScopes {
    pub(super) fn push_explicit(&mut self, scope: AuthScope) {
        self.explicit.insert(scope);
    }

    pub(super) fn push_general(&mut self, scope: AuthScope) {
        self.general.insert(scope);
    }

    pub(super) fn push_lpm_only(&mut self, scope: AuthScope) {
        self.lpm_only.insert(scope);
    }

    pub(super) fn allows_explicit(&self, scope: &AuthScope) -> bool {
        self.explicit.matches(scope)
    }

    pub(super) fn allows_general(&self, scope: &AuthScope) -> bool {
        self.explicit.matches(scope) || self.general.matches(scope)
    }

    pub(super) fn allows_lpm_only(&self, scope: &AuthScope) -> bool {
        self.lpm_only.matches(scope)
    }

    pub(super) fn has_trusted_origin(&self, origin: &OriginKey, var_name: &str) -> bool {
        self.explicit.has_origin(origin)
            || self.general.has_origin(origin)
            || (matches!(var_name, "LPM_TOKEN" | "LPM_REGISTRY_TOKEN")
                && self.lpm_only.has_origin(origin))
    }

    pub(super) fn allows(&self, scope: &AuthScope, var_name: &str) -> bool {
        if self.allows_general(scope) {
            return true;
        }
        matches!(var_name, "LPM_TOKEN" | "LPM_REGISTRY_TOKEN") && self.allows_lpm_only(scope)
    }
}

impl std::fmt::Display for AuthScope {
    /// Renders for warnings: the origin, with `…` for a path, as some
    /// registries put a token in it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.path_prefix.as_ref() == "/" {
            write!(f, "{}", self.origin)
        } else {
            write!(f, "{}…/", self.origin)
        }
    }
}

impl std::fmt::Display for OriginKey {
    /// Renders for use in user-facing warnings. Mirrors the npmrc
    /// nerf-dart format the user wrote: `//host/` if port is None,
    /// `//host:p/` if explicit.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.port {
            Some(p) => write!(f, "//{}:{}/", self.host_lower, p),
            None => write!(f, "//{}/", self.host_lower),
        }
    }
}

impl OriginKey {
    /// Parse a `host` or `host:port` literal. `default_port` is used iff
    /// the literal omits a port AND the caller has a concrete fallback
    /// in mind (request URL parsing). For npmrc parsing the caller
    /// passes `None` so omitted port stays `None`.
    fn from_host_port_str(host_port: &str, default_port: Option<u16>) -> Option<Self> {
        // `user@host` names a user, not a host: no request goes to such a
        // host, and an auth key holding one may hold a pasted token.
        if host_port.contains('@') {
            return None;
        }
        // IPv6 literals: `[::1]:8080` or `[::1]`. We see them in real
        // testing fixtures occasionally; handle gracefully.
        if let Some(rest) = host_port.strip_prefix('[') {
            let close = rest.find(']')?;
            let host = &rest[..close];
            let after = &rest[close + 1..];
            let port = if let Some(p) = after.strip_prefix(':') {
                Some(p.parse::<u16>().ok()?)
            } else if after.is_empty() {
                default_port
            } else {
                return None;
            };
            return Some(Self {
                host_lower: host.to_ascii_lowercase(),
                port,
            });
        }
        match host_port.rsplit_once(':') {
            Some((host, port_str)) if !host.is_empty() => Some(Self {
                host_lower: host.to_ascii_lowercase(),
                port: Some(port_str.parse().ok()?),
            }),
            _ => Some(Self {
                host_lower: host_port.to_ascii_lowercase(),
                port: default_port,
            }),
        }
    }

    /// Build from a fully-formed request URL the way the dispatcher will
    /// see it. A missing/default port remains `None`; a non-default explicit
    /// port remains `Some(port)`, matching WHATWG `URL.host` and npm 12's
    /// registry-auth scoping.
    ///
    /// Delegates to `reqwest::Url::parse` (the RFC 3986 parser reqwest
    /// itself uses to dispatch) so the host extracted here matches the
    /// host reqwest will connect to. The previous implementation
    /// hand-rolled `split_once("://")` + `split(['/','?','#'])`, which
    /// never stripped `userinfo`: a URL like
    /// `https://attacker.com@registry.npmjs.org/foo` produced host
    /// `attacker.com@registry.npmjs.org` for auth matching while
    /// reqwest connected to `registry.npmjs.org` — a cross-origin
    /// auth-leak window for any URL flowing through a lockfile or
    /// registry-metadata field.
    pub fn from_request_url(url: &str) -> Option<Self> {
        let parsed = reqwest::Url::parse(url).ok()?;
        Self::from_parsed_url(&parsed)
    }

    pub(crate) fn from_parsed_url(parsed: &reqwest::Url) -> Option<Self> {
        if !matches!(parsed.scheme(), "https" | "http") {
            return None;
        }
        let host = parsed.host_str()?;
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        Some(Self {
            host_lower: host.to_ascii_lowercase(),
            port: parsed.port(),
        })
    }
}

/// Auth credential to attach to a request.
///
/// Each variant carries the [`AuthScope`] the credential is scoped to.
/// `RegistryClient::get_npm_metadata_from` re-verifies that this scope
/// is compatible with the destination URL via [`Self::matches_destination`]
/// before sending the `Authorization` header, so a routing bug elsewhere
/// can't leak a token cross-origin.
///
/// Secret material is wrapped in [`SecretString`]; hand-written `Debug`
/// below prints `[REDACTED]` and never the raw token.
#[derive(Clone)]
pub enum RegistryAuth {
    /// Sent as `Authorization: Bearer <token>`. From `_authToken=...`.
    Bearer {
        scope: AuthScope,
        token: SecretString,
    },
    /// Sent as `Authorization: Basic <b64>`. From `_auth=...` directly,
    /// or computed by joining `username` + base64-decoded `_password`.
    Basic {
        scope: AuthScope,
        credential: SecretString,
    },
}

impl RegistryAuth {
    /// The origin this credential is scoped to. The fetch site uses
    /// this to verify the destination URL before attaching auth —
    /// never trust a separately-supplied auth/URL pair.
    pub fn origin(&self) -> &OriginKey {
        match self {
            Self::Bearer { scope, .. } | Self::Basic { scope, .. } => &scope.origin,
        }
    }

    pub fn scope(&self) -> &AuthScope {
        match self {
            Self::Bearer { scope, .. } | Self::Basic { scope, .. } => scope,
        }
    }

    /// Whether this credential is acceptable to attach to a request to
    /// `dest`. Mirrors the [`NpmrcConfig::auth_for_url`] match rule:
    /// same canonical host and the same explicit-port posture.
    pub fn matches_destination(&self, dest: &reqwest::Url) -> bool {
        let Some(origin) = OriginKey::from_parsed_url(dest) else {
            return false;
        };
        self.matches_origin_path(&origin, dest.path())
    }

    pub(crate) fn matches_origin_path(&self, origin: &OriginKey, path: &str) -> bool {
        self.scope().matches(origin, path)
    }

    /// Stable auth identity for security-preserving workspace grouping.
    /// The digest keeps raw credential material out of grouping keys and logs.
    pub(crate) fn credential_fingerprint(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};

        let mut hasher = Sha256::new();
        match self {
            Self::Bearer { token, .. } => {
                hasher.update(b"bearer:");
                hasher.update(token.expose_secret().as_bytes());
            }
            Self::Basic { credential, .. } => {
                hasher.update(b"basic:");
                hasher.update(credential.expose_secret().as_bytes());
            }
        }
        hasher.finalize().into()
    }
}

impl std::fmt::Debug for RegistryAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bearer { .. } => {
                f.write_str("RegistryAuth::Bearer { scope: [REDACTED], token: [REDACTED] }")
            }
            Self::Basic { .. } => {
                f.write_str("RegistryAuth::Basic { scope: [REDACTED], credential: [REDACTED] }")
            }
        }
    }
}

impl PartialEq for RegistryAuth {
    /// Equality by variant + origin + secret material. For test
    /// ergonomics; production code should never compare auth
    /// credentials directly.
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Bearer {
                    scope: a_s,
                    token: a_t,
                },
                Self::Bearer {
                    scope: b_s,
                    token: b_t,
                },
            ) => a_s == b_s && a_t.expose_secret() == b_t.expose_secret(),
            (
                Self::Basic {
                    scope: a_s,
                    credential: a_c,
                },
                Self::Basic {
                    scope: b_s,
                    credential: b_c,
                },
            ) => a_s == b_s && a_c.expose_secret() == b_c.expose_secret(),
            _ => false,
        }
    }
}

impl Eq for RegistryAuth {}

/// A value that remembers where it came from. Threaded through layered
/// merges so finalize warnings can cite the contributing source file
/// (and line, when relevant) — not just the host/port the credential
/// was for.
#[derive(Clone)]
pub(super) struct TaggedValue {
    value: String,
    source: String,
    line: usize,
}

impl std::fmt::Debug for TaggedValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaggedValue")
            .field("value", &"[REDACTED]")
            .field("source", &self.source)
            .field("line", &self.line)
            .finish()
    }
}

impl TaggedValue {
    pub(super) fn new(value: String, source: &str, line: usize) -> Self {
        Self {
            value,
            source: source.to_string(),
            line,
        }
    }
}

/// Per-origin auth buffer. Holds raw tagged subkeys until
/// `NpmrcConfig::finalize` resolves them into a concrete
/// `RegistryAuth`. Buffers persist across `merge_over` so subkeys set
/// by different layers (e.g., system-wide `username` + per-user
/// `_password`) compose correctly.
#[derive(Default, Clone, Debug)]
pub(super) struct AuthBuffer {
    pub(super) auth_token: Option<TaggedValue>,
    pub(super) auth_b64: Option<TaggedValue>,
    pub(super) username: Option<TaggedValue>,
    pub(super) password_b64: Option<TaggedValue>,
}

impl AuthBuffer {
    /// Resolve to a final `RegistryAuth`, or `None` if nothing usable.
    /// Precedence matches npm: `_authToken` > `_auth` > `username`+`_password`.
    /// Warnings about partial/malformed credentials cite the source
    /// label of whichever subkey contributed the partial state.
    pub(super) fn resolve(
        self,
        scope: &AuthScope,
        warnings: &mut Vec<String>,
    ) -> Option<RegistryAuth> {
        if let Some(t) = self.auth_token
            && !t.value.is_empty()
        {
            return Some(RegistryAuth::Bearer {
                scope: scope.clone(),
                token: SecretString::from(t.value),
            });
        }
        if let Some(b) = self.auth_b64
            && !b.value.is_empty()
        {
            return Some(RegistryAuth::Basic {
                scope: scope.clone(),
                credential: SecretString::from(b.value),
            });
        }
        match (self.username, self.password_b64) {
            (Some(user), Some(pw_tagged)) => {
                if user.value.is_empty() || pw_tagged.value.is_empty() {
                    return None;
                }
                let pw = match base64::engine::general_purpose::STANDARD.decode(&pw_tagged.value) {
                    Ok(bytes) => match String::from_utf8(bytes) {
                        Ok(s) => s,
                        Err(_) => {
                            lpm_common::push_npmrc_diagnostic(warnings, &pw_tagged.source, || {
                                format!(
                                    "{}:{}: {} _password is not valid UTF-8 after base64 decode; ignoring credential",
                                    pw_tagged.source, pw_tagged.line, scope
                                )
                            });
                            return None;
                        }
                    },
                    Err(_) => {
                        lpm_common::push_npmrc_diagnostic(warnings, &pw_tagged.source, || {
                            format!(
                                "{}:{}: {} _password is not valid base64; ignoring credential",
                                pw_tagged.source, pw_tagged.line, scope
                            )
                        });
                        return None;
                    }
                };
                let combined = format!("{}:{}", user.value, pw);
                let encoded = base64::engine::general_purpose::STANDARD.encode(combined.as_bytes());
                Some(RegistryAuth::Basic {
                    scope: scope.clone(),
                    credential: SecretString::from(encoded),
                })
            }
            (Some(user), None) => {
                lpm_common::push_npmrc_diagnostic(warnings, &user.source, || {
                    format!(
                        "{}:{}: {} has username but no _password (across all merged layers); ignoring partial credential",
                        user.source, user.line, scope
                    )
                });
                None
            }
            (None, Some(pw_tagged)) => {
                lpm_common::push_npmrc_diagnostic(warnings, &pw_tagged.source, || {
                    format!(
                        "{}:{}: {} has _password but no username (across all merged layers); ignoring partial credential",
                        pw_tagged.source, pw_tagged.line, scope
                    )
                });
                None
            }
            (None, None) => None,
        }
    }

    /// Merge `other` ON TOP OF `self` per subkey. `other`'s `Some` slots
    /// overwrite `self`'s; `other`'s `None` slots leave `self` unchanged.
    /// This is what makes cross-layer credential composition work
    /// (e.g., `username` from system-wide, `_password` from project).
    pub(super) fn merge_over(&mut self, other: AuthBuffer) {
        if other.auth_token.is_some() {
            self.auth_token = other.auth_token;
        }
        if other.auth_b64.is_some() {
            self.auth_b64 = other.auth_b64;
        }
        if other.username.is_some() {
            self.username = other.username;
        }
        if other.password_b64.is_some() {
            self.password_b64 = other.password_b64;
        }
    }
}
