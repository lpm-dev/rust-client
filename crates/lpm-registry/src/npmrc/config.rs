use super::types::{
    AuthBuffer, AuthScope, OriginKey, OriginTlsOverrides, RegistryAuth, RegistryTarget, TaggedBool,
    TaggedPackageImportMethod, TaggedPath, TaggedReplaceRegistryHost, TaggedRoot, TlsOverrides,
};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug)]
pub(super) struct UnknownConfig {
    /// The key as the file spells it, or `None` when it doesn't read as a
    /// config key name and may be a credential written on a line of its own.
    pub key: Option<String>,
    pub source: String,
    pub line: usize,
}

/// Parsed `.npmrc` config, mergeable across precedence layers.
///
/// Two-phase lifecycle:
///
/// 1. **Build**: call `parse_layer` on each of the four `.npmrc` files
///    (system → user → project order, lowest precedence first), or use
///    `parse` for single-file convenience. `merge_over` composes the
///    layers — including raw auth subkeys, so `username` from one file
///    and `_password` from another will combine.
/// 2. **Finalize**: call `finalize` once after all layers are merged.
///    This resolves the per-origin auth buffers into concrete
///    `RegistryAuth` entries and emits warnings for any partial /
///    malformed credentials.
///
/// `parse` does both for the common single-file case so most call sites
/// don't have to think about it. The filesystem walker uses the layered
/// API explicitly.
#[derive(Default)]
pub struct NpmrcConfig {
    /// Default registry, if any layer set `registry=<url>`.
    pub default_registry: Option<RegistryTarget>,
    /// Scope → registry. Keys include the leading `@` and are
    /// ASCII-lowercased.
    pub scope_registries: HashMap<String, RegistryTarget>,
    /// Origin → auth. Empty until `finalize()` is called. Populated from
    /// `auth_buffers` at finalize time so cross-layer credential merging
    /// works.
    pub origin_auth: HashMap<AuthScope, Arc<RegistryAuth>>,
    auth_by_origin: HashMap<OriginKey, HashMap<Arc<str>, Arc<RegistryAuth>>>,
    /// Non-fatal parse messages: malformed lines, deferred-feature
    /// (mTLS / per-origin TLS) notices. Caller dumps via `output::warn`.
    pub warnings: Vec<String>,
    /// Security-grade warnings: facts the caller MUST surface even
    /// under `--json` output (where regular warnings are silenced to
    /// keep stdout structured). Carries refusal details for project-local
    /// `.npmrc` TLS downgrades and env-backed auth/routing.
    pub security_warnings: Vec<String>,
    /// Fatal parse errors: missing env-var interpolation, unreadable
    /// `cafile=` paths. Caller surfaces and exits non-zero before any
    /// network. npm errors here too, so we match.
    pub errors: Vec<String>,
    /// TLS overrides — `cafile=` / `ca=` extra roots and `strict-ssl=false`.
    /// Wired by `RegistryClient::with_tls_overrides` at install start.
    pub tls: TlsOverrides,
    /// `engine-strict=true|false` parsed across merged `.npmrc` layers.
    pub engine_strict: Option<TaggedBool>,
    /// `engine-strict=true|false` parsed specifically from the project `.npmrc` layer.
    pub project_engine_strict: Option<TaggedBool>,
    /// `engine-strict=true|false` parsed from non-project `.npmrc` layers (user / global).
    pub user_engine_strict: Option<TaggedBool>,
    /// `hoist=true|false` parsed across merged `.npmrc` layers (`hoist=false` disables
    /// the hidden private fallback `node_modules/.lpm/node_modules/`).
    pub hoist: Option<TaggedBool>,
    /// `dedupe-peer-dependents=true|false` parsed across merged `.npmrc` layers.
    pub dedupe_peer_dependents: Option<TaggedBool>,
    /// `package-import-method=auto|hardlink|clone|copy|clone-or-copy` parsed across `.npmrc` layers.
    pub package_import_method: Option<TaggedPackageImportMethod>,
    /// `replace-registry-host=always|npmjs|never` parsed across `.npmrc` layers.
    pub replace_registry_host: Option<TaggedReplaceRegistryHost>,

    /// Raw auth state across all merged layers, indexed by origin. Each
    /// `AuthBuffer` holds tagged subkeys (value + source label + line)
    /// that survive `merge_over`. Consumed and cleared by `finalize`.
    /// Private — callers should reach for `origin_auth` after finalize,
    /// or `auth_for_url` for lookup.
    pub(super) auth_buffers: HashMap<AuthScope, AuthBuffer>,
    pub(super) default_registry_cleared: bool,
    pub(super) cleared_scope_registries: std::collections::HashSet<String>,

    pub(super) pending_ca_roots: Option<Vec<TaggedRoot>>,
    pub(super) pending_cafile: Option<TaggedPath>,
    pub(super) strict_npmrc: Option<TaggedBool>,
    pub(super) unknown_configs: Vec<UnknownConfig>,
    pub(super) unknown_configs_suppressed: usize,
    pub(super) expanded_data_bytes: usize,
    pub(super) npm_token_env_bound_other_host: bool,

    /// Whether `finalize()` has been called. Used as a debug-assert
    /// guard in `auth_for_url`; production code that forgets to
    /// finalize will get an empty `origin_auth` map and miss every
    /// lookup, which is a loud-but-correct failure mode (no auth gets
    /// silently sent without explicit finalize).
    pub(super) finalized: bool,
}

impl std::fmt::Debug for NpmrcConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NpmrcConfig")
            .field("has_default_registry", &self.default_registry.is_some())
            .field("scope_registry_count", &self.scope_registries.len())
            .field("auth_scope_count", &self.origin_auth.len())
            .field("pending_auth_scope_count", &self.auth_buffers.len())
            .field("warnings", &self.warnings)
            .field("security_warnings", &self.security_warnings)
            .field("errors", &self.errors)
            .field("has_tls_overrides", &!self.tls.is_empty())
            .field("finalized", &self.finalized)
            .finish()
    }
}

impl NpmrcConfig {
    pub(super) fn push_warning(&mut self, source_label: &str, make: impl FnOnce() -> String) {
        lpm_common::push_npmrc_diagnostic(&mut self.warnings, source_label, make);
    }

    pub(super) fn push_security_warning(
        &mut self,
        source_label: &str,
        make: impl FnOnce() -> String,
    ) {
        lpm_common::push_npmrc_diagnostic(&mut self.security_warnings, source_label, make);
    }

    pub(super) fn push_error(&mut self, source_label: &str, make: impl FnOnce() -> String) {
        lpm_common::push_npmrc_diagnostic(&mut self.errors, source_label, make);
    }

    pub(super) fn push_unknown_config(&mut self, key: Option<&str>, source: &str, line: usize) {
        if self.unknown_configs.len() < lpm_common::NPMRC_DIAGNOSTIC_LIMIT {
            self.unknown_configs.push(UnknownConfig {
                key: key.map(str::to_string),
                source: source.to_string(),
                line,
            });
        } else {
            self.unknown_configs_suppressed = self.unknown_configs_suppressed.saturating_add(1);
        }
    }

    /// Resolve all per-origin auth buffers into concrete `RegistryAuth`
    /// entries. Idempotent — calling twice is a no-op (the buffers are
    /// drained on first call). Emits warnings for any partial / malformed
    /// credentials, citing the source label of whichever subkey contributed
    /// the partial state.
    ///
    /// Also enforces the GLOBAL mTLS identity XOR contract: `certfile=` and
    /// `keyfile=` at the top level must both be set or both absent. A
    /// half-configured global identity gets a fatal `cfg.errors` entry
    /// citing the present line and naming the missing key. The same contract
    /// for per-origin identities is enforced at client-build time, so a
    /// half-config for an unreached origin never aborts the install.
    pub fn finalize(&mut self) {
        if self.finalized {
            return;
        }
        let buffers = std::mem::take(&mut self.auth_buffers);
        for (scope, buf) in buffers {
            if let Some(auth) = buf.resolve(&scope, &mut self.warnings) {
                self.origin_auth.insert(scope, Arc::new(auth));
            }
        }
        self.auth_by_origin = HashMap::with_capacity(self.origin_auth.len());
        for auth in self.origin_auth.values() {
            if lpm_common::path_has_encoded_traversal(auth.scope().path_prefix.as_ref()) {
                continue;
            }
            let normalized = lpm_common::normalize_scope_path(auth.scope().path_prefix.as_ref());
            self.auth_by_origin
                .entry(auth.origin().clone())
                .or_default()
                .insert(
                    Arc::from(normalized.trim_end_matches('/')),
                    Arc::clone(auth),
                );
        }
        self.materialize_global_tls();
        // GLOBAL mTLS identity XOR check. Per-origin identities are validated
        // at client-build time, not here — unreached half-configs must not
        // abort unrelated installs.
        match (
            self.tls.identity_certfile.as_ref(),
            self.tls.identity_keyfile.as_ref(),
        ) {
            (Some(cert), None) => {
                let source = cert.source.clone();
                let line = cert.line;
                self.push_error(&source, || {
                    format!(
                        "{source}:{line}: 'certfile' (mTLS client cert) is set but 'keyfile' is missing across all merged layers; both must be set or both absent"
                    )
                });
            }
            (None, Some(key)) => {
                let source = key.source.clone();
                let line = key.line;
                self.push_error(&source, || {
                    format!(
                        "{source}:{line}: 'keyfile' (mTLS private key) is set but 'certfile' is missing across all merged layers; both must be set or both absent"
                    )
                });
            }
            // (Some, Some) → complete pair, validated further at
            // identity-load time (concat + Identity::from_pem).
            // (None, None) → no global mTLS, nothing to check.
            _ => {}
        }
        let strict_npmrc = self
            .strict_npmrc
            .as_ref()
            .is_some_and(|setting| setting.value);
        for unknown in std::mem::take(&mut self.unknown_configs) {
            let describe = || match &unknown.key {
                Some(key) if is_known_third_party_lifecycle_npmrc_key(key) => format!(
                    "{}:{}: unsupported tool-specific npm config '{key}' — LPM does not forward .npmrc tool settings to lifecycle scripts; set the corresponding environment variable and approve it via `lpm.scripts.passEnv` if needed",
                    unknown.source, unknown.line
                ),
                Some(key) => format!(
                    "{}:{}: unknown npm config '{key}' — check the key spelling",
                    unknown.source, unknown.line
                ),
                None => format!(
                    "{}:{}: unknown npm config, not shown because it may be a credential — check the line",
                    unknown.source, unknown.line
                ),
            };
            if strict_npmrc {
                self.push_error(&unknown.source, describe);
            } else {
                self.push_warning(&unknown.source, describe);
            }
        }
        if self.unknown_configs_suppressed > 0 {
            let suppressed = std::mem::take(&mut self.unknown_configs_suppressed);
            let destination = if strict_npmrc {
                &mut self.errors
            } else {
                &mut self.warnings
            };
            lpm_common::push_npmrc_diagnostic(destination, "npmrc", || {
                format!("{suppressed} additional unknown npm configuration keys suppressed")
            });
        }
        self.finalized = true;
    }

    /// True when any `.npmrc` layer (including a refused untrusted project layer)
    /// referenced `${NPM_TOKEN}` on a host other than `registry.npmjs.org:443`.
    #[inline]
    pub fn has_npm_token_env_other_host_binding(&self) -> bool {
        self.npm_token_env_bound_other_host
    }

    /// True when `self` and `other` have identical `NPM_TOKEN` host-binding
    /// rules (matching `npm_token_env_bound_other_host` flags and matching
    /// `origin_auth` scopes and credential fingerprints), so cloned clients
    /// may safely share fallback credential state without cross-project leaks.
    pub fn has_same_npm_token_host_binding_posture(&self, other: &Self) -> bool {
        if self.npm_token_env_bound_other_host != other.npm_token_env_bound_other_host {
            return false;
        }
        if self.origin_auth.is_empty() && other.origin_auth.is_empty() {
            return true;
        }
        self.origin_auth.len() == other.origin_auth.len()
            && self.origin_auth.iter().all(|(scope, auth)| {
                other.origin_auth.get(scope).is_some_and(|rhs| {
                    auth.credential_fingerprint() == rhs.credential_fingerprint()
                })
            })
    }

    /// True when `.npmrc` binds `token` (or `${NPM_TOKEN}`, even on an untrusted
    /// project-layer host whose interpolation was refused) exclusively to a host
    /// other than `registry.npmjs.org:443`. Prevents sending an internal or
    /// custom-registry `NPM_TOKEN` to public `registry.npmjs.org`.
    pub fn npm_token_bound_exclusively_to_other_host(&self, token: &str) -> bool {
        use base64::Engine as _;
        use secrecy::ExposeSecret as _;

        let mut bound_other = self.npm_token_env_bound_other_host;
        let mut bound_npmjs = false;
        for (scope, auth) in &self.origin_auth {
            let matches = match auth.as_ref() {
                RegistryAuth::Bearer { token: t, .. } => t.expose_secret() == token,
                RegistryAuth::Basic { credential, .. } => {
                    let raw = credential.expose_secret();
                    raw == token
                        || base64::engine::general_purpose::STANDARD
                            .decode(raw)
                            .ok()
                            .and_then(|bytes| String::from_utf8(bytes).ok())
                            .is_some_and(|decoded| {
                                decoded == token
                                    || decoded
                                        .split_once(':')
                                        .is_some_and(|(_, pass)| pass == token)
                            })
                }
            };
            if !matches {
                continue;
            }
            if scope.origin.host_lower == "registry.npmjs.org"
                && matches!(scope.origin.port, None | Some(443))
                && scope.path_prefix.as_ref() == "/"
            {
                bound_npmjs = true;
            } else {
                bound_other = true;
            }
        }
        bound_other && !bound_npmjs
    }

    /// Merge `other` ON TOP OF `self` — `other` wins on every key.
    /// Used by the walker to compose lower-precedence layers (system,
    /// user) under higher-precedence ones (project).
    ///
    /// Auth subkeys merge per-subkey: if `self` has `username` for an
    /// origin and `other` has `_password` for the same origin, the
    /// finalized result is a Basic credential composed from both.
    ///
    /// `merge_over` panics if either side has been finalized — finalize
    /// is the irreversible last step. Tests assert this contract.
    pub fn merge_over(&mut self, mut other: NpmrcConfig) {
        assert!(
            !self.finalized && !other.finalized,
            "merge_over called after finalize; auth buffers have already been drained"
        );
        let combined_expanded_bytes = self
            .expanded_data_bytes
            .saturating_add(other.expanded_data_bytes);
        if combined_expanded_bytes > lpm_common::NPMRC_INTERPOLATED_VALUE_CAP_BYTES {
            self.errors.append(&mut other.errors);
            self.push_error("npmrc", || {
                format!(
                    "aggregate npm configuration expansion exceeds the {}-byte limit across merged layers",
                    lpm_common::NPMRC_INTERPOLATED_VALUE_CAP_BYTES
                )
            });
            return;
        }
        self.expanded_data_bytes = combined_expanded_bytes;
        self.npm_token_env_bound_other_host |= other.npm_token_env_bound_other_host;
        if other.default_registry_cleared {
            self.default_registry = None;
            self.default_registry_cleared = true;
        } else if other.default_registry.is_some() {
            self.default_registry = other.default_registry;
            self.default_registry_cleared = false;
        }
        for scope in other.cleared_scope_registries {
            self.scope_registries.remove(&scope);
            self.cleared_scope_registries.insert(scope);
        }
        for (scope, target) in other.scope_registries {
            self.cleared_scope_registries.remove(&scope);
            self.scope_registries.insert(scope, target);
        }
        for (origin, other_buf) in other.auth_buffers {
            self.auth_buffers
                .entry(origin)
                .or_default()
                .merge_over(other_buf);
        }
        if other.pending_ca_roots.is_some() {
            self.pending_ca_roots = other.pending_ca_roots;
        }
        if other.pending_cafile.is_some() {
            self.pending_cafile = other.pending_cafile;
        }
        if other.strict_npmrc.is_some() {
            self.strict_npmrc = other.strict_npmrc;
        }
        if other.engine_strict.is_some() {
            self.engine_strict = other.engine_strict;
        }
        if other.project_engine_strict.is_some() {
            self.project_engine_strict = other.project_engine_strict;
        }
        if other.user_engine_strict.is_some() {
            self.user_engine_strict = other.user_engine_strict;
        }
        if other.hoist.is_some() {
            self.hoist = other.hoist;
        }
        if other.dedupe_peer_dependents.is_some() {
            self.dedupe_peer_dependents = other.dedupe_peer_dependents;
        }
        if other.package_import_method.is_some() {
            self.package_import_method = other.package_import_method;
        }
        if other.replace_registry_host.is_some() {
            self.replace_registry_host = other.replace_registry_host;
        }
        let unknown_capacity =
            lpm_common::NPMRC_DIAGNOSTIC_LIMIT.saturating_sub(self.unknown_configs.len());
        let other_unknown_count = other.unknown_configs.len();
        let retained_unknown_count = unknown_capacity.min(other_unknown_count);
        self.unknown_configs
            .extend(other.unknown_configs.drain(..retained_unknown_count));
        self.unknown_configs_suppressed = self
            .unknown_configs_suppressed
            .saturating_add(other.unknown_configs_suppressed)
            .saturating_add(other_unknown_count.saturating_sub(retained_unknown_count));
        // TLS overrides merge:
        // - `extra_roots`: concatenate, then deduplicate by `pem_bytes`
        //   keeping the FIRST source seen. Lower-precedence roots
        //   stay first in trust-chain order (reqwest treats all roots
        //   equivalently, but the chronological attribution helps
        //   error-citation stay stable across runs). Dedup matters
        //   for the common shop pattern where both `~/.npmrc` and a
        //   project `.npmrc` set `cafile=/etc/ssl/corp-ca.pem` — without
        //   it, validate_pem_root + from_pem run twice on identical bytes.
        // - `strict_ssl`: higher-explicit wins; higher-silent doesn't
        //   clear lower. Same shape as `default_registry` above. A user's
        //   `~/.npmrc strict-ssl=false` persists across projects unless a
        //   project explicitly says `=true`.
        self.tls.extra_roots.extend(other.tls.extra_roots);
        self.tls.additive_roots.extend(other.tls.additive_roots);
        if other.tls.strict_ssl.is_some() {
            self.tls.strict_ssl = other.tls.strict_ssl;
        }
        // Global mTLS identity: higher-explicit wins. The XOR-validation
        // contract (both certfile + keyfile, or neither) is enforced at
        // finalize time across all merged layers, so a user can legitimately
        // set `certfile=` in `~/.npmrc` and `keyfile=` in a project `.npmrc`
        // and have them compose.
        if other.tls.identity_certfile.is_some() {
            self.tls.identity_certfile = other.tls.identity_certfile;
        }
        if other.tls.identity_keyfile.is_some() {
            self.tls.identity_keyfile = other.tls.identity_keyfile;
        }
        // Per-origin TLS: each origin's settings merge independently via
        // `OriginTlsOverrides::merge_over`:
        // - higher-layer `cafile` values replace lower-layer values;
        // - `certfile` / `keyfile` higher-explicit wins.
        // The per-origin XOR-validation contract is NOT enforced here —
        // it's deferred to client-build time so a half-config for an origin
        // this invocation never reaches doesn't abort unrelated installs.
        for (origin, other_per_origin) in other.tls.per_origin {
            self.tls
                .per_origin
                .entry(origin)
                .or_default()
                .merge_over(other_per_origin);
        }
        self.warnings.extend(other.warnings);
        self.security_warnings.extend(other.security_warnings);
        self.errors.extend(other.errors);
    }

    /// Look up the registry target for a package, scope-aware.
    ///
    /// Resolution order:
    /// 1. `@scope/foo` and `scope_registries[@scope]` exists → that target.
    /// 2. `default_registry` is `Some` → that target.
    /// 3. `None` — caller falls back to `RouteMode` defaults.
    ///
    /// Both the stored scope keys (set in `classify_and_apply`) and the
    /// query scope are lowercased before comparison. Real-world npmrc
    /// files in the wild sometimes have `@MyCompany:registry=...`, and
    /// real install commands use `lpm install @MyCompany/foo` — both
    /// should resolve. npm-the-CLI normalizes the same way.
    pub fn target_for_package(&self, package_name: &str) -> Option<&RegistryTarget> {
        if let Some(scope_end) = package_name.find('/')
            && let Some(scope) = package_name.get(..scope_end)
            && scope.starts_with('@')
            && let Some(t) = self.scope_registries.get(&scope.to_ascii_lowercase())
        {
            return Some(t);
        }
        self.default_registry.as_ref()
    }

    /// Look up auth for a request URL we're about to send using npm's
    /// longest matching path-prefix semantics.
    ///
    /// Returns `None` if `finalize()` hasn't been called — auth_for_url
    /// reads from `origin_auth`, which is empty pre-finalize. The
    /// `debug_assert!` is a development-time signal; release builds
    /// silently miss the lookup, which is the safer failure mode (no
    /// credential leak, just a 401 that the user can debug).
    pub fn auth_for_url(&self, url: &str) -> Option<&RegistryAuth> {
        self.shared_auth_for_url(url).map(Arc::as_ref)
    }

    pub(crate) fn shared_auth_for_url(&self, url: &str) -> Option<&Arc<RegistryAuth>> {
        debug_assert!(
            self.finalized,
            "auth_for_url called before finalize() — credentials will silently miss"
        );
        let parsed = reqwest::Url::parse(url).ok()?;
        let origin = OriginKey::from_parsed_url(&parsed)?;
        self.shared_auth_for_origin_path(&origin, parsed.path())
    }

    pub(crate) fn shared_auth_for_origin_path(
        &self,
        origin: &OriginKey,
        path: &str,
    ) -> Option<&Arc<RegistryAuth>> {
        if lpm_common::path_has_encoded_traversal(path) {
            return None;
        }
        let credentials = self.auth_by_origin.get(origin)?;
        let normalized = lpm_common::normalize_scope_path(path);
        let mut candidate = normalized.trim_end_matches('/');
        loop {
            if let Some(auth) = credentials.get(candidate) {
                return auth.matches_origin_path(origin, path).then_some(auth);
            }
            let Some(parent_end) = candidate.rfind('/') else {
                return credentials
                    .get("")
                    .filter(|auth| auth.matches_origin_path(origin, path));
            };
            candidate = &candidate[..parent_end];
        }
    }

    /// Look up per-origin TLS settings for a request URL. Mirrors
    /// [`Self::auth_for_url`]'s match rule: try `(host, Some(port))`
    /// first, fall back to `(host, None)` so an `.npmrc` entry
    /// without an explicit port covers any port for that host.
    pub fn tls_for_url(&self, url: &str) -> Option<&OriginTlsOverrides> {
        let exact = OriginKey::from_request_url(url)?;
        self.tls_for_origin(&exact)
    }

    /// Look up per-origin TLS settings by `OriginKey`. Used by the
    /// per-origin client builder which already has the resolved origin
    /// and doesn't need a URL parse round-trip.
    pub fn tls_for_origin(&self, origin: &OriginKey) -> Option<&OriginTlsOverrides> {
        self.tls.per_origin.get(origin)
    }
}

/// Returns true for recognized third-party tool-specific `.npmrc` settings
/// (such as binary download mirrors or browser install toggles) that npm
/// historically exposed to lifecycle scripts as `npm_config_*` env vars.
fn is_known_third_party_lifecycle_npmrc_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    const KNOWN_EXACT: &[&str] = &[
        "electron_mirror",
        "electron_custom_dir",
        "electron_custom_filename",
        "puppeteer_download_host",
        "puppeteer_download_base_url",
        "puppeteer_skip_download",
        "puppeteer_skip_chromium_download",
        "puppeteer_executable_path",
        "puppeteer_cache_dir",
        "cypress_install_binary",
        "cypress_download_mirror",
        "prisma_engines_mirror",
        "sharp_binary_host",
        "sharp_libvips_binary_host",
        "sass_binary_site",
        "sentrycli_cdnurl",
        "chromedriver_cdnurl",
        "geckodriver_cdnurl",
        "operadriver_cdnurl",
        "canvas_binary_host_mirror",
        "sqlite3_binary_host_mirror",
        "better_sqlite3_binary_host_mirror",
        "node_sqlite3_binary_host_mirror",
        "swc_binary_site",
        "python_mirror",
        "disturl",
        "nodedir",
        "devdir",
    ];
    if KNOWN_EXACT.contains(&lower.as_str()) {
        return true;
    }
    const KNOWN_SUFFIXES: &[&str] = &[
        "_mirror",
        "_binary_host",
        "_binary_host_mirror",
        "_binary_site",
        "_cdnurl",
        "_download_host",
        "_download_base_url",
    ];
    KNOWN_SUFFIXES.iter().any(|suffix| lower.ends_with(suffix))
}

#[cfg(test)]
mod lifecycle_key_tests {
    use super::*;

    #[test]
    fn recognized_third_party_npmrc_keys_explain_non_forwarding_instead_of_spelling_error() {
        let mut config = NpmrcConfig::default();
        config.unknown_configs.push(UnknownConfig {
            source: ".npmrc".into(),
            line: 1,
            key: Some("electron_mirror".into()),
        });
        config.unknown_configs.push(UnknownConfig {
            source: ".npmrc".into(),
            line: 2,
            key: Some("regsitry".into()),
        });
        config.finalize();

        assert!(
            config.warnings.iter().any(|w| w.contains("electron_mirror")
                && w.contains("unsupported tool-specific npm config")
                && w.contains("passEnv")
                && !w.contains("check the key spelling")),
            "warnings: {:?}",
            config.warnings
        );
        assert!(
            config
                .warnings
                .iter()
                .any(|w| w.contains("regsitry") && w.contains("check the key spelling")),
            "warnings: {:?}",
            config.warnings
        );
    }
}
