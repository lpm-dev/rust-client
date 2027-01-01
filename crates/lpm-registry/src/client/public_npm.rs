use super::*;

fn npm_token_bound_to_other_host_in_npmrc(
    wired_npmrc: Option<&crate::npmrc::NpmrcConfig>,
    token: &str,
) -> bool {
    if let Some(npmrc) = wired_npmrc {
        return npmrc.npm_token_bound_exclusively_to_other_host(token);
    }
    let Ok(cwd) = std::env::current_dir() else {
        return false;
    };
    let npmrc = crate::npmrc::NpmrcConfig::load_from_filesystem(&cwd);
    npmrc.npm_token_bound_exclusively_to_other_host(token)
}

/// How one request reads the client's public npm registry: anonymously, or
/// with the credential `.npmrc` scopes to that registry.
///
/// Direct metadata paths attach the credential and partition their caches by
/// it, so an anonymous request never reads a credentialed response.
#[derive(Clone, Copy, Debug, Default)]
pub struct PublicNpmAccess<'a> {
    auth: Option<&'a crate::npmrc::RegistryAuth>,
}

impl<'a> PublicNpmAccess<'a> {
    pub const ANONYMOUS: Self = Self { auth: None };

    pub fn from_auth(auth: Option<&'a crate::npmrc::RegistryAuth>) -> Self {
        Self { auth }
    }

    pub(super) fn with_auth(auth: Option<&'a crate::npmrc::RegistryAuth>) -> Self {
        Self { auth }
    }

    pub(super) fn auth(self) -> Option<&'a crate::npmrc::RegistryAuth> {
        self.auth
    }

    #[inline]
    pub fn is_anonymous(self) -> bool {
        self.auth.is_none()
    }
}

impl RegistryClient {
    /// Public npm registry access for `route`, or `None` when the route reads
    /// another registry. An `.npmrc` route whose registry is the client's npm
    /// registry uses the direct paths with its credential.
    pub fn public_npm_access<'r>(
        &self,
        route: &'r crate::UpstreamRoute,
    ) -> Option<PublicNpmAccess<'r>> {
        match route {
            crate::UpstreamRoute::NpmDirect => Some(PublicNpmAccess::ANONYMOUS),
            crate::UpstreamRoute::Custom { target, auth }
                if self.is_npm_registry(&target.base_url) =>
            {
                Some(PublicNpmAccess::with_auth(auth.as_deref()))
            }
            crate::UpstreamRoute::Custom { .. } | crate::UpstreamRoute::LpmWorker => None,
        }
    }

    pub(super) fn is_npm_registry(&self, base_url: &str) -> bool {
        if base_url.trim_end_matches('/') == self.npm_registry_url.trim_end_matches('/') {
            return true;
        }
        let (Ok(candidate), Ok(registry)) = (
            reqwest::Url::parse(base_url),
            reqwest::Url::parse(&self.npm_registry_url),
        ) else {
            return false;
        };
        candidate.scheme() == registry.scheme()
            && candidate
                .host_str()
                .zip(registry.host_str())
                .is_some_and(|(candidate, registry)| candidate.eq_ignore_ascii_case(registry))
            && candidate.port_or_known_default() == registry.port_or_known_default()
            && candidate.path().trim_end_matches('/') == registry.path().trim_end_matches('/')
    }

    pub(super) fn npm_access_cache_key(
        &self,
        namespace: &str,
        document: &str,
        access: PublicNpmAccess<'_>,
    ) -> String {
        let principal = principal_fingerprint(
            access.auth,
            self.http.identity_fp_for_url(&self.npm_registry_url),
        );
        Self::metadata_cache_key_for_principal(
            namespace,
            &self.npm_registry_url,
            &principal,
            document,
        )
    }

    /// A GET against the client's npm registry carrying `access`'s credential.
    pub(super) async fn npm_registry_get(
        &self,
        url: &str,
        accept: &'static str,
        access: PublicNpmAccess<'_>,
    ) -> Result<reqwest::RequestBuilder, LpmError> {
        // Callers convert this builder into a `Request` and send via the manual-redirect
        // transport, so using lane 0 avoids initializing the General client pool.
        let request = self
            .http
            .for_url_pool(url, super::http::ClientPool::ManualRedirect(0))
            .await?
            .get(url)
            .header("Accept", accept);
        apply_npmrc_auth(request, url, access.auth)
    }

    pub(super) fn npm_install_fallback_scope_from_package(name: &str) -> Option<String> {
        let (scope, pkg) = name.split_once('/')?;
        if !scope.starts_with('@') || scope.len() <= 1 || pkg.is_empty() {
            return None;
        }
        if !scope.as_bytes()[1..]
            .iter()
            .all(|b| !b.is_ascii_whitespace() && !matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%'))
        {
            return None;
        }
        let scope_lower = scope.to_ascii_lowercase();
        if scope_lower == "@lpm.dev" {
            return None;
        }
        Some(scope_lower)
    }

    pub(super) fn npm_install_fallback_scope_from_tarball_url(
        url: &reqwest::Url,
    ) -> Option<String> {
        let trimmed = url.path().trim_start_matches('/');
        let (first_raw, rest) = match trimmed.split_once('/') {
            Some((first, rest)) => (first, Some(rest)),
            None => (trimmed, None),
        };
        if first_raw.is_empty() {
            return None;
        }
        let first_decoded = urlencoding::decode(first_raw).ok()?;
        if first_decoded.contains('/') {
            return Self::npm_install_fallback_scope_from_package(first_decoded.as_ref());
        }
        if !first_decoded.starts_with('@') {
            return None;
        }
        let second_raw = rest?.split('/').next().filter(|seg| !seg.is_empty())?;
        let second_decoded = urlencoding::decode(second_raw).ok()?;
        Self::npm_install_fallback_scope_from_package(&format!(
            "{}/{}",
            first_decoded, second_decoded
        ))
    }

    fn is_strict_npm_origin(&self, parsed: &reqwest::Url) -> bool {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return false;
        }
        let is_literal_npmjs = parsed.scheme() == "https"
            && parsed
                .host_str()
                .is_some_and(|host| host.eq_ignore_ascii_case("registry.npmjs.org"))
            && parsed.port_or_known_default() == Some(443);
        if is_literal_npmjs {
            return true;
        }
        #[cfg(test)]
        if self
            .npm_install_auth_fallback
            .allow_test_loopback
            .load(std::sync::atomic::Ordering::Acquire)
            && matches!(parsed.scheme(), "http" | "https")
            && parsed.host_str().is_some_and(|host| {
                host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "[::1]"
            })
            && self.npm_registry_url_parsed.as_ref().is_some_and(|reg| {
                parsed.scheme() == reg.scheme()
                    && parsed.host() == reg.host()
                    && parsed.port_or_known_default() == reg.port_or_known_default()
            })
        {
            return true;
        }
        false
    }

    pub(super) fn is_strict_default_npm_registry_url(&self, base_url: &str) -> bool {
        if !self.allow_npm_install_fallback
            || self.allow_insecure
            || self.npm_transport_url.is_some()
        {
            return false;
        }
        let parsed_owned;
        let parsed = if base_url == self.npm_registry_url
            && let Some(pre) = self.npm_registry_url_parsed.as_ref()
        {
            pre
        } else {
            let Ok(p) = reqwest::Url::parse(base_url) else {
                return false;
            };
            parsed_owned = p;
            &parsed_owned
        };
        if parsed.query().is_some()
            || parsed.fragment().is_some()
            || !parsed.path().trim_end_matches('/').is_empty()
        {
            return false;
        }
        self.is_strict_npm_origin(parsed) && !self.http.has_custom_tls_for_url(base_url)
    }

    pub(super) fn eligible_npm_fallback_scope_for_package(&self, name: &str) -> Option<String> {
        if !name.starts_with('@') {
            return None;
        }
        let scope = Self::npm_install_fallback_scope_from_package(name)?;
        self.is_strict_default_npm_registry_url(&self.npm_registry_url)
            .then_some(scope)
    }

    pub(super) fn eligible_npm_fallback_scope_for_tarball(
        &self,
        url: &reqwest::Url,
    ) -> Option<String> {
        if !self.is_strict_default_npm_registry_url(&self.npm_registry_url) {
            return None;
        }
        if !self.is_strict_npm_origin(url) || self.http.has_custom_tls_for_url(url.as_str()) {
            return None;
        }
        Self::npm_install_fallback_scope_from_tarball_url(url)
    }

    fn private_npm_scope_marker_path_in_cache_dir(
        cache_dir: &std::path::Path,
        scope: &str,
    ) -> std::path::PathBuf {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"lpm-private-npm-scope-v1:");
        hasher.update(scope.as_bytes());
        let hash = hex::encode(hasher.finalize());
        cache_dir
            .join("npm-private-scopes")
            .join(format!("{}.marker", &hash[..16]))
    }

    /// Whether a previous command recorded that `scope` required fallback npm
    /// authentication in `cache_dir`. Non-secret marker containing no tokens.
    pub fn has_persisted_private_npm_scope_marker_in_cache_dir(
        cache_dir: &std::path::Path,
        scope: &str,
    ) -> bool {
        Self::private_npm_scope_marker_path_in_cache_dir(cache_dir, scope).is_file()
    }

    pub(super) fn has_persisted_private_npm_scope_marker(&self, scope: &str) -> bool {
        use std::sync::atomic::Ordering;
        let Some(cache_dir) = self.cache_dir.as_deref() else {
            return false;
        };
        if let Some(&cached) = self
            .npm_install_auth_fallback
            .persisted_marker_cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(scope)
        {
            return cached;
        }
        let dir_state = self
            .npm_install_auth_fallback
            .persisted_dir_state
            .load(Ordering::Acquire);
        if dir_state == 1 {
            return false;
        }
        if dir_state == 0 {
            let exists = cache_dir.join("npm-private-scopes").is_dir();
            self.npm_install_auth_fallback
                .persisted_dir_state
                .store(if exists { 2 } else { 1 }, Ordering::Release);
            if !exists {
                return false;
            }
        }
        let present = Self::has_persisted_private_npm_scope_marker_in_cache_dir(cache_dir, scope);
        self.npm_install_auth_fallback
            .persisted_marker_cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(scope.to_owned(), present);
        present
    }

    fn persist_private_npm_scope_marker(&self, scope: &str) {
        use std::sync::atomic::Ordering;
        let Some(cache_dir) = self.cache_dir.as_deref() else {
            return;
        };
        if self
            .npm_install_auth_fallback
            .persisted_marker_cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(scope)
            == Some(&true)
        {
            return;
        }
        let path = Self::private_npm_scope_marker_path_in_cache_dir(cache_dir, scope);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&path, b"1");
        self.npm_install_auth_fallback
            .persisted_dir_state
            .store(2, Ordering::Release);
        self.npm_install_auth_fallback
            .persisted_marker_cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(scope.to_owned(), true);
    }

    pub(super) fn is_npm_fallback_scope_rejected(&self, scope: &str) -> bool {
        self.npm_install_auth_fallback
            .rejected_scopes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(scope)
    }

    pub(super) fn mark_npm_fallback_scope_rejected(&self, scope: &str) {
        self.npm_install_auth_fallback
            .memoized_scopes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(scope);
        self.npm_install_auth_fallback
            .rejected_scopes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(scope.to_owned());
    }

    pub(super) fn mark_npm_fallback_credential_rejected_401(&self, scope: &str) {
        self.npm_install_auth_fallback
            .credential_rejected_401
            .store(true, std::sync::atomic::Ordering::Release);
        self.mark_npm_fallback_scope_rejected(scope);
    }

    /// Record a confirmed HTTP 401 rejection whenever an auxiliary leg (such as
    /// `/<pkg>/latest` racing history) used the fallback credential and failed
    /// with 401, even if the outer operation ultimately surfaces another leg's 404.
    pub(super) fn record_fallback_401_if_applicable(
        &self,
        name: &str,
        access: PublicNpmAccess<'_>,
        error: &LpmError,
    ) {
        let Some(auth) = access.auth() else {
            return;
        };
        let Some(resolved) = self.initialized_npm_fallback_credential() else {
            return;
        };
        if !std::ptr::eq(auth, &resolved.auth) {
            return;
        }
        if self.is_npm_unauthorized_error(error)
            && let Some(scope) = self.eligible_npm_fallback_scope_for_package(name)
        {
            self.mark_npm_fallback_credential_rejected_401(&scope);
        }
    }

    pub(super) fn memoized_npm_fallback_for_scope(
        &self,
        scope: &str,
    ) -> Option<&super::state::ResolvedNpmInstallFallback> {
        if self
            .npm_install_auth_fallback
            .credential_rejected_401
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return None;
        }
        let resolved = self
            .npm_install_auth_fallback
            .credential
            .get()
            .and_then(|slot| slot.as_ref())?;
        let is_memoized = self
            .npm_install_auth_fallback
            .memoized_scopes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(scope);
        is_memoized.then_some(resolved)
    }

    pub(super) fn initialized_npm_fallback_credential(
        &self,
    ) -> Option<&super::state::ResolvedNpmInstallFallback> {
        self.npm_install_auth_fallback
            .credential
            .get()
            .and_then(|slot| slot.as_ref())
    }

    pub(super) fn memoized_npm_access_for_package<'a>(
        &'a self,
        name: &str,
        access: PublicNpmAccess<'a>,
    ) -> PublicNpmAccess<'a> {
        if !access.is_anonymous()
            || !name.starts_with('@')
            || !self.npm_install_auth_fallback.credential.initialized()
        {
            return access;
        }
        let Some(scope) = self.eligible_npm_fallback_scope_for_package(name) else {
            return access;
        };
        match self.memoized_npm_fallback_for_scope(&scope) {
            Some(resolved) => PublicNpmAccess::with_auth(Some(&resolved.auth)),
            None => access,
        }
    }

    pub(super) async fn cached_npm_fallback_access_for_package<'a>(
        &'a self,
        name: &str,
    ) -> Option<PublicNpmAccess<'a>> {
        let scope = self.eligible_npm_fallback_scope_for_package(name)?;
        if let Some(resolved) = self.memoized_npm_fallback_for_scope(&scope) {
            return Some(PublicNpmAccess::with_auth(Some(&resolved.auth)));
        }
        if !self.is_npm_fallback_scope_rejected(&scope)
            && self.has_persisted_private_npm_scope_marker(&scope)
            && let Some(resolved) = self.resolve_npm_install_fallback().await
        {
            return Some(PublicNpmAccess::with_auth(Some(&resolved.auth)));
        }
        None
    }

    pub(super) async fn effective_npm_access_for_cached_read<'a>(
        &'a self,
        name: &str,
        access: PublicNpmAccess<'a>,
    ) -> PublicNpmAccess<'a> {
        if !access.is_anonymous() || !name.starts_with('@') {
            return access;
        }
        self.cached_npm_fallback_access_for_package(name)
            .await
            .unwrap_or(access)
    }

    pub(super) fn memoize_npm_fallback_scope(&self, scope: &str) {
        self.npm_install_auth_fallback
            .rejected_scopes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(scope);
        self.npm_install_auth_fallback
            .memoized_scopes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(scope.to_owned());
        self.persist_private_npm_scope_marker(scope);
    }

    pub(super) async fn resolve_npm_install_fallback(
        &self,
    ) -> Option<&super::state::ResolvedNpmInstallFallback> {
        if self
            .npm_install_auth_fallback
            .credential_rejected_401
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return None;
        }
        self.npm_install_auth_fallback
            .credential
            .get_or_init(|| async {
                #[cfg(test)]
                self.npm_install_auth_fallback
                    .resolve_attempts
                    .fetch_add(1, std::sync::atomic::Ordering::AcqRel);

                let origin = crate::npmrc::OriginKey::from_request_url(&self.npm_registry_url)?;
                let scope = crate::npmrc::AuthScope::from_origin(origin);

                #[cfg(test)]
                {
                    let override_guard = self
                        .npm_install_auth_fallback
                        .test_override
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    if let Some(configured) = override_guard {
                        let wired_npmrc = self
                            .npm_install_auth_fallback
                            .npmrc_config
                            .read()
                            .ok()
                            .and_then(|guard| guard.clone());
                        return configured.and_then(|(token, source)| {
                            if source == lpm_auth::NpmInstallFallbackSource::EnvNpmToken
                                && let Some(npmrc) = wired_npmrc.as_deref()
                                && npmrc.npm_token_bound_exclusively_to_other_host(&token)
                            {
                                return None;
                            }
                            Some(super::state::ResolvedNpmInstallFallback {
                                auth: crate::npmrc::RegistryAuth::Bearer {
                                    scope,
                                    token: SecretString::from(token),
                                },
                                source,
                            })
                        });
                    }
                }

                let wired_npmrc = self
                    .npm_install_auth_fallback
                    .npmrc_config
                    .read()
                    .ok()
                    .and_then(|guard| guard.clone());
                let credential = tokio::task::spawn_blocking(move || {
                    let cred = lpm_auth::resolve_npm_install_fallback_credential(true)?;
                    if cred.source() == lpm_auth::NpmInstallFallbackSource::EnvNpmToken
                        && npm_token_bound_to_other_host_in_npmrc(
                            wired_npmrc.as_deref(),
                            cred.token(),
                        )
                    {
                        // `env:NPM_TOKEN` belongs to a different registry host, so skip it
                        // without blocking a saved `lpm login --npm` credential.
                        return lpm_auth::resolve_npm_install_fallback_credential_with_env(
                            false, true,
                        );
                    }
                    Some(cred)
                })
                .await
                .ok()
                .flatten()?;
                Some(super::state::ResolvedNpmInstallFallback {
                    auth: crate::npmrc::RegistryAuth::Bearer {
                        scope,
                        token: SecretString::from(credential.token().to_owned()),
                    },
                    source: credential.source(),
                })
            })
            .await
            .as_ref()
    }

    pub(super) fn is_npm_unauthorized_error(&self, error: &LpmError) -> bool {
        match error {
            LpmError::RegistryHttp(answer) if answer.status == 401 => {
                if answer.registry_kind == lpm_common::RegistryKind::Npm {
                    return true;
                }
                #[cfg(test)]
                if self
                    .npm_install_auth_fallback
                    .allow_test_loopback
                    .load(std::sync::atomic::Ordering::Acquire)
                    && answer.registry == self.npm_registry_url_origin
                {
                    return true;
                }
                false
            }
            LpmError::AuthRequired => true,
            _ => false,
        }
    }

    pub(super) fn is_npm_private_auth_error(&self, error: &LpmError) -> bool {
        match error {
            LpmError::RegistryHttp(answer) if matches!(answer.status, 401 | 403 | 404) => {
                if answer.registry_kind == lpm_common::RegistryKind::Npm {
                    return true;
                }
                #[cfg(test)]
                if self
                    .npm_install_auth_fallback
                    .allow_test_loopback
                    .load(std::sync::atomic::Ordering::Acquire)
                    && answer.registry == self.npm_registry_url_origin
                {
                    return true;
                }
                false
            }
            LpmError::AuthRequired | LpmError::NotFound(_) | LpmError::Forbidden(_) => true,
            _ => false,
        }
    }

    pub(super) fn annotate_npm_fallback_error(
        error: LpmError,
        source: lpm_auth::NpmInstallFallbackSource,
    ) -> LpmError {
        let note = match source {
            lpm_auth::NpmInstallFallbackSource::EnvNpmToken => {
                "npm credential from env:NPM_TOKEN was rejected or lacks access to this package"
            }
            lpm_auth::NpmInstallFallbackSource::StoredLogin => {
                "saved npm login credential (`lpm login --npm`) was rejected or lacks access to this package"
            }
        };
        match error {
            LpmError::RegistryHttp(mut answer) => {
                answer.note = Some(match answer.note.take() {
                    Some(existing) if !existing.contains(note) => format!("{existing}; {note}"),
                    Some(existing) => existing,
                    None => note.to_string(),
                });
                LpmError::RegistryHttp(answer)
            }
            LpmError::NotFound(message) => LpmError::NotFound(format!("{message} ({note})")),
            LpmError::Forbidden(message) => LpmError::Forbidden(format!("{message} ({note})")),
            LpmError::AuthRequired => LpmError::CredentialRequired(note.to_string()),
            other => other,
        }
    }

    /// Preserve an original anonymous 404 when the fallback retry failed with
    /// 401/403 so callers relying on `is_not_found()` (such as stale-tarball
    /// recovery) keep working while still surfacing the rejected-credential note.
    pub(super) fn annotate_npm_fallback_rejection(
        original_error: LpmError,
        retry_error: LpmError,
        source: lpm_auth::NpmInstallFallbackSource,
    ) -> LpmError {
        if original_error.is_not_found() && !retry_error.is_not_found() {
            Self::annotate_npm_fallback_error(original_error, source)
        } else {
            Self::annotate_npm_fallback_error(retry_error, source)
        }
    }

    /// Execute a public-npm package read with anonymous-first scoped fallback
    /// authentication against `https://registry.npmjs.org`.
    pub(super) async fn with_npm_install_auth_fallback<'a, T, F, Fut>(
        &'a self,
        name: &str,
        access: PublicNpmAccess<'a>,
        mut op: F,
        is_auth_miss: impl Fn(&LpmError) -> bool,
        annotate_error: impl Fn(
            Option<LpmError>,
            LpmError,
            lpm_auth::NpmInstallFallbackSource,
        ) -> LpmError,
    ) -> Result<T, LpmError>
    where
        F: FnMut(PublicNpmAccess<'a>) -> Fut,
        Fut: std::future::Future<Output = Result<T, LpmError>>,
    {
        if !access.is_anonymous() {
            return op(access).await;
        }
        let Some(scope) = self.eligible_npm_fallback_scope_for_package(name) else {
            return op(access).await;
        };
        let preauth = if let Some(resolved) = self.memoized_npm_fallback_for_scope(&scope) {
            Some(resolved)
        } else if !self.is_npm_fallback_scope_rejected(&scope)
            && self.has_persisted_private_npm_scope_marker(&scope)
        {
            self.resolve_npm_install_fallback().await
        } else {
            None
        };
        if let Some(resolved) = preauth {
            match op(PublicNpmAccess::with_auth(Some(&resolved.auth))).await {
                Ok(value) => {
                    self.memoize_npm_fallback_scope(&scope);
                    return Ok(value);
                }
                Err(retry_error) if is_auth_miss(&retry_error) => {
                    // Try anonymously in case a public package shares this scope
                    // and the credential expired. Only poison the scope if the
                    // credential actually returned 401 or anonymous succeeded
                    // (a 404 on a nonexistent package must not poison valid auth).
                    let was_401 = self.is_npm_unauthorized_error(&retry_error);
                    if was_401 {
                        self.mark_npm_fallback_credential_rejected_401(&scope);
                    }
                    return match op(PublicNpmAccess::ANONYMOUS).await {
                        Ok(value) => {
                            self.mark_npm_fallback_scope_rejected(&scope);
                            Ok(value)
                        }
                        Err(anon_error) if is_auth_miss(&anon_error) => Err(annotate_error(
                            Some(anon_error),
                            retry_error,
                            resolved.source,
                        )),
                        Err(anon_error) => Err(anon_error),
                    };
                }
                Err(error) => {
                    if self.prefer_offline()
                        && let Ok(value) = op(PublicNpmAccess::ANONYMOUS).await
                    {
                        return Ok(value);
                    }
                    return Err(error);
                }
            }
        }
        match op(PublicNpmAccess::ANONYMOUS).await {
            Ok(value) => Ok(value),
            Err(error) if is_auth_miss(&error) => {
                let Some(resolved) = self.resolve_npm_install_fallback().await else {
                    return Err(error);
                };
                match op(PublicNpmAccess::with_auth(Some(&resolved.auth))).await {
                    Ok(value) => {
                        self.memoize_npm_fallback_scope(&scope);
                        Ok(value)
                    }
                    Err(retry_error) if is_auth_miss(&retry_error) => {
                        if self.is_npm_unauthorized_error(&retry_error) {
                            self.mark_npm_fallback_credential_rejected_401(&scope);
                        }
                        Err(annotate_error(Some(error), retry_error, resolved.source))
                    }
                    Err(retry_error) => Err(retry_error),
                }
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NpmrcConfig, RouteMode, RouteTable, UpstreamRoute};
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn routes(npmrc: &str) -> RouteTable {
        RouteTable::new(
            RouteMode::Direct,
            NpmrcConfig::parse(npmrc, "test", &|_| None),
        )
        .expect("valid npmrc")
    }

    /// `.npmrc` that points the default registry at `server` with a token.
    fn credentialed_route(server: &MockServer) -> UpstreamRoute {
        let address = server.address();
        routes(&format!(
            "registry={}/\n//{}:{}/:_authToken=npm-token\n",
            server.uri(),
            address.ip(),
            address.port()
        ))
        .route_for_package("pkg")
    }

    fn client(server: &MockServer, cache: &std::path::Path) -> RegistryClient {
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(Some(cache.to_path_buf()))
            .with_synchronous_cache_writes(true)
    }

    fn manifest(server: &MockServer, version: &str) -> serde_json::Value {
        serde_json::json!({
            "name": "pkg",
            "version": version,
            "dist": {
                "tarball": format!("{}/pkg/-/pkg-{version}.tgz", server.uri()),
                "integrity": format!("sha512-{}==", "A".repeat(86))
            }
        })
    }

    fn history(server: &MockServer) -> serde_json::Value {
        serde_json::json!({
            "name": "pkg",
            "dist-tags": {"latest": "2.0.0"},
            "versions": {"1.0.0": manifest(server, "1.0.0"), "2.0.0": manifest(server, "2.0.0")},
            "time": {"1.0.0": "2025-01-01T00:00:00.000Z", "2.0.0": "2025-02-01T00:00:00.000Z"}
        })
    }

    async fn authorizations(server: &MockServer, request_path: &str) -> Vec<Option<String>> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path() == request_path)
            .map(|request| {
                request
                    .headers
                    .get("authorization")
                    .map(|value| value.to_str().unwrap().to_owned())
            })
            .collect()
    }

    #[test]
    fn public_npm_access_follows_the_route_destination() {
        let client = RegistryClient::new();
        let anonymous = |route: &UpstreamRoute| {
            client
                .public_npm_access(route)
                .is_some_and(|access| access.auth().is_none())
        };
        assert!(anonymous(&UpstreamRoute::NpmDirect));
        assert!(
            client
                .public_npm_access(&UpstreamRoute::LpmWorker)
                .is_none()
        );

        let token = routes("//registry.npmjs.org/:_authToken=secret\n").route_for_package("react");
        assert!(matches!(token, UpstreamRoute::Custom { .. }));
        assert!(
            client
                .public_npm_access(&token)
                .is_some_and(|access| access.auth().is_some())
        );
        for registry in [
            "https://registry.npmjs.org/",
            "HTTPS://Registry.NPMJS.org:443",
        ] {
            let route = routes(&format!("registry={registry}\n")).route_for_package("react");
            assert!(anonymous(&route), "{registry}");
        }
        for registry in [
            "https://npm.internal.example/",
            "https://registry.npmjs.org/mirror/",
            "http://registry.npmjs.org/",
        ] {
            let route = routes(&format!("registry={registry}\n")).route_for_package("react");
            assert!(client.public_npm_access(&route).is_none(), "{registry}");
        }
        let mirrored = RegistryClient::new().with_npm_registry_url("https://npm.mirror.example");
        assert!(mirrored.public_npm_access(&token).is_none());
    }

    #[test]
    fn anonymous_access_keeps_persisted_cache_keys_and_credentials_stay_opaque() {
        let client = RegistryClient::new();
        assert_eq!(
            client.npm_direct_metadata_cache_key("react", PublicNpmAccess::ANONYMOUS),
            "npm-direct:26:https://registry.npmjs.org:anon:react"
        );
        let route = routes("//registry.npmjs.org/:_authToken=secret\n").route_for_package("react");
        let credentialed = client
            .npm_direct_metadata_cache_key("react", client.public_npm_access(&route).unwrap());
        assert!(credentialed.starts_with("npm-direct:26:https://registry.npmjs.org:principal-"));
        assert!(!credentialed.contains("secret"));
    }

    #[tokio::test]
    async fn credentialed_latest_documents_carry_the_token_and_never_serve_anonymous_reads() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pkg/latest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(manifest(&server, "2.0.0")))
            .mount(&server)
            .await;
        // History raced against the latest document never answers in time.
        Mock::given(method("GET"))
            .and(path("/pkg"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(history(&server))
                    .set_delay(std::time::Duration::from_secs(30)),
            )
            .mount(&server)
            .await;
        let cache = tempfile::tempdir().unwrap();
        let client = client(&server, cache.path());
        let route = credentialed_route(&server);
        let credentialed = client.public_npm_access(&route).unwrap();

        for access in [credentialed, PublicNpmAccess::ANONYMOUS, credentialed] {
            let resolved = client
                .get_npm_preferred_resolution_metadata_with_timings("pkg", access, |_| true)
                .await
                .unwrap();
            assert!(resolved.fetched.metadata.versions.contains_key("2.0.0"));
        }

        assert_eq!(
            authorizations(&server, "/pkg/latest").await,
            [Some("Bearer npm-token".to_owned()), None]
        );
    }

    #[tokio::test]
    async fn npm_registry_custom_reads_share_the_direct_cache_and_routed_invalidation() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pkg"))
            .and(header("authorization", "Bearer npm-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(history(&server)))
            .mount(&server)
            .await;
        let cache = tempfile::tempdir().unwrap();
        let client = client(&server, cache.path());
        let route = credentialed_route(&server);
        let UpstreamRoute::Custom { target, auth } = &route else {
            panic!("an npmrc registry is a custom route");
        };

        client
            .get_npm_metadata_from(&target.base_url, "pkg", auth.as_deref())
            .await
            .unwrap();
        let access = client.public_npm_access(&route).unwrap();
        let preferred = client
            .get_npm_preferred_resolution_metadata_with_timings("pkg", access, |_| true)
            .await
            .unwrap();
        assert!(preferred.fetched.timings.cache_hit);
        assert_eq!(authorizations(&server, "/pkg").await.len(), 1);

        client.invalidate_routed_metadata_cache(&route, "pkg", None);
        client
            .get_npm_metadata_from(&target.base_url, "pkg", auth.as_deref())
            .await
            .unwrap();
        assert_eq!(authorizations(&server, "/pkg").await.len(), 2);
    }

    #[tokio::test]
    async fn credentialed_exact_pins_feed_blocked_set_capture_without_another_request() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pkg"))
            .and(header("accept", "application/json"))
            .and(header("authorization", "Bearer npm-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(history(&server)))
            .expect(1)
            .mount(&server)
            .await;
        let cache = tempfile::tempdir().unwrap();
        let client = client(&server, cache.path());
        let route = credentialed_route(&server);
        let access = client.public_npm_access(&route).unwrap();

        client
            .get_npm_version_from_history_attempt("pkg", "1.0.0", access)
            .await
            .unwrap();
        let captured = client
            .get_npm_blocked_set_meta_for_versions("pkg", &["1.0.0"], route.clone())
            .await
            .expect("selected history covers the pinned version");

        assert_eq!(captured.time["1.0.0"], "2025-01-01T00:00:00.000Z");
        server.verify().await;
    }

    fn scoped_manifest(server: &MockServer, name: &str, version: &str) -> serde_json::Value {
        let leaf = name.rsplit('/').next().unwrap_or(name);
        serde_json::json!({
            "name": name,
            "version": version,
            "dist": {
                "tarball": format!("{}/{name}/-/{leaf}-{version}.tgz", server.uri()),
                "integrity": format!("sha512-{}==", "A".repeat(86))
            }
        })
    }

    fn scoped_history(server: &MockServer, name: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "dist-tags": {"latest": "1.0.0"},
            "versions": {"1.0.0": scoped_manifest(server, name, "1.0.0")},
            "time": {"1.0.0": "2025-01-01T00:00:00.000Z"}
        })
    }

    #[test]
    fn npm_install_fallback_scope_parser_accepts_scoped_packages_and_rejects_unscoped_and_lpm_dev()
    {
        assert_eq!(
            RegistryClient::npm_install_fallback_scope_from_package("@Acme/private").as_deref(),
            Some("@acme")
        );
        assert_eq!(
            RegistryClient::npm_install_fallback_scope_from_package("lodash"),
            None
        );
        assert_eq!(
            RegistryClient::npm_install_fallback_scope_from_package("@lpm.dev/acme.ui"),
            None
        );
        assert_eq!(
            RegistryClient::npm_install_fallback_scope_from_package("@LPM.DEV/acme.ui"),
            None
        );
        assert_eq!(
            RegistryClient::npm_install_fallback_scope_from_package("@/pkg"),
            None
        );
        assert_eq!(
            RegistryClient::npm_install_fallback_scope_from_package("@acme/"),
            None
        );

        let literal =
            reqwest::Url::parse("https://registry.npmjs.org/@Acme/private/-/private-1.0.0.tgz")
                .unwrap();
        assert_eq!(
            RegistryClient::npm_install_fallback_scope_from_tarball_url(&literal).as_deref(),
            Some("@acme")
        );
        let encoded =
            reqwest::Url::parse("https://registry.npmjs.org/%40Acme%2Fprivate/-/private-1.0.0.tgz")
                .unwrap();
        assert_eq!(
            RegistryClient::npm_install_fallback_scope_from_tarball_url(&encoded).as_deref(),
            Some("@acme")
        );
        let unscoped =
            reqwest::Url::parse("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz").unwrap();
        assert_eq!(
            RegistryClient::npm_install_fallback_scope_from_tarball_url(&unscoped),
            None
        );
        let lpm_scoped =
            reqwest::Url::parse("https://registry.npmjs.org/@lpm.dev/acme.ui/-/acme.ui-1.0.0.tgz")
                .unwrap();
        assert_eq!(
            RegistryClient::npm_install_fallback_scope_from_tarball_url(&lpm_scoped),
            None
        );
    }

    #[test]
    fn npm_install_fallback_destination_gate_pins_literal_https_npmjs_and_rejects_mirrors_http_insecure_and_custom_tls()
     {
        let default_client = RegistryClient::new();
        assert_eq!(
            default_client
                .eligible_npm_fallback_scope_for_package("@acme/pkg")
                .as_deref(),
            Some("@acme")
        );
        assert!(
            default_client
                .eligible_npm_fallback_scope_for_package("lodash")
                .is_none()
        );
        assert!(
            default_client
                .eligible_npm_fallback_scope_for_package("@lpm.dev/acme.pkg")
                .is_none()
        );

        assert!(
            default_client
                .clone_anonymous()
                .eligible_npm_fallback_scope_for_package("@acme/pkg")
                .is_none()
        );
        assert!(
            RegistryClient::new()
                .with_insecure(true)
                .eligible_npm_fallback_scope_for_package("@acme/pkg")
                .is_none()
        );
        assert!(
            RegistryClient::new()
                .with_npm_transport_url("https://proxy.internal.example")
                .eligible_npm_fallback_scope_for_package("@acme/pkg")
                .is_none()
        );
        for non_default in [
            "http://registry.npmjs.org",
            "https://registry.npmjs.org/mirror",
            "https://registry.npmjs.org:8443",
            "https://npm.internal.example",
            "http://127.0.0.1:4873",
        ] {
            let client = RegistryClient::new().with_npm_registry_url(non_default);
            assert!(
                client
                    .eligible_npm_fallback_scope_for_package("@acme/pkg")
                    .is_none(),
                "non-default npm registry must never qualify for fallback: {non_default}"
            );
        }

        let cert = rcgen::generate_simple_self_signed(vec!["registry.npmjs.org".to_string()])
            .expect("generate self-signed cert");
        let pem = Arc::new(cert.cert.pem().into_bytes());

        let with_extra_roots = RegistryClient::new()
            .with_tls_overrides(&crate::npmrc::TlsOverrides {
                extra_roots: vec![crate::npmrc::TaggedRoot {
                    pem_bytes: Arc::clone(&pem),
                    source: "test".into(),
                    line: 1,
                }],
                ..Default::default()
            })
            .unwrap();
        assert!(
            with_extra_roots
                .eligible_npm_fallback_scope_for_package("@acme/pkg")
                .is_none()
        );

        let with_additive_roots = RegistryClient::new()
            .with_tls_overrides(&crate::npmrc::TlsOverrides {
                additive_roots: vec![crate::npmrc::TaggedRoot {
                    pem_bytes: Arc::clone(&pem),
                    source: "NODE_EXTRA_CA_CERTS".into(),
                    line: 1,
                }],
                ..Default::default()
            })
            .unwrap();
        assert!(
            with_additive_roots
                .eligible_npm_fallback_scope_for_package("@acme/pkg")
                .is_none()
        );

        let with_strict_ssl_false = RegistryClient::new()
            .with_tls_overrides(&crate::npmrc::TlsOverrides {
                strict_ssl: Some(crate::npmrc::TaggedBool {
                    value: false,
                    source: "test".into(),
                    line: 1,
                }),
                ..Default::default()
            })
            .unwrap();
        assert!(
            with_strict_ssl_false
                .eligible_npm_fallback_scope_for_package("@acme/pkg")
                .is_none()
        );

        let ca_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(ca_file.path(), pem.as_ref()).unwrap();
        let tagged_ca = crate::npmrc::TaggedPath {
            path: ca_file.path().to_path_buf(),
            source: "test".into(),
            line: 1,
            source_dir: None,
        };

        let mut per_origin_npmjs = std::collections::HashMap::new();
        per_origin_npmjs.insert(
            crate::npmrc::OriginKey::from_request_url("https://registry.npmjs.org").unwrap(),
            crate::npmrc::OriginTlsOverrides {
                cafiles: vec![tagged_ca.clone()],
                ..Default::default()
            },
        );
        let with_npmjs_origin_tls = RegistryClient::new()
            .with_tls_overrides(&crate::npmrc::TlsOverrides {
                per_origin: per_origin_npmjs,
                ..Default::default()
            })
            .unwrap();
        assert!(
            with_npmjs_origin_tls
                .eligible_npm_fallback_scope_for_package("@acme/pkg")
                .is_none()
        );

        let mut per_origin_other = std::collections::HashMap::new();
        per_origin_other.insert(
            crate::npmrc::OriginKey::from_request_url("https://npm.corp.example").unwrap(),
            crate::npmrc::OriginTlsOverrides {
                cafiles: vec![tagged_ca],
                ..Default::default()
            },
        );
        let with_unrelated_origin_tls = RegistryClient::new()
            .with_tls_overrides(&crate::npmrc::TlsOverrides {
                per_origin: per_origin_other,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            with_unrelated_origin_tls
                .eligible_npm_fallback_scope_for_package("@acme/pkg")
                .as_deref(),
            Some("@acme")
        );
    }

    #[tokio::test]
    async fn public_unscoped_and_scoped_npm_installs_stay_anonymous_and_never_consult_fallback_credentials()
     {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/lodash"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(scoped_history(&server, "lodash")),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@types%2fnode"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(scoped_history(&server, "@types/node")),
            )
            .mount(&server)
            .await;
        let cache = tempfile::tempdir().unwrap();
        let client = client(&server, cache.path()).with_npm_install_fallback_test_credential(
            Some((
                "npm_should_never_be_sent".to_owned(),
                lpm_auth::NpmInstallFallbackSource::EnvNpmToken,
            )),
            true,
        );

        let lodash = client.get_npm_metadata_direct("lodash").await.unwrap();
        assert_eq!(lodash.name, "lodash");
        let types_node = client.get_npm_metadata_direct("@types/node").await.unwrap();
        assert_eq!(types_node.name, "@types/node");

        assert_eq!(client.npm_install_fallback_resolve_attempts(), 0);
        assert_eq!(authorizations(&server, "/lodash").await, [None]);
        assert_eq!(authorizations(&server, "/@types%2fnode").await, [None]);
    }

    #[tokio::test]
    async fn private_scoped_metadata_retries_anonymous_404_with_fallback_memoizes_scope_and_isolates_cache_by_principal()
     {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/@acme%2fone"))
            .and(header("authorization", "Bearer npm_fallback_secret"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(scoped_history(&server, "@acme/one")),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@acme%2fone"))
            .respond_with(
                ResponseTemplate::new(404).set_body_json(serde_json::json!({"error": "Not found"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@acme%2ftwo"))
            .and(header("authorization", "Bearer npm_fallback_secret"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(scoped_history(&server, "@acme/two")),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@acme/one/-/one-1.0.0.tgz"))
            .and(header("authorization", "Bearer npm_fallback_secret"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"tarball-bytes".to_vec()))
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let client = client(&server, cache.path()).with_npm_install_fallback_test_credential(
            Some((
                "npm_fallback_secret".to_owned(),
                lpm_auth::NpmInstallFallbackSource::EnvNpmToken,
            )),
            true,
        );

        let one = client.get_npm_metadata_direct("@acme/one").await.unwrap();
        assert_eq!(one.name, "@acme/one");
        let two = client.get_npm_metadata_direct("@acme/two").await.unwrap();
        assert_eq!(two.name, "@acme/two");

        // Tarball for the memoized scope skips the anonymous probe.
        let direct_routes = routes("");
        let tarball_url = format!("{}/@acme/one/-/one-1.0.0.tgz", server.uri());
        let downloaded = client
            .download_tarball_routed(&direct_routes, "@acme/one", &tarball_url)
            .await
            .unwrap();
        assert_eq!(downloaded.compressed_size, b"tarball-bytes".len() as u64);

        assert_eq!(client.npm_install_fallback_resolve_attempts(), 1);
        assert_eq!(
            authorizations(&server, "/@acme%2fone").await,
            [None, Some("Bearer npm_fallback_secret".to_owned())]
        );
        assert_eq!(
            authorizations(&server, "/@acme%2ftwo").await,
            [Some("Bearer npm_fallback_secret".to_owned())]
        );
        assert_eq!(
            authorizations(&server, "/@acme/one/-/one-1.0.0.tgz").await,
            [Some("Bearer npm_fallback_secret".to_owned())]
        );

        // Anonymous cache partition must never hold the private document.
        let anon_key =
            client.npm_direct_metadata_cache_key("@acme/one", PublicNpmAccess::ANONYMOUS);
        assert!(
            client.read_metadata_cache_async(&anon_key).await.is_none(),
            "private fallback response must not be stored under the anonymous cache key"
        );
    }

    #[tokio::test]
    async fn private_scoped_tarball_download_retries_anonymous_404_with_fallback_and_keeps_proxy_anonymous()
     {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/@acme/ci-one/-/ci-one-1.0.0.tgz"))
            .and(header("authorization", "Bearer npm_stored_secret"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ci-one-tgz".to_vec()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@acme/ci-one/-/ci-one-1.0.0.tgz"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@acme/ci-two/-/ci-two-1.0.0.tgz"))
            .and(header("authorization", "Bearer npm_stored_secret"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ci-two-tgz".to_vec()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@proxyonly/pkg/-/pkg-1.0.0.tgz"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let client = client(&server, cache.path()).with_npm_install_fallback_test_credential(
            Some((
                "npm_stored_secret".to_owned(),
                lpm_auth::NpmInstallFallbackSource::StoredLogin,
            )),
            true,
        );
        let direct_routes = routes("");

        let url_one = format!("{}/@acme/ci-one/-/ci-one-1.0.0.tgz", server.uri());
        let resp_one = client
            .download_tarball_streaming_routed(&direct_routes, "@acme/ci-one", &url_one)
            .await
            .unwrap();
        assert_eq!(resp_one.bytes().await.unwrap().as_ref(), b"ci-one-tgz");

        let url_two = format!("{}/@acme/ci-two/-/ci-two-1.0.0.tgz", server.uri());
        let resp_two = client
            .download_tarball_streaming_routed(&direct_routes, "@acme/ci-two", &url_two)
            .await
            .unwrap();
        assert_eq!(resp_two.bytes().await.unwrap().as_ref(), b"ci-two-tgz");

        assert_eq!(
            authorizations(&server, "/@acme/ci-one/-/ci-one-1.0.0.tgz").await,
            [None, Some("Bearer npm_stored_secret".to_owned())]
        );
        assert_eq!(
            authorizations(&server, "/@acme/ci-two/-/ci-two-1.0.0.tgz").await,
            [Some("Bearer npm_stored_secret".to_owned())]
        );

        // Proxy route (`LPM_NPM_ROUTE=proxy`) must never attach fallback npm credentials.
        let proxy_routes =
            RouteTable::new(RouteMode::Proxy, NpmrcConfig::parse("", "test", &|_| None)).unwrap();
        let proxy_url = format!("{}/@proxyonly/pkg/-/pkg-1.0.0.tgz", server.uri());
        assert!(
            client
                .download_tarball_streaming_routed(&proxy_routes, "@proxyonly/pkg", &proxy_url)
                .await
                .is_err()
        );
        assert_eq!(
            authorizations(&server, "/@proxyonly/pkg/-/pkg-1.0.0.tgz").await,
            [None]
        );
    }

    #[tokio::test]
    async fn explicit_npmrc_auth_never_falls_back_or_switches_identity_on_failure() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/@acme%2fprivate"))
            .respond_with(
                ResponseTemplate::new(401)
                    .set_body_json(serde_json::json!({"error": "Unauthorized"})),
            )
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let client = client(&server, cache.path()).with_npm_install_fallback_test_credential(
            Some((
                "npm_fallback_should_not_replace_npmrc".to_owned(),
                lpm_auth::NpmInstallFallbackSource::EnvNpmToken,
            )),
            true,
        );
        let route = credentialed_route(&server);
        let UpstreamRoute::Custom { target, auth } = &route else {
            panic!("expected custom route for credentialed npmrc");
        };

        let err = client
            .get_npm_metadata_from(&target.base_url, "@acme/private", auth.as_deref())
            .await
            .unwrap_err();
        assert!(
            matches!(err, LpmError::RegistryHttp(ref a) if a.status == 401),
            "unexpected error: {err:?}"
        );
        assert_eq!(client.npm_install_fallback_resolve_attempts(), 0);
        assert_eq!(
            authorizations(&server, "/@acme%2fprivate").await,
            [Some("Bearer npm-token".to_owned())]
        );
    }

    #[tokio::test]
    async fn fallback_token_is_stripped_on_cross_origin_redirect_and_never_leaked_in_rejected_error()
     {
        let origin_server = MockServer::start().await;
        let redirect_target = MockServer::start().await;

        // First anonymous hit returns 404; authenticated retry redirects cross-origin.
        Mock::given(method("GET"))
            .and(path("/@acme/redir/-/redir-1.0.0.tgz"))
            .and(header("authorization", "Bearer super_secret_token_999"))
            .respond_with(ResponseTemplate::new(302).insert_header(
                "location",
                format!("{}/cdn/redir-1.0.0.tgz", redirect_target.uri()),
            ))
            .mount(&origin_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@acme/redir/-/redir-1.0.0.tgz"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&origin_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/cdn/redir-1.0.0.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"cdn-bytes".to_vec()))
            .mount(&redirect_target)
            .await;

        // Second package rejects the fallback token with 401 to verify source annotation without secret leak.
        Mock::given(method("GET"))
            .and(path("/@beta%2fdenied"))
            .and(header("authorization", "Bearer super_secret_token_999"))
            .respond_with(
                ResponseTemplate::new(401)
                    .set_body_json(serde_json::json!({"error": "Invalid token"})),
            )
            .mount(&origin_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@beta%2fdenied"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&origin_server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let client = client(&origin_server, cache.path())
            .with_npm_install_fallback_test_credential(
                Some((
                    "super_secret_token_999".to_owned(),
                    lpm_auth::NpmInstallFallbackSource::EnvNpmToken,
                )),
                true,
            );
        let direct_routes = routes("");

        let redir_url = format!("{}/@acme/redir/-/redir-1.0.0.tgz", origin_server.uri());
        let downloaded = client
            .download_tarball_routed(&direct_routes, "@acme/redir", &redir_url)
            .await
            .unwrap();
        assert_eq!(downloaded.compressed_size, b"cdn-bytes".len() as u64);
        assert_eq!(
            authorizations(&redirect_target, "/cdn/redir-1.0.0.tgz").await,
            [None],
            "Authorization header must be stripped on cross-origin redirect"
        );

        let err = client
            .get_npm_metadata_direct("@beta/denied")
            .await
            .unwrap_err();
        assert!(
            err.is_not_found(),
            "anonymous 404 followed by rejected fallback 401 must preserve is_not_found(), got: {err:?}"
        );
        let rendered = err.to_string();
        assert!(
            rendered.contains("env:NPM_TOKEN"),
            "missing source note: {rendered}"
        );
        assert!(
            !rendered.contains("super_secret_token_999"),
            "fallback secret leaked in error: {rendered}"
        );
    }

    #[tokio::test]
    async fn unrouted_tarball_and_mismatched_scope_tarball_never_use_fallback_credentials() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/@acme/secret/-/secret-1.0.0.tgz"))
            .and(header("authorization", "Bearer fallback_secret_tarball"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"secret".to_vec()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@acme/secret/-/secret-1.0.0.tgz"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let client = client(&server, cache.path()).with_npm_install_fallback_test_credential(
            Some((
                "fallback_secret_tarball".to_owned(),
                lpm_auth::NpmInstallFallbackSource::EnvNpmToken,
            )),
            true,
        );
        let url = format!("{}/@acme/secret/-/secret-1.0.0.tgz", server.uri());

        // Unrouted direct-URL downloads must stay strictly anonymous.
        assert!(
            client
                .download_tarball_to_file_with_auth(&url, None)
                .await
                .is_err()
        );
        assert!(
            client
                .download_tarball_streaming_with_auth(&url, None)
                .await
                .is_err()
        );

        // Routed download whose package scope does not match the tarball URL scope must stay anonymous.
        let direct_routes = routes("");
        assert!(
            client
                .download_tarball_routed(&direct_routes, "@other/pkg", &url)
                .await
                .is_err()
        );
        assert_eq!(
            authorizations(&server, "/@acme/secret/-/secret-1.0.0.tgz").await,
            vec![None, None, None],
            "unrouted and cross-scope tarball downloads must never send fallback credentials"
        );
    }

    #[tokio::test]
    async fn warm_client_reads_persisted_private_scope_cache_offline_and_invalidates_principal_keys()
     {
        let server = MockServer::start().await;
        let full_doc = serde_json::json!({
            "name": "@acme/cached",
            "dist-tags": { "latest": "1.0.0" },
            "time": { "1.0.0": "2026-01-01T00:00:00.000Z" },
            "versions": {
                "1.0.0": scoped_manifest(&server, "@acme/cached", "1.0.0")
            }
        });
        Mock::given(method("GET"))
            .and(path("/@acme%2fcached"))
            .and(header("authorization", "Bearer fallback_cache_tok"))
            .respond_with(ResponseTemplate::new(200).set_body_json(full_doc))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@acme%2fcached"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let cold_client = client(&server, cache.path()).with_npm_install_fallback_test_credential(
            Some((
                "fallback_cache_tok".to_owned(),
                lpm_auth::NpmInstallFallbackSource::EnvNpmToken,
            )),
            true,
        );
        let direct_routes = routes("");
        let route = direct_routes.route_for_package("@acme/cached");

        let meta = cold_client
            .get_npm_metadata_routed_full("@acme/cached", route.clone())
            .await
            .unwrap();
        assert_eq!(meta.name, "@acme/cached");

        // A brand-new client sharing the same cache dir must discover the persisted
        // private-scope marker and read the principal-partitioned cache offline.
        let warm_client = client(&server, cache.path()).with_npm_install_fallback_test_credential(
            Some((
                "fallback_cache_tok".to_owned(),
                lpm_auth::NpmInstallFallbackSource::EnvNpmToken,
            )),
            true,
        );
        let cached = warm_client
            .cached_full_package_metadata("@acme/cached", &route)
            .await
            .expect("warm client must find principal-partitioned private cache entry");
        assert_eq!(cached.name, "@acme/cached");

        // Invalidating the routed cache must also clear the fallback principal's entry.
        warm_client.invalidate_routed_metadata_cache(&route, "@acme/cached", None);
        assert!(
            warm_client
                .cached_full_package_metadata("@acme/cached", &route)
                .await
                .is_none(),
            "routed cache invalidation must evict fallback principal entries"
        );
    }

    #[tokio::test]
    async fn routed_cache_identity_async_separates_private_fallback_principal_from_anon() {
        let server = MockServer::start().await;
        let full_doc = serde_json::json!({
            "name": "@priv/pkg",
            "dist-tags": { "latest": "1.0.0" },
            "versions": { "1.0.0": scoped_manifest(&server, "@priv/pkg", "1.0.0") }
        });
        Mock::given(method("GET"))
            .and(path("/@priv%2fpkg"))
            .and(header("authorization", "Bearer secret_priv_tok"))
            .respond_with(ResponseTemplate::new(200).set_body_json(full_doc))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@priv%2fpkg"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let anon_client = client(&server, cache.path());
        let route = routes("").route_for_package("@priv/pkg");
        let anon_id = anon_client
            .routed_cache_identity_async("@priv/pkg", &route)
            .await
            .unwrap();

        let auth_client = client(&server, cache.path()).with_npm_install_fallback_test_credential(
            Some((
                "secret_priv_tok".to_owned(),
                lpm_auth::NpmInstallFallbackSource::EnvNpmToken,
            )),
            true,
        );
        let _ = auth_client
            .get_npm_metadata_routed("@priv/pkg", route.clone())
            .await
            .unwrap();

        let auth_id = auth_client
            .routed_cache_identity_async("@priv/pkg", &route)
            .await
            .unwrap();
        assert_ne!(
            anon_id, auth_id,
            "fallback-authenticated private package must never share anonymous cache identity"
        );

        let warm_client = client(&server, cache.path()).with_npm_install_fallback_test_credential(
            Some((
                "secret_priv_tok".to_owned(),
                lpm_auth::NpmInstallFallbackSource::EnvNpmToken,
            )),
            true,
        );
        let warm_id = warm_client
            .routed_cache_identity_async("@priv/pkg", &route)
            .await
            .unwrap();
        assert_eq!(
            auth_id, warm_id,
            "fresh client with persisted scope marker must derive the authenticated cache identity"
        );
    }

    #[tokio::test]
    async fn expired_token_on_marked_scope_does_not_repeat_double_round_trip_for_public_siblings() {
        let server = MockServer::start().await;
        let doc_a = serde_json::json!({
            "name": "@mixed/pub-a",
            "dist-tags": { "latest": "1.0.0" },
            "versions": { "1.0.0": scoped_manifest(&server, "@mixed/pub-a", "1.0.0") }
        });
        let doc_b = serde_json::json!({
            "name": "@mixed/pub-b",
            "dist-tags": { "latest": "1.0.0" },
            "versions": { "1.0.0": scoped_manifest(&server, "@mixed/pub-b", "1.0.0") }
        });
        // Expired token always 401s; anonymous succeeds for both public packages.
        Mock::given(method("GET"))
            .and(header("authorization", "Bearer expired_tok"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@mixed%2fpub-a"))
            .respond_with(ResponseTemplate::new(200).set_body_json(doc_a))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@mixed%2fpub-b"))
            .respond_with(ResponseTemplate::new(200).set_body_json(doc_b))
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let c = client(&server, cache.path()).with_npm_install_fallback_test_credential(
            Some((
                "expired_tok".to_owned(),
                lpm_auth::NpmInstallFallbackSource::EnvNpmToken,
            )),
            true,
        );
        c.persist_private_npm_scope_marker("@mixed");
        let route_a = routes("").route_for_package("@mixed/pub-a");
        let route_b = routes("").route_for_package("@mixed/pub-b");

        assert_eq!(
            c.get_npm_metadata_routed("@mixed/pub-a", route_a)
                .await
                .unwrap()
                .name,
            "@mixed/pub-a"
        );
        assert_eq!(
            c.get_npm_metadata_routed("@mixed/pub-b", route_b)
                .await
                .unwrap()
                .name,
            "@mixed/pub-b"
        );

        let requests = server.received_requests().await.unwrap();
        let auth_requests = requests
            .iter()
            .filter(|r| r.headers.get("authorization").is_some())
            .count();
        assert_eq!(
            auth_requests, 1,
            "expired token on marked scope must be suppressed after first 401; saw {auth_requests} auth requests"
        );
    }

    #[test]
    fn npm_token_host_binding_guard_catches_bearer_basic_and_untrusted_project_env_refs() {
        use base64::Engine as _;

        let no_env = |_: &str| -> Option<String> { None };
        // `_authToken` on another host blocks sending token to npmjs.
        let bearer_other = crate::npmrc::NpmrcConfig::parse(
            "//npm.pkg.github.com/:_authToken=ghp_secret_123\n",
            ".npmrc",
            &no_env,
        );
        assert!(bearer_other.npm_token_bound_exclusively_to_other_host("ghp_secret_123"));

        // Basic `_auth` / `_password` on another host also blocks sending token to npmjs.
        let encoded_auth = base64::engine::general_purpose::STANDARD.encode("bot:corp_secret_456");
        let basic_other = crate::npmrc::NpmrcConfig::parse(
            &format!("//npm.corp.internal/:_auth={encoded_auth}\n"),
            ".npmrc",
            &no_env,
        );
        assert!(basic_other.npm_token_bound_exclusively_to_other_host("corp_secret_456"));
        assert!(basic_other.npm_token_bound_exclusively_to_other_host(&encoded_auth));

        // Untrusted project-layer `${NPM_TOKEN}` is refused from `origin_auth`, yet still
        // marks `NPM_TOKEN` as bound exclusively to that other host.
        let untrusted = crate::npmrc::NpmrcConfig::parse_layer_with_options(
            "//npm.corp.internal/:_authToken=${NPM_TOKEN}\n",
            ".npmrc",
            None,
            true,
            &|name| (name == "NPM_TOKEN").then(|| "corp_env_tok".to_string()),
        );
        assert!(untrusted.npm_token_bound_exclusively_to_other_host("corp_env_tok"));

        // If also bound to registry.npmjs.org, npmjs fallback remains allowed.
        let both_hosts = crate::npmrc::NpmrcConfig::parse(
            "//npm.corp.internal/:_authToken=shared_tok\n//registry.npmjs.org/:_authToken=shared_tok\n",
            ".npmrc",
            &no_env,
        );
        assert!(!both_hosts.npm_token_bound_exclusively_to_other_host("shared_tok"));
    }

    #[tokio::test]
    async fn nonexistent_package_404_in_marked_scope_does_not_poison_valid_token_and_invalidation_keeps_marker()
     {
        let server = MockServer::start().await;
        let priv_doc = serde_json::json!({
            "name": "@acme/priv",
            "dist-tags": { "latest": "1.0.0" },
            "versions": { "1.0.0": scoped_manifest(&server, "@acme/priv", "1.0.0") }
        });
        Mock::given(method("GET"))
            .and(path("/@acme%2fmissing"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@acme%2fpriv"))
            .and(header("authorization", "Bearer valid_tok"))
            .respond_with(ResponseTemplate::new(200).set_body_json(priv_doc))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@acme%2fpriv"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let c = client(&server, cache.path()).with_npm_install_fallback_test_credential(
            Some((
                "valid_tok".to_owned(),
                lpm_auth::NpmInstallFallbackSource::EnvNpmToken,
            )),
            true,
        );
        c.persist_private_npm_scope_marker("@acme");

        // 404 on a nonexistent package must NOT mark `@acme` rejected.
        let missing_route = routes("").route_for_package("@acme/missing");
        assert!(
            c.get_npm_metadata_routed("@acme/missing", missing_route)
                .await
                .is_err()
        );
        assert!(
            !c.is_npm_fallback_scope_rejected("@acme"),
            "404 on nonexistent package must not poison valid scope auth"
        );

        // Single-package invalidation on `@acme/missing` must preserve the `@acme` marker.
        c.invalidate_routed_metadata_cache(&crate::UpstreamRoute::NpmDirect, "@acme/missing", None);
        assert!(
            c.has_persisted_private_npm_scope_marker("@acme"),
            "single-package cache invalidation must not remove the shared scope marker"
        );

        // Sibling `@acme/priv` still fetches authenticated directly.
        let priv_route = routes("").route_for_package("@acme/priv");
        assert_eq!(
            c.get_npm_metadata_routed("@acme/priv", priv_route)
                .await
                .unwrap()
                .name,
            "@acme/priv"
        );
    }

    #[tokio::test]
    async fn memoized_scope_from_disk_cache_hit_still_falls_back_to_anonymous_on_expired_token_and_offline()
     {
        let server = MockServer::start().await;
        let priv_doc = serde_json::json!({
            "name": "@mixed/priv-a",
            "dist-tags": { "latest": "1.0.0" },
            "versions": { "1.0.0": scoped_manifest(&server, "@mixed/priv-a", "1.0.0") }
        });
        let pub_doc = serde_json::json!({
            "name": "@mixed/pub-b",
            "dist-tags": { "latest": "1.0.0" },
            "versions": { "1.0.0": scoped_manifest(&server, "@mixed/pub-b", "1.0.0") }
        });
        Mock::given(method("GET"))
            .and(path("/@mixed%2fpriv-a"))
            .and(header("authorization", "Bearer tok_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(priv_doc))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@mixed%2fpub-b"))
            .and(header("authorization", "Bearer tok_1"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@mixed%2fpub-b"))
            .respond_with(ResponseTemplate::new(200).set_body_json(pub_doc))
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let warm = client(&server, cache.path()).with_npm_install_fallback_test_credential(
            Some((
                "tok_1".to_owned(),
                lpm_auth::NpmInstallFallbackSource::EnvNpmToken,
            )),
            true,
        );
        // Prime `@mixed/priv-a` in `:auth:` disk cache and persist marker.
        assert_eq!(
            warm.get_npm_metadata_routed(
                "@mixed/priv-a",
                routes("").route_for_package("@mixed/priv-a")
            )
            .await
            .unwrap()
            .name,
            "@mixed/priv-a"
        );
        warm.flush_pending_cache_writes().await;

        // Fresh client reads `@mixed/priv-a` from disk cache (memoizing `@mixed` without network),
        // then fetches cold public `@mixed/pub-b` whose auth attempt returns 401 and must fall back
        // to anonymous.
        let fresh = client(&server, cache.path()).with_npm_install_fallback_test_credential(
            Some((
                "tok_1".to_owned(),
                lpm_auth::NpmInstallFallbackSource::EnvNpmToken,
            )),
            true,
        );
        assert_eq!(
            fresh
                .get_npm_metadata_routed(
                    "@mixed/priv-a",
                    routes("").route_for_package("@mixed/priv-a")
                )
                .await
                .unwrap()
                .name,
            "@mixed/priv-a"
        );
        assert_eq!(
            fresh
                .get_npm_metadata_routed(
                    "@mixed/pub-b",
                    routes("").route_for_package("@mixed/pub-b")
                )
                .await
                .unwrap()
                .name,
            "@mixed/pub-b"
        );
        fresh.flush_pending_cache_writes().await;

        // Mixed-scope cached read finds anonymous `@mixed/pub-b` even though `@mixed` has a marker.
        let offline = client(&server, cache.path()).with_npm_install_fallback_test_credential(
            Some((
                "tok_1".to_owned(),
                lpm_auth::NpmInstallFallbackSource::EnvNpmToken,
            )),
            true,
        );
        let cached_pub = offline
            .cached_package_metadata("@mixed/pub-b", &crate::UpstreamRoute::NpmDirect)
            .await;
        assert_eq!(
            cached_pub.as_deref().map(|m| m.name.as_str()),
            Some("@mixed/pub-b")
        );
    }

    #[tokio::test]
    async fn custom_authenticated_npmjs_route_reads_and_caches_release_times_offline() {
        let server = MockServer::start().await;
        let full_doc = serde_json::json!({
            "name": "@corp/pkg",
            "dist-tags": { "latest": "1.0.0" },
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z" },
            "versions": { "1.0.0": scoped_manifest(&server, "@corp/pkg", "1.0.0") }
        });
        Mock::given(method("GET"))
            .and(path("/@corp%2fpkg"))
            .and(header("authorization", "Bearer npmrc_tok"))
            .respond_with(ResponseTemplate::new(200).set_body_json(full_doc))
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let c = client(&server, cache.path()).clone_with_metadata_memory_cache();
        let target = crate::npmrc::RegistryTarget::from_npmrc_url(&server.uri()).unwrap();
        let origin = crate::npmrc::OriginKey::from_request_url(&server.uri()).unwrap();
        let auth = std::sync::Arc::new(crate::npmrc::RegistryAuth::Bearer {
            scope: crate::npmrc::AuthScope::from_origin(origin),
            token: secrecy::SecretString::from("npmrc_tok".to_string()),
        });
        let route = crate::UpstreamRoute::Custom {
            target: target.clone(),
            auth: Some(std::sync::Arc::clone(&auth)),
        };

        let fetched = c
            .get_npm_release_times_from_full(&target.base_url, "@corp/pkg", Some(auth.as_ref()))
            .await
            .unwrap();
        assert_eq!(
            fetched.time.get("1.0.0").map(String::as_str),
            Some("2025-01-01T00:00:00.000Z")
        );
        c.flush_pending_cache_writes().await;

        let offline = client(&server, cache.path());
        let cached = offline
            .cached_release_times("@corp/pkg", &route)
            .await
            .expect("authenticated Custom route must hit cached_release_times offline");
        assert_eq!(
            cached.time.get("1.0.0").map(String::as_str),
            Some("2025-01-01T00:00:00.000Z")
        );
    }

    #[tokio::test]
    async fn with_npmrc_config_detaches_fallback_state_across_cloned_clients() {
        let server = MockServer::start().await;
        let cache = tempfile::tempdir().unwrap();
        let base = client(&server, cache.path()).with_npm_install_fallback_test_credential(
            Some((
                "corp_tok".to_owned(),
                lpm_auth::NpmInstallFallbackSource::EnvNpmToken,
            )),
            true,
        );

        // Clone A has an empty `.npmrc`; resolve its fallback OnceCell first.
        let empty_npmrc = std::sync::Arc::new(crate::npmrc::NpmrcConfig::parse(
            "",
            "empty/.npmrc",
            &|_| None,
        ));
        let client_a = base.clone_with_config().with_npmrc_config(empty_npmrc);
        assert!(
            client_a.resolve_npm_install_fallback().await.is_some(),
            "clone without other-host binding must resolve fallback credential"
        );
        // Clone A2 with an equivalent empty `.npmrc` shares A's resolved OnceCell without re-resolving.
        let empty_npmrc_2 = std::sync::Arc::new(crate::npmrc::NpmrcConfig::parse(
            "",
            "empty2/.npmrc",
            &|_| None,
        ));
        let client_a2 = client_a
            .clone_with_config()
            .with_npmrc_config(empty_npmrc_2);
        assert!(std::sync::Arc::ptr_eq(
            &client_a.npm_install_auth_fallback,
            &client_a2.npm_install_auth_fallback
        ));
        assert!(client_a2.resolve_npm_install_fallback().await.is_some());
        assert_eq!(
            client_a
                .npm_install_auth_fallback
                .resolve_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "clones with identical NPM_TOKEN host-binding posture must share one OnceCell"
        );

        // Two independent clones derived from `base` with equal non-empty `.npmrc`
        // credentials differing from the root must still share one fallback state
        // even without a workspace coordinator.
        let sibling_npmrc_1 = std::sync::Arc::new(crate::npmrc::NpmrcConfig::parse(
            "//npm.partner.internal/:_authToken=partner_tok\n",
            "member-a/.npmrc",
            &|_| None,
        ));
        let sibling_npmrc_2 = std::sync::Arc::new(crate::npmrc::NpmrcConfig::parse(
            "//npm.partner.internal/:_authToken=partner_tok\n",
            "member-b/.npmrc",
            &|_| None,
        ));
        let sibling_1 = base.clone_with_config().with_npmrc_config(sibling_npmrc_1);
        let sibling_2 = base.clone_with_config().with_npmrc_config(sibling_npmrc_2);
        assert!(
            std::sync::Arc::ptr_eq(
                &sibling_1.npm_install_auth_fallback,
                &sibling_2.npm_install_auth_fallback
            ),
            "siblings with equal non-root .npmrc posture must share fallback state without a coordinator"
        );
        assert!(sibling_1.resolve_npm_install_fallback().await.is_some());
        assert!(sibling_2.resolve_npm_install_fallback().await.is_some());
        assert_eq!(
            sibling_1
                .npm_install_auth_fallback
                .resolve_attempts
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "shared non-root siblings must resolve fallback credentials only once"
        );

        // Clone B binds `corp_tok` exclusively to an internal host; detaching must
        // keep clone A untouched while refusing `NPM_TOKEN` fallback on clone B.
        let corp_npmrc = std::sync::Arc::new(crate::npmrc::NpmrcConfig::parse(
            "//npm.corp.internal/:_authToken=corp_tok\n",
            "corp/.npmrc",
            &|_| None,
        ));
        let client_b = client_a.clone_with_config().with_npmrc_config(corp_npmrc);
        assert!(
            client_b.resolve_npm_install_fallback().await.is_none(),
            "clone with other-host .npmrc binding must not reuse parent's resolved OnceCell credential"
        );
        assert!(
            client_a.resolve_npm_install_fallback().await.is_some(),
            "configuring sibling clone B must not overwrite clone A's fallback config"
        );
    }

    #[tokio::test]
    async fn confirmed_401_rejection_short_circuits_sibling_fallback_retries_after_anonymous_404() {
        let server = MockServer::start().await;
        // First package: anonymous 404, then authenticated fallback receives HTTP 401.
        Mock::given(method("GET"))
            .and(path("/@corp%2ffirst"))
            .and(header("authorization", "Bearer expired_tok"))
            .respond_with(ResponseTemplate::new(401))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@corp%2ffirst"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;

        // Second package: anonymous 404 only; the 401-rejected token must NOT be retried.
        Mock::given(method("GET"))
            .and(path("/@corp%2fsecond"))
            .and(header("authorization", "Bearer expired_tok"))
            .respond_with(ResponseTemplate::new(401))
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@corp%2fsecond"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let base = client(&server, cache.path()).with_npm_install_fallback_test_credential(
            Some((
                "expired_tok".to_owned(),
                lpm_auth::NpmInstallFallbackSource::EnvNpmToken,
            )),
            true,
        );
        let sibling_npmrc_1 = std::sync::Arc::new(crate::npmrc::NpmrcConfig::parse(
            "//npm.partner.internal/:_authToken=partner_tok\n",
            "member-a/.npmrc",
            &|_| None,
        ));
        let sibling_npmrc_2 = std::sync::Arc::new(crate::npmrc::NpmrcConfig::parse(
            "//npm.partner.internal/:_authToken=partner_tok\n",
            "member-b/.npmrc",
            &|_| None,
        ));
        let sibling_1 = base.clone_with_config().with_npmrc_config(sibling_npmrc_1);
        let sibling_2 = base.clone_with_config().with_npmrc_config(sibling_npmrc_2);

        let err_1 = sibling_1
            .get_npm_metadata_direct("@corp/first")
            .await
            .expect_err("401-rejected token must fail");
        assert!(err_1.is_not_found());

        let err_2 = sibling_2
            .get_npm_metadata_direct("@corp/second")
            .await
            .expect_err("anonymous 404 must fail without retrying 401-rejected token");
        assert!(err_2.is_not_found());

        server.verify().await;
    }

    #[tokio::test]
    async fn preferred_latest_401_before_history_404_still_short_circuits_sibling_retries() {
        let server = MockServer::start().await;
        // First package: anonymous returns 404; authenticated `/latest` returns 401 while
        // authenticated history returns 404. The 401 on `/latest` must still poison the
        // fallback credential for subsequent siblings.
        Mock::given(method("GET"))
            .and(path("/@corp%2ffirst/latest"))
            .and(header("authorization", "Bearer expired_tok"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@corp%2ffirst/latest"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@corp%2ffirst"))
            .and(header("authorization", "Bearer expired_tok"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@corp%2ffirst"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        // Second package: anonymous 404 only; authenticated fallback must NOT be attempted.
        Mock::given(method("GET"))
            .and(path("/@corp%2fsecond"))
            .and(header("authorization", "Bearer expired_tok"))
            .respond_with(ResponseTemplate::new(401))
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/@corp%2fsecond"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let base = client(&server, cache.path()).with_npm_install_fallback_test_credential(
            Some((
                "expired_tok".to_owned(),
                lpm_auth::NpmInstallFallbackSource::EnvNpmToken,
            )),
            true,
        );
        let sibling_1 = base.clone_with_config();
        let sibling_2 = base.clone_with_config();

        let err_1 = sibling_1
            .get_npm_preferred_resolution_metadata_with_timings(
                "@corp/first",
                PublicNpmAccess::ANONYMOUS,
                |_| true,
            )
            .await
            .expect_err("preferred resolution with 401 latest + 404 history must fail");
        assert!(err_1.is_not_found());

        let err_2 = sibling_2
            .get_npm_metadata_direct("@corp/second")
            .await
            .expect_err("sibling must not retry credential rejected with 401 on /latest");
        assert!(err_2.is_not_found());

        server.verify().await;
    }

    #[tokio::test]
    async fn custom_authenticated_npmjs_seed_records_direct_route_override_and_uses_suffix_range() {
        let server = MockServer::start().await;
        let version_count = super::release_time_stream::SUFFIX_RANGE_MIN_VERSIONS;
        let version_names: Vec<String> = (0..version_count).map(|i| format!("1.0.{i}")).collect();
        let mut versions_obj = serde_json::Map::new();
        let mut time_obj = serde_json::Map::new();
        time_obj.insert(
            "modified".to_string(),
            serde_json::Value::String("2025-01-01T00:00:00.000Z".to_string()),
        );
        for v in &version_names {
            versions_obj.insert(v.clone(), scoped_manifest(&server, "@corp/range-pkg", v));
            time_obj.insert(
                v.clone(),
                serde_json::Value::String("2025-01-01T00:00:00.000Z".to_string()),
            );
        }
        let full_body = serde_json::json!({
            "name": "@corp/range-pkg",
            "dist-tags": { "latest": version_names.last().unwrap() },
            "versions": versions_obj,
            "time": time_obj
        })
        .to_string();
        let total_len = full_body.len();
        Mock::given(method("GET"))
            .and(path("/@corp%2frange-pkg"))
            .and(header("authorization", "Bearer npmrc_tok"))
            .and(wiremock::matchers::header_exists("range"))
            .respond_with(
                ResponseTemplate::new(206)
                    .insert_header(
                        "content-range",
                        format!("bytes 0-{}/{total_len}", total_len - 1),
                    )
                    .set_body_string(full_body),
            )
            .expect(1)
            .mount(&server)
            .await;

        let cache = tempfile::tempdir().unwrap();
        let c = client(&server, cache.path()).clone_with_metadata_memory_cache();
        let target = crate::npmrc::RegistryTarget::from_npmrc_url(&server.uri()).unwrap();
        let origin = crate::npmrc::OriginKey::from_request_url(&server.uri()).unwrap();
        let auth = std::sync::Arc::new(crate::npmrc::RegistryAuth::Bearer {
            scope: crate::npmrc::AuthScope::from_origin(origin),
            token: secrecy::SecretString::from("npmrc_tok".to_string()),
        });
        let route = crate::UpstreamRoute::Custom {
            target,
            auth: Some(auth),
        };

        // 1. Seeding an authenticated Custom npmjs route must record RouteMode::Direct override.
        let seeded_meta: crate::PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "@corp/range-pkg",
            "versions": {}
        }))
        .unwrap();
        assert!(c.seed_metadata_for_command(
            "@corp/range-pkg",
            &route,
            std::sync::Arc::new(seeded_meta),
        ));
        assert_eq!(
            c.metadata_route_overrides()
                .and_then(|overrides| overrides.get("@corp/range-pkg").copied()),
            Some(crate::RouteMode::Direct),
            "authenticated Custom npmjs seed must keep the Direct route override"
        );

        // 2. Release-time hydration on Custom npmjs route must keep the suffix-range fast path.
        let known: Vec<&str> = version_names.iter().map(String::as_str).collect();
        let hint = crate::ReleaseTimeSuffixHint {
            expected_modified: "2025-01-01T00:00:00.000Z",
            known_versions: &known,
        };
        let rt = c
            .get_npm_release_times_routed_full_with_hint(
                "@corp/range-pkg",
                route,
                Some("2025-01-01T00:00:00.000Z"),
                Some(hint),
            )
            .await
            .unwrap();
        assert_eq!(
            rt.time.get("1.0.0").map(String::as_str),
            Some("2025-01-01T00:00:00.000Z")
        );
    }
}
