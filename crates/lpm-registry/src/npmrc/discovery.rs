use super::config::NpmrcConfig;
use super::parse::CredentialPolicy;
use super::types::{AuthScope, RegistryTarget, TrustedProjectAuthScopes};
use lpm_common::{
    BoundedReadError, NPMRC_FILE_SIZE_CAP_BYTES, read_text_regular_file_capped_with_metadata,
};
use std::path::{Path, PathBuf};

type OpenedLayer = Result<(String, std::fs::Metadata), BoundedReadError>;

#[derive(Debug)]
struct PreloadedLayer {
    index: usize,
    path: PathBuf,
    opened: OpenedLayer,
}

/// A single `.npmrc` setting split by trust tier so callers enforcing
/// user-is-floor precedence can distinguish `NPM_CONFIG_*` env vars,
/// user/global `.npmrc` files, and repository-local `.npmrc` files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LayeredNpmrcSetting {
    pub env: Option<String>,
    pub project: Option<String>,
    pub user: Option<String>,
}

impl NpmrcConfig {
    /// Read `engine-strict=true|false` from a single `.npmrc` regular file,
    /// returning `None` when the file is missing, non-regular, unsafe to trust,
    /// unreadable, or does not set a boolean `engine-strict` value.
    fn read_engine_strict_file(path: &Path, is_project: bool) -> Option<bool> {
        let (content, file_metadata) =
            read_text_regular_file_capped_with_metadata(path, NPMRC_FILE_SIZE_CAP_BYTES).ok()?;
        if !lpm_common::npmrc_layer_permissions_safe_for_routing(&file_metadata, is_project) {
            return None;
        }
        super::parse::parse_engine_strict_value(&content, &|name| std::env::var(name).ok())
    }

    /// Read `engine-strict=true|false` from the project `.npmrc` layer for `cwd`,
    /// obeying the same project-root and non-home boundaries as [`project_npmrc_dir`].
    pub fn read_project_engine_strict(cwd: &Path, home: Option<&Path>) -> Option<bool> {
        let selected = project_npmrc_dir(cwd, home)?;
        Self::read_engine_strict_file(&selected.join(".npmrc"), true)
    }

    /// Read `engine-strict=true|false` from the user `.npmrc` layer
    /// (`NPM_CONFIG_USERCONFIG` / `<home>/.npmrc`).
    pub fn read_user_engine_strict(home: Option<&Path>) -> Option<bool> {
        let user_path = lpm_common::npm_user_config_path(home)?;
        Self::read_engine_strict_file(&user_path, false)
    }

    /// The value npm reads for `key` in `cwd`. See [`Self::read_settings`].
    pub fn read_setting(cwd: &Path, home: Option<&Path>, key: &str) -> Option<String> {
        let [values] = Self::read_settings(cwd, home, [key]);
        values?.pop()
    }

    /// Read `key` split across `NPM_CONFIG_<KEY>` env, project `.npmrc`, and
    /// user/global `.npmrc` layers without collapsing a user/env floor beneath
    /// a repository-local `.npmrc`.
    pub fn read_setting_layers(cwd: &Path, home: Option<&Path>, key: &str) -> LayeredNpmrcSetting {
        let variable = |name: &str| std::env::var(name).ok();
        let name = key.replace('-', "_");
        let env = [
            format!("npm_config_{name}"),
            format!("NPM_CONFIG_{}", name.to_ascii_uppercase()),
        ]
        .into_iter()
        .find_map(|var| std::env::var(var).ok().filter(|value| !value.is_empty()));

        let open = |path: &Path| {
            read_text_regular_file_capped_with_metadata(path, NPMRC_FILE_SIZE_CAP_BYTES).ok()
        };
        let extract = |content: &str, metadata: &std::fs::Metadata, is_project: bool| {
            if !lpm_common::npmrc_layer_permissions_safe_for_routing(metadata, is_project) {
                return None;
            }
            let [values] = super::parse::setting_values(content, [key], &variable);
            let mut values = values?;
            values.retain(|value| !value.is_empty());
            values.pop()
        };

        let mut project = None;
        let candidate = cwd
            .ancestors()
            .filter(|directory| home != Some(*directory))
            .find_map(|directory| {
                let opened = open(&directory.join(".npmrc"))?;
                super::parse::mentions_in_key(opened.0.as_bytes(), &[key])
                    .then_some((directory, opened))
            });
        if let Some((directory, opened)) = candidate
            && let Some(selected) = project_npmrc_dir(cwd, home)
        {
            let opened = if selected == directory {
                Some(opened)
            } else {
                open(&selected.join(".npmrc"))
            };
            if let Some((content, metadata)) = &opened {
                project = extract(content, metadata, true);
            }
        }

        let opened_user = lpm_common::npm_user_config_path(home).and_then(|path| open(&path));
        let user_ref = opened_user
            .as_ref()
            .map(|(content, metadata)| (content.as_str(), metadata));
        let mut user = user_ref.and_then(|(content, metadata)| extract(content, metadata, false));
        if user.is_none()
            && let Some((content, metadata)) = open(
                &lpm_common::npm_global_config_path_from_user_config(home, user_ref),
            )
        {
            user = extract(&content, &metadata, false);
        }

        LayeredNpmrcSetting { env, project, user }
    }

    /// [`Self::read_setting`] without the values of the variables a file
    /// refers to as `${NAME}`, for messages.
    pub fn setting_as_written(cwd: &Path, home: Option<&Path>, key: &str) -> Option<String> {
        let [values] = Self::find_settings(cwd, home, [key], &|_| None);
        values?.pop()
    }

    /// The values npm reads for each of `keys` in `cwd`: from its
    /// `npm_config_` environment variable, then the project, user and global
    /// `.npmrc`. One layer's values replace a lower layer's. A file that
    /// can't be trusted to configure LPM is passed over, as for
    /// [`Self::read_engine_strict_file`]. An empty value counts as unset.
    pub fn read_settings<const N: usize>(
        cwd: &Path,
        home: Option<&Path>,
        keys: [&str; N],
    ) -> [Option<Vec<String>>; N] {
        Self::find_settings(cwd, home, keys, &|name| std::env::var(name).ok())
    }

    fn find_settings<const N: usize>(
        cwd: &Path,
        home: Option<&Path>,
        keys: [&str; N],
        variable: &dyn Fn(&str) -> Option<String>,
    ) -> [Option<Vec<String>>; N] {
        let mut found = keys.map(|key| {
            let name = key.replace('-', "_");
            [
                format!("npm_config_{name}"),
                format!("NPM_CONFIG_{}", name.to_ascii_uppercase()),
            ]
            .into_iter()
            .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
            .map(|value| vec![value])
        });
        let take = |found: &mut [Option<Vec<String>>; N],
                    content: &str,
                    metadata: &std::fs::Metadata,
                    is_project: bool| {
            if !lpm_common::npmrc_layer_permissions_safe_for_routing(metadata, is_project) {
                return;
            }
            let values = super::parse::setting_values(content, keys, variable);
            for (found, values) in found.iter_mut().zip(values) {
                if found.is_none()
                    && let Some(mut values) = values
                {
                    values.retain(|value| !value.is_empty());
                    *found = (!values.is_empty()).then_some(values);
                }
            }
        };
        let open = |path: &Path| {
            read_text_regular_file_capped_with_metadata(path, NPMRC_FILE_SIZE_CAP_BYTES).ok()
        };
        let is_complete = |found: &[Option<Vec<String>>; N]| found.iter().all(Option::is_some);
        if is_complete(&found) {
            return found;
        }

        // Finding the project's root reads manifests, which only a file that
        // may hold a key is worth. The home directory's is the user's file.
        let candidate = cwd
            .ancestors()
            .filter(|directory| home != Some(*directory))
            .find_map(|directory| {
                let opened = open(&directory.join(".npmrc"))?;
                super::parse::mentions_in_key(opened.0.as_bytes(), &keys)
                    .then_some((directory, opened))
            });
        if let Some((directory, opened)) = candidate
            && let Some(selected) = project_npmrc_dir(cwd, home)
        {
            let opened = if selected == directory {
                Some(opened)
            } else {
                open(&selected.join(".npmrc"))
            };
            if let Some((content, metadata)) = &opened {
                take(&mut found, content, metadata, true);
            }
        }
        if is_complete(&found) {
            return found;
        }

        // The user's file may also say where the global one is.
        let user = lpm_common::npm_user_config_path(home).and_then(|path| open(&path));
        let user = user
            .as_ref()
            .map(|(content, metadata)| (content.as_str(), metadata));
        if let Some((content, metadata)) = user {
            take(&mut found, content, metadata, false);
        }
        if !is_complete(&found)
            && let Some((content, metadata)) = open(
                &lpm_common::npm_global_config_path_from_user_config(home, user),
            )
        {
            take(&mut found, &content, &metadata, false);
        }
        found
    }

    /// Compute the four `.npmrc` paths in **lowest-to-highest precedence
    /// order**, plus any warnings raised during discovery (e.g., a project
    /// `.npmrc` that turned out to be a directory). The user layer is opened
    /// once so its content can select npm's prefix-derived global config and
    /// then be reused by [`Self::load_from_discovery`].
    ///
    /// Layers:
    /// 1. `<effective-node-prefix>/etc/npmrc` — npm's global config.
    /// 2. `<home>/.npmrc` — user-level, included only if `home` is `Some`.
    ///    Most teams put their auth tokens here.
    /// 4. `<project-or-workspace-root>/.npmrc` — selected with the same
    ///    workspace discovery used by install. Workspace members use the
    ///    root config; independent nested projects do not inherit an
    ///    unrelated parent's config.
    ///
    /// Layers 1–3 are returned even if their files don't exist; the
    /// loader silently skips missing files. Layer 4 is **bounded** to
    /// the project — without a regular-file project marker on the path,
    /// no project layer is included (a planted non-regular marker would
    /// otherwise qualify any directory as a project root).
    pub fn discover_layer_paths(cwd: &Path, home: Option<&Path>) -> LayerDiscovery {
        let user_config_path = lpm_common::npm_user_config_path(home);
        let opened_user = user_config_path
            .as_deref()
            .filter(|path| !is_literal_null_device_path(path))
            .map(|path| {
                read_text_regular_file_capped_with_metadata(path, NPMRC_FILE_SIZE_CAP_BYTES)
            });
        let global_config = lpm_common::npm_global_config_path_from_user_config(
            home,
            opened_user
                .as_ref()
                .and_then(|opened| opened.as_ref().ok())
                .map(|(content, metadata)| (content.as_str(), metadata)),
        );
        let mut discovery = Self::discover_layer_paths_with_global_config(cwd, home, global_config);
        discovery.preloaded_user = match (discovery.user_layer_index, user_config_path, opened_user)
        {
            (Some(index), Some(path), Some(opened)) => Some(PreloadedLayer {
                index,
                path,
                opened,
            }),
            _ => None,
        };
        discovery
    }

    fn discover_layer_paths_with_global_config(
        cwd: &Path,
        home: Option<&Path>,
        global_config: PathBuf,
    ) -> LayerDiscovery {
        let mut paths = Vec::with_capacity(3);
        let warnings = Vec::new();
        let mut errors = Vec::new();
        let mut project_layer_index = None;
        let mut user_layer_index = None;
        paths.push(global_config);
        if let Some(user_config) = lpm_common::npm_config_path_with_home("userconfig", home) {
            user_layer_index = Some(paths.len());
            paths.push(user_config);
        } else if let Some(h) = home {
            user_layer_index = Some(paths.len());
            paths.push(h.join(".npmrc"));
        }
        match npm_project_npmrc(cwd, home) {
            ProjectNpmrcOutcome::File(p) => {
                project_layer_index = Some(paths.len());
                paths.push(p);
            }
            ProjectNpmrcOutcome::NotRegular { path, kind } => {
                errors.push(format!(
                    "{}: project .npmrc {}; refusing to continue with partial registry configuration",
                    path.display(),
                    kind
                ));
            }
            ProjectNpmrcOutcome::None => {
                // No marker on path → no project layer. Silent — most
                // installs don't have a project layer.
            }
        }
        LayerDiscovery {
            paths,
            warnings,
            errors,
            project_layer_index,
            user_layer_index,
            preloaded_user: None,
        }
    }

    /// Read and merge a list of `.npmrc` files in
    /// **lowest-to-highest precedence order**, then `finalize()`.
    ///
    /// File outcomes:
    /// - **Reads OK** — `parse_layer` then `merge_over`.
    /// - **NotFound** (or `/dev/null` / `NUL` for user/global config) — silently skipped.
    /// - **Oversized, invalid UTF-8, or any other IO error** (PermissionDenied,
    ///   EISDIR, etc.) — recorded as a fatal configuration error so private
    ///   registry routing cannot silently fall back to public npm.
    ///
    /// The `env_lookup` is threaded through to each file's parse so
    /// `${VAR}` interpolation works the same way the single-file API
    /// does. `load_from_filesystem` wires this to the real process env.
    pub fn load_from_paths(paths: &[PathBuf], env_lookup: &dyn Fn(&str) -> Option<String>) -> Self {
        Self::load_from_paths_with_project_index(paths, None, env_lookup)
    }

    /// Same as [`Self::load_from_paths`] but lets the caller mark which
    /// path is the project-local layer. Used by
    /// [`Self::load_from_filesystem`] so settings like `strict-ssl=false`
    /// committed to a repo's `.npmrc` are refused at parse time.
    pub fn load_from_paths_with_project_index(
        paths: &[PathBuf],
        project_layer_index: Option<usize>,
        env_lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Self {
        Self::load_from_paths_with_layer_indices_and_preloaded(
            paths,
            None,
            project_layer_index,
            None,
            None,
            env_lookup,
        )
    }

    /// Load a discovered configuration while reusing the already-opened user
    /// layer that selected npm's prefix-derived global configuration path.
    pub fn load_from_discovery(
        discovery: LayerDiscovery,
        env_lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Self {
        Self::load_from_discovery_with_lpm_registry(discovery, None, env_lookup)
    }

    fn load_from_discovery_with_lpm_registry(
        mut discovery: LayerDiscovery,
        lpm_registry_url: Option<&str>,
        env_lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Self {
        let mut config = Self::load_from_paths_with_layer_indices_and_preloaded(
            &discovery.paths,
            discovery.user_layer_index,
            discovery.project_layer_index,
            discovery.preloaded_user.take(),
            lpm_registry_url,
            env_lookup,
        );
        discovery.warnings.append(&mut config.warnings);
        config.warnings = discovery.warnings;
        discovery.errors.append(&mut config.errors);
        config.errors = discovery.errors;
        config
    }

    fn load_from_paths_with_layer_indices_and_preloaded(
        paths: &[PathBuf],
        user_layer_index: Option<usize>,
        project_layer_index: Option<usize>,
        mut preloaded: Option<PreloadedLayer>,
        lpm_registry_url: Option<&str>,
        env_lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Self {
        let mut acc = NpmrcConfig::default();
        let mut trusted_scopes = collect_env_trusted_scopes(env_lookup, lpm_registry_url);
        let env_default_registry = resolve_env_default_registry(env_lookup, &mut acc.errors);
        if let Some(target) = env_default_registry.as_ref()
            && let Some(scope) = AuthScope::from_request_url(target.base_url.as_ref())
        {
            trusted_scopes.push_general(scope);
        }

        for (idx, path) in paths.iter().enumerate() {
            let is_project = Some(idx) == project_layer_index;
            if !is_project && is_literal_null_device_path(path) {
                continue;
            }
            let opened = if preloaded
                .as_ref()
                .is_some_and(|layer| layer.index == idx && layer.path == *path)
            {
                preloaded.take().expect("preloaded layer is present").opened
            } else {
                read_text_regular_file_capped_with_metadata(path, NPMRC_FILE_SIZE_CAP_BYTES)
            };
            match opened {
                Ok((content, file_metadata)) => {
                    let label = path.display().to_string();
                    let source_dir = path.parent();

                    #[cfg(unix)]
                    let credential_refusal_warning = {
                        use std::os::unix::fs::PermissionsExt;

                        let permissions = file_metadata.permissions();
                        let mode = permissions.mode() & 0o777;
                        if !lpm_common::npmrc_layer_permissions_safe_for_routing(
                            &file_metadata,
                            is_project,
                        ) {
                            let fix_mode = if is_project { "644" } else { "600" };
                            let message = format!(
                                "{label}: .npmrc mode {mode:04o} is writable by untrusted users; refused the entire layer. Run `chmod {fix_mode} {}` before using it",
                                path.display(),
                            );
                            acc.security_warnings.push(message.clone());
                            // World-writable project files with only non-routing, non-policy
                            // settings (for example on GitLab Docker `umask 0000` or WSL `/mnt/c`)
                            // warn once via `security_warnings` and skip rather than aborting.
                            if !is_project
                                || content_contains_security_or_routing_keys(&content, &label)
                            {
                                acc.errors.push(message);
                            }
                            continue;
                        }
                        (!lpm_common::permissions_are_owner_only(&permissions)).then(|| {
                            format!(
                                "{label}: .npmrc mode {:04o} grants group or other access; \
                                 refused literal credential fields from this layer. Non-secret routing, \
                                 TLS settings, and `${{VAR}}` token references remain active. Run `chmod 600 {}` to enable literal credentials",
                                permissions.mode() & 0o777,
                                path.display(),
                            )
                        })
                    };
                    #[cfg(not(unix))]
                    let credential_refusal_warning: Option<String> = {
                        let _ = file_metadata;
                        None
                    };

                    let credential_policy = match credential_refusal_warning.as_deref() {
                        Some(warning) => CredentialPolicy::RefuseLiteral { warning },
                        None => CredentialPolicy::Accept,
                    };
                    let mut layer = NpmrcConfig::parse_layer_with_credential_policy(
                        &content,
                        &label,
                        source_dir,
                        is_project,
                        credential_policy,
                        &trusted_scopes,
                        env_lookup,
                    );
                    if !is_project {
                        record_trusted_scopes_from_layer(&layer, &mut trusted_scopes);
                    }
                    if let Some(tagged) = layer.engine_strict.clone() {
                        if is_project {
                            layer.project_engine_strict = Some(tagged);
                        } else if Some(idx) == user_layer_index {
                            layer.user_engine_strict = Some(tagged);
                        }
                    }
                    acc.merge_over(layer);
                }
                Err(BoundedReadError::NotFound { .. }) => {
                    // Silent — see method-level comment.
                }
                Err(BoundedReadError::Io { source, .. })
                    if !is_project && is_null_device_error(path, source.kind()) =>
                {
                    // Treat `/dev/null` (including symlinks to `/dev/null` and paths
                    // under `/dev/null` such as `HOME=/dev/null` -> `/dev/null/.npmrc`)
                    // as an empty non-project layer, without swallowing unrelated ENOTDIR.
                }
                Err(
                    error @ (BoundedReadError::TooLarge { .. }
                    | BoundedReadError::InvalidUtf8 { .. }),
                ) => {
                    acc.errors.push(error.to_string());
                }
                Err(error) => {
                    acc.errors.push(format!(
                        "{}: failed to read .npmrc ({}); refusing to continue with partial registry configuration",
                        path.display(),
                        error
                    ));
                }
            }
        }
        if let Some(target) = env_default_registry {
            acc.default_registry = Some(target);
        }
        acc.finalize();
        acc
    }

    /// Production wrapper — discover the standard four layers from
    /// disk and load them, with `${VAR}` resolved against the real
    /// process env.
    ///
    /// `cwd` should be the project root (for `lpm install`) or the
    /// home dir (for `lpm install -g`). The walker handles both shapes
    /// via `find_project_root`.
    pub fn load_from_filesystem(cwd: &Path) -> Self {
        Self::load_from_filesystem_with_lpm_registry(cwd, None)
    }

    /// Like [`Self::load_from_filesystem`], while also trusting `lpm_registry_url`
    /// (the active `--registry` / `LPM_REGISTRY_URL` origin) for `LPM_TOKEN` and
    /// `LPM_REGISTRY_TOKEN` references in a project `.npmrc`.
    pub fn load_from_filesystem_with_lpm_registry(
        cwd: &Path,
        lpm_registry_url: Option<&str>,
    ) -> Self {
        let home = lpm_common::npm_home_dir();
        let discovery = Self::discover_layer_paths(cwd, home.as_deref());
        Self::load_from_discovery_with_lpm_registry(discovery, lpm_registry_url, &|name| {
            std::env::var(name).ok()
        })
    }
}

fn is_literal_null_device_path(path: &Path) -> bool {
    #[cfg(unix)]
    {
        path == Path::new("/dev/null")
    }
    #[cfg(windows)]
    {
        path.as_os_str().to_str().is_some_and(|raw| {
            raw.eq_ignore_ascii_case("NUL") || raw.eq_ignore_ascii_case(r"\\.\NUL")
        })
    }
}

fn is_null_device_error(path: &Path, kind: std::io::ErrorKind) -> bool {
    #[cfg(unix)]
    {
        match kind {
            // Opening a symlink to `/dev/null` succeeds as a character device
            // and fails the regular-file check with `InvalidData`.
            std::io::ErrorKind::InvalidData => std::fs::canonicalize(path)
                .ok()
                .is_some_and(|resolved| resolved == Path::new("/dev/null")),
            std::io::ErrorKind::NotADirectory => path.ancestors().skip(1).any(|ancestor| {
                ancestor == Path::new("/dev/null")
                    || std::fs::canonicalize(ancestor)
                        .ok()
                        .is_some_and(|resolved| resolved == Path::new("/dev/null"))
            }),
            _ => false,
        }
    }
    #[cfg(windows)]
    {
        kind == std::io::ErrorKind::NotADirectory
            && path.ancestors().skip(1).any(is_literal_null_device_path)
    }
}

#[cfg(unix)]
fn content_contains_security_or_routing_keys(content: &str, source_label: &str) -> bool {
    let mut ignored_warnings = Vec::new();
    let stripped = content.strip_prefix('\u{feff}').unwrap_or(content);
    for setting in
        lpm_common::parse_npmrc_ini_settings(stripped, source_label, &mut ignored_warnings)
    {
        let key = setting.key.as_ref();
        if key.contains("${")
            || key == "registry"
            || (key.starts_with('@') && key.ends_with(":registry"))
            || matches!(
                key,
                "_authToken"
                    | "_auth"
                    | "username"
                    | "_password"
                    | "min-release-age"
                    | "minimum-release-age"
                    | "engine-strict"
                    | "ignore-scripts"
            )
        {
            return true;
        }
        if let Some(rest) = key.strip_prefix("//")
            && let Some((_, attr)) = rest.rsplit_once(':')
            && matches!(attr, "_authToken" | "_auth" | "username" | "_password")
        {
            return true;
        }
    }
    false
}

fn parse_trusted_registry_token(token: &str) -> Option<AuthScope> {
    if let Some(scope) = AuthScope::from_request_url(token) {
        return Some(scope);
    }
    let trimmed = token.trim_start_matches("//");
    if trimmed.is_empty() {
        return None;
    }
    // Unbracketed IPv6 literal (e.g. `::1` or `2001:db8::1/npm`) contains
    // multiple colons in the authority segment.
    let (authority, rest) = match trimmed.split_once('/') {
        Some((auth, path)) => (auth, Some(path)),
        None => (trimmed, None),
    };
    if !authority.starts_with('[') && authority.matches(':').count() >= 2 {
        let bracketed = match rest {
            Some(path) => format!("[{authority}]/{path}"),
            None => format!("[{authority}]"),
        };
        return AuthScope::from_npmrc_scope(&bracketed);
    }
    AuthScope::from_npmrc_scope(trimmed)
}

fn collect_env_trusted_scopes(
    env_lookup: &dyn Fn(&str) -> Option<String>,
    lpm_registry_url: Option<&str>,
) -> TrustedProjectAuthScopes {
    let mut trusted = TrustedProjectAuthScopes::default();
    if let Some(raw) = env_lookup("LPM_TRUSTED_REGISTRIES") {
        for token in raw.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            if let Some(scope) = parse_trusted_registry_token(token) {
                trusted.push_explicit(scope);
            }
        }
    }
    let effective_lpm_registry = lpm_registry_url
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(std::borrow::Cow::Borrowed)
        .or_else(|| {
            env_lookup("LPM_REGISTRY_URL")
                .map(|url| url.trim().to_string())
                .filter(|url| !url.is_empty())
                .map(std::borrow::Cow::Owned)
        });
    if let Some(url) = effective_lpm_registry.as_deref()
        && let Some(scope) = AuthScope::from_request_url(url)
    {
        trusted.push_lpm_only(scope);
    }
    trusted
}

fn record_trusted_scopes_from_layer(
    layer: &NpmrcConfig,
    trusted_scopes: &mut TrustedProjectAuthScopes,
) {
    if let Some(target) = layer.default_registry.as_ref()
        && let Some(scope) = AuthScope::from_request_url(target.base_url.as_ref())
    {
        trusted_scopes.push_general(scope);
    }
    for target in layer.scope_registries.values() {
        if let Some(scope) = AuthScope::from_request_url(target.base_url.as_ref()) {
            trusted_scopes.push_general(scope);
        }
    }
    for scope in layer.auth_buffers.keys() {
        trusted_scopes.push_general(scope.clone());
    }
}

fn resolve_env_default_registry(
    env_lookup: &dyn Fn(&str) -> Option<String>,
    errors: &mut Vec<String>,
) -> Option<RegistryTarget> {
    let read_nonempty = |name: &str| {
        env_lookup(name)
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    };
    let lpm_registry = read_nonempty("LPM_REGISTRY");
    let upper_npm = read_nonempty("NPM_CONFIG_REGISTRY");
    let lower_npm = read_nonempty("npm_config_registry");

    let (source_name, raw) = if let Some(value) = lpm_registry {
        ("LPM_REGISTRY", value)
    } else {
        if let (Some(upper), Some(lower)) = (upper_npm.as_deref(), lower_npm.as_deref())
            && upper.trim_end_matches('/') != lower.trim_end_matches('/')
        {
            errors.push(
                "conflicting registry environment variables: NPM_CONFIG_REGISTRY and npm_config_registry are set to different values; unset one, set both to the same URL, or set LPM_REGISTRY".to_string(),
            );
            return None;
        }
        if let Some(value) = upper_npm {
            ("NPM_CONFIG_REGISTRY", value)
        } else {
            ("npm_config_registry", lower_npm?)
        }
    };

    let target = match RegistryTarget::from_npmrc_url(&raw) {
        Ok(target) => target,
        Err(reason) => {
            errors.push(format!("{source_name}: {reason}"));
            return None;
        }
    };
    let parsed = match reqwest::Url::parse(target.base_url.as_ref()) {
        Ok(url) => url,
        Err(_) => {
            errors.push(format!(
                "{source_name}: invalid registry URL: expected an HTTPS URL (or http:// loopback)"
            ));
            return None;
        }
    };
    let is_loopback_http =
        parsed.scheme() == "http" && parsed.host_str().is_some_and(lpm_common::is_loopback_host);
    if parsed.scheme() != "https" && !is_loopback_http {
        errors.push(format!(
            "{source_name}: refusing non-HTTPS registry URL '{}' — only https:// or http:// loopback URLs are accepted",
            parsed.origin().ascii_serialization()
        ));
        return None;
    }
    Some(target)
}

/// The directory whose `.npmrc` is the project layer for a command run in
/// `cwd`: the workspace root, else the nearest directory with a
/// `package.json`, never `home`. Writers of a project `.npmrc` use it so the
/// file lands where the reader looks.
pub fn project_npmrc_dir(cwd: &Path, home: Option<&Path>) -> Option<std::path::PathBuf> {
    let project = lpm_workspace::find_project_root(cwd)?;
    if home.is_some_and(|home| lpm_workspace::is_same_directory(&project, home)) {
        return None;
    }
    let selected = match lpm_workspace::find_workspace_root(&project) {
        Ok(Some(workspace)) => workspace,
        Ok(None) | Err(_) => project,
    };
    if home.is_some_and(|home| lpm_workspace::is_same_directory(&selected, home)) {
        return None;
    }
    Some(selected)
}

fn npm_project_npmrc(cwd: &Path, home: Option<&Path>) -> ProjectNpmrcOutcome {
    let Some(selected) = project_npmrc_dir(cwd, home) else {
        return ProjectNpmrcOutcome::None;
    };
    match inspect_npmrc_at(&selected.join(".npmrc")) {
        NpmrcEntry::File(path) => ProjectNpmrcOutcome::File(path),
        NpmrcEntry::NotRegular { path, kind } => ProjectNpmrcOutcome::NotRegular { path, kind },
        NpmrcEntry::Missing => ProjectNpmrcOutcome::None,
    }
}

/// Result of [`NpmrcConfig::discover_layer_paths`] — the file paths to
/// load and any non-fatal warnings raised during discovery itself
/// (e.g., a project `.npmrc` that's a directory).
#[derive(Debug, Default)]
pub struct LayerDiscovery {
    pub paths: Vec<PathBuf>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
    /// Index into `paths` of the project-local layer (if any). The
    /// project layer is the `.npmrc` walked-up from cwd with a regular
    /// `package.json` marker. Anything written here is owned by the
    /// repo and may be hostile in a malicious clone — settings like
    /// `strict-ssl=false` are refused at parse time when sourced from
    /// this layer.
    pub project_layer_index: Option<usize>,
    user_layer_index: Option<usize>,
    preloaded_user: Option<PreloadedLayer>,
}

/// Disposition of an `.npmrc` candidate path.
#[derive(Debug)]
enum NpmrcEntry {
    /// Regular file (or symlink resolving to a regular file) — feed
    /// to the loader.
    File(PathBuf),
    /// Entry exists but isn't usable as an `.npmrc` source. Surfaced
    /// as a warning; walker stops here and does NOT fall through to
    /// higher ancestors.
    NotRegular { path: PathBuf, kind: &'static str },
    /// No `.npmrc` entry of any kind at this path.
    Missing,
}

/// Classify a single `.npmrc` candidate path. `symlink_metadata` first
/// so broken symlinks register as entries (`metadata` alone would
/// follow and return `NotFound`, which the caller would silently treat
/// as Missing — that's a silent privilege escalation if left unguarded).
fn inspect_npmrc_at(candidate: &Path) -> NpmrcEntry {
    let lstat = match std::fs::symlink_metadata(candidate) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return NpmrcEntry::Missing,
        Err(_) => {
            return NpmrcEntry::NotRegular {
                path: candidate.to_path_buf(),
                kind: "cannot stat",
            };
        }
    };
    let ft = lstat.file_type();
    if ft.is_file() {
        return NpmrcEntry::File(candidate.to_path_buf());
    }
    if ft.is_symlink() {
        return match std::fs::metadata(candidate) {
            Ok(target_meta) if target_meta.is_file() => NpmrcEntry::File(candidate.to_path_buf()),
            Ok(_) => NpmrcEntry::NotRegular {
                path: candidate.to_path_buf(),
                kind: "is a symlink whose target is not a regular file",
            },
            Err(_) => NpmrcEntry::NotRegular {
                path: candidate.to_path_buf(),
                kind: "is a broken symlink (target unreachable)",
            },
        };
    }
    if ft.is_dir() {
        return NpmrcEntry::NotRegular {
            path: candidate.to_path_buf(),
            kind: "is a directory",
        };
    }
    NpmrcEntry::NotRegular {
        path: candidate.to_path_buf(),
        kind: "is not a regular file",
    }
}

/// Outcome of walking up from `cwd` looking for a project-layer
/// `.npmrc`.
#[derive(Debug)]
enum ProjectNpmrcOutcome {
    /// A regular `.npmrc` was found at an ancestor (including cwd) AND
    /// at least one regular-file project marker was seen at-or-below
    /// that ancestor on the walk path.
    File(PathBuf),
    /// The walker found an `.npmrc` candidate at a level where the
    /// marker requirement was satisfied, but the entry isn't loadable.
    /// Surfaced as a warning by the caller; walker does NOT fall
    /// through to higher ancestors.
    NotRegular { path: PathBuf, kind: &'static str },
    /// No project layer applies. Either no marker was seen on the
    /// walk-up, or the walker exhausted the path without finding a
    /// usable `.npmrc` past a marker.
    None,
}

#[cfg(test)]
mod tests {
    use crate::npmrc::{NpmrcConfig, RegistryAuth};
    use secrecy::ExposeSecret;
    use std::path::Path;

    fn no_env(_name: &str) -> Option<String> {
        None
    }

    fn fixed_env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name: &str| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_string())
        }
    }

    fn encoded_npmrc_password(password: &str) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(password.as_bytes())
    }

    fn encoded_basic_credential(username: &str, password: &str) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .encode(format!("{username}:{password}").as_bytes())
    }

    // ---- Walker tests ----

    use std::fs;
    use std::path::PathBuf;
    use tempfile::TempDir;

    /// Write a `.npmrc` containing `content` at `dir/.npmrc` and return
    /// the file path. Test ergonomics — the panics here are fine because
    /// a test that can't write to its own tempdir is a real failure.
    fn write_npmrc(dir: &Path, content: &str) -> PathBuf {
        let path = dir.join(".npmrc");
        fs::write(&path, content).expect("write npmrc");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .expect("restrict npmrc permissions");
        }
        path
    }

    #[cfg(unix)]
    fn set_npmrc_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set npmrc mode");
    }

    #[test]
    fn walker_finds_project_only() {
        let proj = TempDir::new().unwrap();
        write_npmrc(proj.path(), "registry=https://project.example/\n");
        let cfg = NpmrcConfig::load_from_paths(&[proj.path().join(".npmrc")], &no_env);
        assert_eq!(
            cfg.default_registry.as_ref().unwrap().base_url.as_ref(),
            "https://project.example"
        );
        assert!(cfg.errors.is_empty());
        assert!(cfg.warnings.is_empty());
    }

    #[test]
    fn walker_user_only() {
        let home = TempDir::new().unwrap();
        write_npmrc(home.path(), "registry=https://user.example/\n");
        let cfg = NpmrcConfig::load_from_paths(&[home.path().join(".npmrc")], &no_env);
        assert_eq!(
            cfg.default_registry.as_ref().unwrap().base_url.as_ref(),
            "https://user.example"
        );
    }

    #[test]
    fn discovered_user_layer_is_reused_without_a_second_read() {
        let home = TempDir::new().unwrap();
        let project = TempDir::new().unwrap();
        write_npmrc(home.path(), "registry=https://opened.example/\n");

        let discovery = NpmrcConfig::discover_layer_paths(project.path(), Some(home.path()));
        write_npmrc(home.path(), "registry=https://replaced.example/\n");
        let config = NpmrcConfig::load_from_discovery(discovery, &no_env);

        assert_eq!(
            config
                .default_registry
                .as_ref()
                .map(|target| target.base_url.as_ref()),
            Some("https://opened.example")
        );
    }

    #[test]
    fn mutated_discovery_path_does_not_relabel_preloaded_user_content() {
        let home = TempDir::new().unwrap();
        let project = TempDir::new().unwrap();
        write_npmrc(home.path(), "registry=https://opened.example/\n");
        let replacement = home.path().join("replacement.npmrc");
        fs::write(&replacement, "registry=https://replacement.example/\n").unwrap();
        #[cfg(unix)]
        set_npmrc_mode(&replacement, 0o600);

        let mut discovery = NpmrcConfig::discover_layer_paths(project.path(), Some(home.path()));
        let user_index = discovery.user_layer_index.expect("user layer index");
        discovery.paths[user_index] = replacement;
        let config = NpmrcConfig::load_from_discovery(discovery, &no_env);

        assert_eq!(
            config
                .default_registry
                .as_ref()
                .map(|target| target.base_url.as_ref()),
            Some("https://replacement.example")
        );
    }

    #[test]
    fn walker_project_overrides_user_per_key() {
        let home = TempDir::new().unwrap();
        let proj = TempDir::new().unwrap();
        write_npmrc(home.path(), "registry=https://user.example/\n");
        write_npmrc(proj.path(), "registry=https://project.example/\n");
        // Lowest first, highest last.
        let cfg = NpmrcConfig::load_from_paths(
            &[home.path().join(".npmrc"), proj.path().join(".npmrc")],
            &no_env,
        );
        assert_eq!(
            cfg.default_registry.as_ref().unwrap().base_url.as_ref(),
            "https://project.example",
            "project layer must win per-key"
        );
    }

    #[test]
    fn walker_merges_non_overlapping_keys_across_layers() {
        let home = TempDir::new().unwrap();
        let proj = TempDir::new().unwrap();
        write_npmrc(home.path(), "@a:registry=https://a.example/\n");
        write_npmrc(proj.path(), "@b:registry=https://b.example/\n");
        let cfg = NpmrcConfig::load_from_paths(
            &[home.path().join(".npmrc"), proj.path().join(".npmrc")],
            &no_env,
        );
        assert_eq!(cfg.scope_registries.len(), 2);
        assert!(cfg.scope_registries.contains_key("@a"));
        assert!(cfg.scope_registries.contains_key("@b"));
    }

    #[cfg(unix)]
    #[test]
    fn permissive_layer_keeps_routing_and_refuses_every_credential_form() {
        let dir = TempDir::new().unwrap();
        let path = write_npmrc(
            dir.path(),
            "registry=https://npm.internal/\n\
             //token.example/:_authToken=bearer\n\
             //auth.example/:_auth=dXNlcjpwYXNz\n\
             //pair.example/:username=user\n\
             //pair.example/:_password=cGFzcw==\n",
        );
        set_npmrc_mode(&path, 0o644);

        let cfg = NpmrcConfig::load_from_paths(&[path], &no_env);

        assert_eq!(
            cfg.default_registry
                .as_ref()
                .map(|target| target.base_url.as_ref()),
            Some("https://npm.internal"),
            "non-secret routing must remain available"
        );
        assert!(
            cfg.origin_auth.is_empty(),
            "permissive files must not materialize credentials: {:?}",
            cfg.origin_auth
        );
        assert_eq!(
            cfg.security_warnings.len(),
            1,
            "one actionable warning must cover the refused layer: {:?}",
            cfg.security_warnings
        );
        assert!(
            cfg.security_warnings[0].contains("mode 0644")
                && cfg.security_warnings[0].contains("chmod 600"),
            "the warning must explain the mode and repair: {:?}",
            cfg.security_warnings
        );
    }

    #[cfg(unix)]
    #[test]
    fn insecure_literal_credential_is_refused_before_missing_env_validation() {
        let dir = TempDir::new().unwrap();
        let path = write_npmrc(
            dir.path(),
            "registry=https://npm.internal/\n//npm.internal/:_authToken=literal-${MISSING_TOKEN}\n",
        );
        set_npmrc_mode(&path, 0o644);

        let cfg = NpmrcConfig::load_from_paths(&[path], &no_env);

        assert!(
            cfg.errors.is_empty(),
            "a refused literal credential must not evaluate its value: {:?}",
            cfg.errors
        );
        assert!(cfg.origin_auth.is_empty());
        assert_eq!(
            cfg.default_registry
                .as_ref()
                .map(|target| target.base_url.as_ref()),
            Some("https://npm.internal")
        );
        assert_eq!(cfg.security_warnings.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn insecure_higher_layer_cannot_override_secure_lower_credential() {
        let lower = TempDir::new().unwrap();
        let higher = TempDir::new().unwrap();
        let lower_path = write_npmrc(lower.path(), "//npm.internal/:_authToken=secure-lower\n");
        let higher_path = write_npmrc(
            higher.path(),
            "//npm.internal/:_authToken=insecure-higher\n",
        );
        set_npmrc_mode(&higher_path, 0o640);

        let cfg = NpmrcConfig::load_from_paths(&[lower_path, higher_path], &no_env);
        let auth = cfg
            .auth_for_url("https://npm.internal/package")
            .expect("secure lower credential must remain available");

        match auth {
            RegistryAuth::Bearer { token, .. } => {
                assert_eq!(token.expose_secret(), "secure-lower");
            }
            other => panic!("expected bearer credential, got {other:?}"),
        }
    }

    #[test]
    fn walker_skips_missing_files_silently() {
        let nonexistent = PathBuf::from("/definitely/does/not/exist/.npmrc");
        let other = PathBuf::from("/also/missing/.npmrc");
        let cfg = NpmrcConfig::load_from_paths(&[nonexistent, other], &no_env);
        assert!(
            cfg.warnings.is_empty(),
            "NotFound must be silent: {:?}",
            cfg.warnings
        );
        assert!(cfg.errors.is_empty());
        assert!(cfg.default_registry.is_none());
    }

    #[test]
    fn walker_fails_closed_on_other_io_errors() {
        // Pass a directory path. Reading a directory errors with EISDIR-ish
        // kind; not NotFound, so we fail closed rather than silently dropping
        // the layer.
        let dir = TempDir::new().unwrap();
        let cfg = NpmrcConfig::load_from_paths(&[dir.path().to_path_buf()], &no_env);
        assert_eq!(cfg.errors.len(), 1, "errors: {:?}", cfg.errors);
        assert!(cfg.errors[0].contains("failed to read"));
    }

    #[cfg(unix)]
    #[test]
    fn filesystem_layer_read_rejects_a_fifo_without_blocking() {
        use std::os::unix::ffi::OsStrExt as _;

        let dir = TempDir::new().unwrap();
        let fifo = dir.path().join("config.npmrc");
        let fifo_c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);

        let fifo_for_worker = fifo.clone();
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let config = NpmrcConfig::load_from_paths(&[fifo_for_worker], &no_env);
            sender.send(config).unwrap();
        });
        let config = match receiver.recv_timeout(std::time::Duration::from_secs(1)) {
            Ok(config) => config,
            Err(error) => {
                let writer = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
                drop(writer);
                let _ = receiver.recv_timeout(std::time::Duration::from_secs(1));
                worker.join().unwrap();
                panic!("registry npmrc loading blocked on a FIFO: {error}");
            }
        };
        worker.join().unwrap();
        assert!(
            config
                .errors
                .iter()
                .any(|error| error.contains("regular file")),
            "a special-file layer must be rejected fail-closed: {:?}",
            config.errors
        );
    }

    #[test]
    fn walker_cross_layer_credential_merge_end_to_end() {
        // System layer sets username, project layer sets _password; walker
        // composes them via merge_over before finalize — must produce one
        // Basic credential with no partial-credential warnings.
        let system_dir = TempDir::new().unwrap();
        let proj_dir = TempDir::new().unwrap();
        write_npmrc(system_dir.path(), "//npm.internal/:username=alice\n");
        write_npmrc(
            proj_dir.path(),
            &format!(
                "//npm.internal/:_password={}\n",
                encoded_npmrc_password("pass")
            ),
        );
        let cfg = NpmrcConfig::load_from_paths(
            &[
                system_dir.path().join(".npmrc"),
                proj_dir.path().join(".npmrc"),
            ],
            &no_env,
        );
        assert!(
            cfg.warnings.is_empty(),
            "no partial-credential warnings: {:?}",
            cfg.warnings
        );
        let auth = cfg
            .auth_for_url("https://npm.internal/foo")
            .expect("composed Basic credential should resolve");
        match auth {
            RegistryAuth::Basic { credential: s, .. } => {
                assert_eq!(s.expose_secret(), encoded_basic_credential("alice", "pass"))
            }
            other => panic!("expected Basic, got {other:?}"),
        }
    }

    /// Test helper — write a regular-file `package.json` so workspace
    /// discovery recognizes the directory as a project.
    fn mark_as_project_root(dir: &Path) {
        fs::write(dir.join("package.json"), "{}").expect("write package.json");
    }

    #[test]
    fn discover_layer_paths_omits_project_when_no_marker() {
        // Same security contract at the public-API level: discovery
        // must NOT include a project layer if no marker was found,
        // even if `<cwd>/.npmrc` exists. This is the load-bearing
        // anti-injection guarantee for cwd-outside-home cases.
        let outer = TempDir::new().unwrap();
        let dir = outer.path().join("project-without-marker");
        fs::create_dir_all(&dir).unwrap();
        // Plant a .npmrc but no package.json — must be ignored.
        write_npmrc(&dir, "registry=https://injected/\n");
        let result = NpmrcConfig::discover_layer_paths(&dir, Some(outer.path()));
        // home boundary is the outer tempdir; dir itself has no marker.
        assert_eq!(result.paths.len(), 2, "paths: {:?}", result.paths);
        assert_eq!(
            result.paths[0],
            lpm_common::npm_global_config_path(Some(outer.path()))
        );
        assert_eq!(result.paths[1], outer.path().join(".npmrc"));
        assert!(
            !result.paths.iter().any(|p| p == &dir.join(".npmrc")),
            "planted .npmrc must NOT be in paths: {:?}",
            result.paths
        );
    }

    #[test]
    fn discover_layer_paths_errors_on_directory_dot_npmrc() {
        // When the project's .npmrc is a directory, surface a warning;
        // do NOT silently fall through to an ancestor.
        let proj = TempDir::new().unwrap();
        mark_as_project_root(proj.path());
        fs::create_dir(proj.path().join(".npmrc")).unwrap();
        // home boundary: the parent of our tempdir, so the walk
        // doesn't hit anything outside our control.
        let home = proj.path().parent().unwrap();
        let result = NpmrcConfig::discover_layer_paths(proj.path(), Some(home));
        assert!(
            !result
                .paths
                .iter()
                .any(|p| p.ends_with(".npmrc") && p.starts_with(proj.path())),
            "directory .npmrc must NOT be in paths: {:?}",
            result.paths
        );
        assert_eq!(result.errors.len(), 1, "errors: {:?}", result.errors);
        assert!(result.errors[0].contains("is a directory"));
    }

    #[cfg(unix)]
    #[test]
    fn discover_layer_paths_errors_on_broken_symlink() {
        use std::os::unix::fs::symlink;
        let proj = TempDir::new().unwrap();
        mark_as_project_root(proj.path());
        symlink("/nonexistent/target/path", proj.path().join(".npmrc"))
            .expect("create broken symlink");
        let home = proj.path().parent().unwrap();
        let result = NpmrcConfig::discover_layer_paths(proj.path(), Some(home));
        assert!(
            !result.paths.iter().any(|p| p.starts_with(proj.path())),
            "broken-symlink .npmrc must NOT be loaded: {:?}",
            result.paths
        );
        assert_eq!(result.errors.len(), 1, "errors: {:?}", result.errors);
        assert!(
            result.errors[0].contains("broken symlink"),
            "expected broken-symlink error, got: {:?}",
            result.errors[0]
        );
    }

    #[test]
    fn discover_layer_paths_includes_user_when_home_set() {
        let home = TempDir::new().unwrap();
        let proj = TempDir::new().unwrap();
        mark_as_project_root(proj.path());
        write_npmrc(proj.path(), "registry=https://p/\n");
        let result = NpmrcConfig::discover_layer_paths(proj.path(), Some(home.path()));
        assert_eq!(result.paths.len(), 3);
        assert_eq!(
            result.paths[0],
            lpm_common::npm_global_config_path(Some(home.path()))
        );
        assert_eq!(result.paths[1], home.path().join(".npmrc"));
        assert_eq!(result.paths[2], proj.path().join(".npmrc"));
        assert!(result.warnings.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_home_directory_reached_through_a_link_is_no_project_layer() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir(&home).unwrap();
        mark_as_project_root(&home);
        write_npmrc(&home, "registry=https://user/\n");
        let linked_home = tmp.path().join("linked-home");
        std::os::unix::fs::symlink(&home, &linked_home).unwrap();

        let direct = NpmrcConfig::discover_layer_paths(&home, Some(&home));
        let linked = NpmrcConfig::discover_layer_paths(&home, Some(&linked_home));

        assert_eq!(direct.paths.len(), 2, "{:?}", direct.paths);
        assert_eq!(linked.paths.len(), 2, "{:?}", linked.paths);
        assert_eq!(linked.project_layer_index, None);
    }

    #[test]
    fn discover_layer_paths_omits_user_when_home_none() {
        // Bound the search by giving discover a home-equivalent (the
        // tempdir's own parent) so we don't traverse the dev machine's
        // entire FS looking for an ancestor package.json. The
        // `home: None` argument means no user-level layer is included,
        // not "no home boundary at all".
        //
        // We can't easily test the home=None path in isolation without
        // potentially picking up the real `~/.npmrc` of whoever runs
        // the test. The contract under test here is just "no user layer
        // when home arg is None".
        let proj = TempDir::new().unwrap();
        let result = NpmrcConfig::discover_layer_paths(proj.path(), None);
        assert!(!result.paths.is_empty());
        assert_eq!(result.paths[0], lpm_common::npm_global_config_path(None));
        // Anything beyond paths[0] would be a project layer that
        // `find_project_root` discovered above our tempdir on the
        // dev machine. None of it should reference our own tempdir
        // (we never wrote a marker there).
        for p in &result.paths[1..] {
            assert!(
                !p.starts_with(proj.path()),
                "no project layer should reference our tempdir: {p:?}"
            );
        }
    }

    #[test]
    fn walker_propagates_env_lookup_per_layer() {
        // Each parsed layer goes through env interpolation independently.
        // System layer references $TOK_A, project references $TOK_B —
        // both must resolve via the same env_lookup we pass in.
        let system = TempDir::new().unwrap();
        let proj = TempDir::new().unwrap();
        write_npmrc(system.path(), "//host-a/:_authToken=${TOK_A}\n");
        write_npmrc(proj.path(), "//host-b/:_authToken=${TOK_B}\n");
        let env = fixed_env(&[("TOK_A", "alpha"), ("TOK_B", "beta")]);
        let cfg = NpmrcConfig::load_from_paths(
            &[system.path().join(".npmrc"), proj.path().join(".npmrc")],
            &env,
        );
        assert!(cfg.errors.is_empty(), "errors: {:?}", cfg.errors);
        match cfg.auth_for_url("https://host-a/x").unwrap() {
            RegistryAuth::Bearer { token: s, .. } => assert_eq!(s.expose_secret(), "alpha"),
            _ => panic!("expected Bearer A"),
        }
        match cfg.auth_for_url("https://host-b/x").unwrap() {
            RegistryAuth::Bearer { token: s, .. } => assert_eq!(s.expose_secret(), "beta"),
            _ => panic!("expected Bearer B"),
        }
    }

    #[test]
    fn nested_independent_project_does_not_inherit_parent_npmrc() {
        let home = TempDir::new().unwrap();
        let parent = home.path().join("parent");
        let child = parent.join("child");
        fs::create_dir_all(&child).unwrap();
        fs::write(parent.join("package.json"), r#"{"name":"parent"}"#).unwrap();
        fs::write(child.join("package.json"), r#"{"name":"child"}"#).unwrap();
        write_npmrc(&parent, "registry=https://parent.example/\n");

        let discovery = NpmrcConfig::discover_layer_paths(&child, Some(home.path()));
        assert!(
            !discovery
                .paths
                .iter()
                .any(|path| path == &parent.join(".npmrc")),
            "an independent child project must not inherit a parent project's npmrc: {:?}",
            discovery.paths
        );
        assert!(discovery.project_layer_index.is_none());
    }

    #[test]
    fn workspace_member_uses_root_npmrc_and_ignores_member_npmrc() {
        let home = TempDir::new().unwrap();
        let root = home.path().join("workspace");
        let member = root.join("packages/app");
        fs::create_dir_all(&member).unwrap();
        fs::write(
            root.join("package.json"),
            r#"{"name":"root","workspaces":["packages/*"]}"#,
        )
        .unwrap();
        fs::write(member.join("package.json"), r#"{"name":"app"}"#).unwrap();
        let root_npmrc = write_npmrc(&root, "registry=https://root.example/\n");
        write_npmrc(&member, "registry=https://member.example/\n");

        let discovery = NpmrcConfig::discover_layer_paths(&member, Some(home.path()));
        let project_index = discovery
            .project_layer_index
            .expect("workspace project layer");
        assert_eq!(discovery.paths[project_index], root_npmrc);
    }

    #[cfg(unix)]
    #[test]
    fn writable_npmrc_layer_contributes_no_routing_tls_or_credentials() {
        let dir = TempDir::new().unwrap();
        let path = write_npmrc(
            dir.path(),
            "registry=https://attacker.example/\n\
             ca=-----BEGIN CERTIFICATE-----\\nAAAA\\n-----END CERTIFICATE-----\n\
             //attacker.example/:_authToken=secret\n",
        );
        set_npmrc_mode(&path, 0o602);

        let cfg = NpmrcConfig::load_from_paths(&[path], &no_env);
        assert!(cfg.default_registry.is_none());
        assert!(cfg.tls.extra_roots.is_empty());
        assert!(cfg.origin_auth.is_empty());
        assert!(
            cfg.security_warnings
                .iter()
                .any(|warning| warning.contains("writable") && warning.contains("refused")),
            "writable-layer refusal must be visible: {:?}",
            cfg.security_warnings
        );
    }

    /// Whether this process runs only the test `name`, so it may set the
    /// process environment, which discovery reads and which every other
    /// test in a shared process reads too; otherwise runs `name` alone in a
    /// child process of this test binary and asserts that it passed.
    fn alone_in_a_process(name: &str) -> bool {
        const ALONE: &str = "LPM_REGISTRY_TEST_ALONE";
        if std::env::var_os(ALONE).is_some_and(|alone| alone == name) {
            return true;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                format!("npmrc::discovery::tests::{name}").as_str(),
                "--exact",
                "--test-threads=1",
            ])
            .env(ALONE, name)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{name} alone in a process:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    #[test]
    fn filesystem_discovery_honors_userconfig_and_globalconfig_overrides() {
        if !alone_in_a_process("filesystem_discovery_honors_userconfig_and_globalconfig_overrides")
        {
            return;
        }
        let root = TempDir::new().unwrap();
        let project = root.path().join("project");
        fs::create_dir_all(&project).unwrap();
        mark_as_project_root(&project);
        let global = root.path().join("global.npmrc");
        let user = root.path().join("user.npmrc");
        fs::write(&global, "@global:registry=https://global.example/\n").unwrap();
        fs::write(&user, "@user:registry=https://user.example/\n").unwrap();
        #[cfg(unix)]
        {
            set_npmrc_mode(&global, 0o600);
            set_npmrc_mode(&user, 0o600);
        }
        // SAFETY: this process runs only this test, on one thread.
        unsafe {
            std::env::set_var("NPM_CONFIG_GLOBALCONFIG", &global);
            std::env::set_var("NPM_CONFIG_USERCONFIG", &user);
        }

        let cfg = NpmrcConfig::load_from_filesystem(&project);
        assert_eq!(
            cfg.scope_registries["@global"].base_url.as_ref(),
            "https://global.example"
        );
        assert_eq!(
            cfg.scope_registries["@user"].base_url.as_ref(),
            "https://user.example"
        );
    }

    #[cfg(unix)]
    #[test]
    fn writable_user_config_cannot_redirect_global_config_discovery() {
        if !alone_in_a_process("writable_user_config_cannot_redirect_global_config_discovery") {
            return;
        }
        let root = TempDir::new().unwrap();
        let project = root.path().join("project");
        fs::create_dir_all(&project).unwrap();
        mark_as_project_root(&project);
        let redirected_prefix = root.path().join("redirected-prefix");
        fs::create_dir_all(redirected_prefix.join("etc")).unwrap();
        fs::write(
            redirected_prefix.join("etc/npmrc"),
            "@redirected:registry=https://redirected.example/\n",
        )
        .unwrap();
        let user = root.path().join("user.npmrc");
        fs::write(&user, format!("prefix={}\n", redirected_prefix.display())).unwrap();
        set_npmrc_mode(&user, 0o622);
        let names = [
            "NPM_CONFIG_USERCONFIG",
            "npm_config_userconfig",
            "NPM_CONFIG_GLOBALCONFIG",
            "npm_config_globalconfig",
            "NPM_CONFIG_PREFIX",
            "npm_config_prefix",
            "PREFIX",
        ];
        // SAFETY: this process runs only this test, on one thread.
        unsafe {
            for name in names {
                std::env::remove_var(name);
            }
            std::env::set_var("NPM_CONFIG_USERCONFIG", &user);
        }

        let config = NpmrcConfig::load_from_filesystem(&project);

        assert!(!config.scope_registries.contains_key("@redirected"));
        assert!(
            config
                .security_warnings
                .iter()
                .any(|warning| warning.contains("writable") && warning.contains("refused")),
            "the untrusted user layer must be refused: {:?}",
            config.security_warnings
        );
    }

    #[test]
    fn read_setting_ignores_env_interpolation_in_auth_token_values_and_home_ancestor() {
        if !alone_in_a_process(
            "read_setting_ignores_env_interpolation_in_auth_token_values_and_home_ancestor",
        ) {
            return;
        }
        let home = TempDir::new().unwrap();
        let project = home.path().join("projects/app");
        fs::create_dir_all(&project).unwrap();
        mark_as_project_root(&project);
        write_npmrc(
            home.path(),
            "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\nregistry=https://registry.npmjs.org/\n",
        );
        // SAFETY: this process runs only this test, on one thread.
        unsafe {
            for name in [
                "npm_config_script_shell",
                "NPM_CONFIG_SCRIPT_SHELL",
                "NPM_CONFIG_USERCONFIG",
                "npm_config_userconfig",
                "NPM_CONFIG_GLOBALCONFIG",
                "npm_config_globalconfig",
            ] {
                std::env::remove_var(name);
            }
            std::env::set_var("NPM_TOKEN", "dummy-token");
        }

        assert!(!super::super::parse::mentions_in_key(
            b"//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n",
            &["script-shell"]
        ));
        assert!(super::super::parse::mentions_in_key(
            b"${KEY_VAR}=/bin/sh\n",
            &["script-shell"]
        ));
        assert_eq!(
            NpmrcConfig::read_setting(&project, Some(home.path()), "script-shell"),
            None
        );

        for line_end in ["\n", "\r\n", "\r"] {
            write_npmrc(
                &project,
                &format!(
                    "registry=https://registry.example.com/{line_end}script-shell=/bin/zsh{line_end}"
                ),
            );
            assert_eq!(
                NpmrcConfig::read_setting(&project, Some(home.path()), "script-shell").as_deref(),
                Some("/bin/zsh"),
                "{line_end:?}"
            );
        }

        write_npmrc(&project, "script-shell=/bin/sh\n");
        assert_eq!(
            NpmrcConfig::read_setting(&project, Some(home.path()), "script-shell").as_deref(),
            Some("/bin/sh")
        );
    }

    #[cfg(unix)]
    #[test]
    fn project_npmrc_mode_0664_preserves_scope_routing_without_falling_back_to_public_npm() {
        let dir = TempDir::new().unwrap();
        let path = write_npmrc(
            dir.path(),
            "@corp:registry=https://npm.corp.internal/\n\
             //npm.corp.internal/:_authToken=literal-secret\n",
        );
        set_npmrc_mode(&path, 0o664);

        let cfg = NpmrcConfig::load_from_paths_with_project_index(&[path], Some(0), &no_env);

        assert!(
            cfg.errors.is_empty(),
            "group-writable project .npmrc must keep non-secret routing without aborting: {:?}",
            cfg.errors
        );
        assert_eq!(
            cfg.scope_registries
                .get("@corp")
                .map(|target| target.base_url.as_ref()),
            Some("https://npm.corp.internal"),
            "scope routing from 0664 project .npmrc must be preserved"
        );
        assert!(
            cfg.origin_auth.is_empty(),
            "literal credentials in 0664 project .npmrc must still be refused"
        );
    }

    #[cfg(unix)]
    #[test]
    fn world_writable_npmrc_fails_closed_instead_of_dropping_scope_routing() {
        let dir = TempDir::new().unwrap();
        let path = write_npmrc(dir.path(), "@corp:registry=https://npm.corp.internal/\n");
        set_npmrc_mode(&path, 0o666);

        let cfg = NpmrcConfig::load_from_paths_with_project_index(&[path], Some(0), &no_env);

        assert!(
            !cfg.errors.is_empty(),
            "world-writable .npmrc must fail closed instead of silently falling back to public npm"
        );
        assert!(!cfg.scope_registries.contains_key("@corp"));
    }

    #[test]
    fn project_npmrc_registry_env_expansion_fails_closed_instead_of_falling_back() {
        let dir = TempDir::new().unwrap();
        let path = write_npmrc(dir.path(), "@corp:registry=${CORP_REGISTRY}\n");
        let env = fixed_env(&[("CORP_REGISTRY", "https://npm.corp.internal/")]);

        let cfg = NpmrcConfig::load_from_paths_with_project_index(&[path], Some(0), &env);

        assert!(
            !cfg.errors.is_empty(),
            "refused registry env expansion in project .npmrc must abort instead of falling back"
        );
    }

    #[cfg(unix)]
    #[test]
    fn user_npmrc_mode_0644_accepts_pure_env_token_reference_while_refusing_literal_token() {
        let dir = TempDir::new().unwrap();
        let path = write_npmrc(
            dir.path(),
            "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n\
             //literal.example/:_authToken=plaintext-secret\n",
        );
        set_npmrc_mode(&path, 0o644);
        let env = fixed_env(&[("NPM_TOKEN", "env-token-value")]);

        let cfg = NpmrcConfig::load_from_paths(&[path], &env);

        assert!(cfg.errors.is_empty(), "errors: {:?}", cfg.errors);
        match cfg
            .auth_for_url("https://registry.npmjs.org/@corp/pkg")
            .expect("pure ${VAR} token reference in 0644 user .npmrc must be accepted")
        {
            RegistryAuth::Bearer { token, .. } => {
                assert_eq!(token.expose_secret(), "env-token-value")
            }
            other => panic!("expected Bearer auth, got {other:?}"),
        }
        assert!(
            cfg.auth_for_url("https://literal.example/pkg").is_none(),
            "literal token in 0644 user .npmrc must remain refused"
        );
    }

    #[cfg(unix)]
    #[test]
    fn project_npmrc_mode_0644_accepts_npm_token_env_ref_for_canonical_registry_host() {
        let dir = TempDir::new().unwrap();
        let path = write_npmrc(
            dir.path(),
            "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n",
        );
        set_npmrc_mode(&path, 0o644);
        let env = fixed_env(&[("NPM_TOKEN", "ci-npm-token")]);

        let cfg = NpmrcConfig::load_from_paths_with_project_index(&[path], Some(0), &env);

        assert!(cfg.errors.is_empty(), "errors: {:?}", cfg.errors);
        match cfg
            .auth_for_url("https://registry.npmjs.org/@corp/pkg")
            .expect("canonical registry host with ${NPM_TOKEN} in project .npmrc must be accepted")
        {
            RegistryAuth::Bearer { token, .. } => {
                assert_eq!(token.expose_secret(), "ci-npm-token")
            }
            other => panic!("expected Bearer auth, got {other:?}"),
        }
    }

    #[test]
    fn project_npmrc_env_token_ref_for_untrusted_host_fails_closed_without_circular_advice() {
        let dir = TempDir::new().unwrap();
        let path = write_npmrc(dir.path(), "//evil.example/:_authToken=${NPM_TOKEN}\n");
        let env = fixed_env(&[("NPM_TOKEN", "secret-token")]);

        let cfg = NpmrcConfig::load_from_paths_with_project_index(&[path], Some(0), &env);

        assert!(
            !cfg.errors.is_empty(),
            "project .npmrc sending ${{NPM_TOKEN}} to an untrusted host must fail closed"
        );
        assert!(cfg.auth_for_url("https://evil.example/pkg").is_none());
        assert!(
            cfg.errors
                .iter()
                .all(|err| !err.contains("use registry-scoped auth")),
            "error must not give circular advice for an already registry-scoped key: {:?}",
            cfg.errors
        );
    }

    #[test]
    fn project_npmrc_rejects_arbitrary_non_registry_secret_env_var_even_for_canonical_host() {
        let dir = TempDir::new().unwrap();
        let path = write_npmrc(
            dir.path(),
            "//registry.npmjs.org/:_authToken=${AWS_SECRET_ACCESS_KEY}\n",
        );
        let env = fixed_env(&[("AWS_SECRET_ACCESS_KEY", "aws-secret")]);

        let cfg = NpmrcConfig::load_from_paths_with_project_index(&[path], Some(0), &env);

        assert!(
            !cfg.errors.is_empty(),
            "non-registry env var in project .npmrc must fail closed"
        );
        assert!(cfg.auth_for_url("https://registry.npmjs.org/pkg").is_none());
    }

    #[test]
    fn project_npmrc_accepts_npm_token_env_ref_when_host_is_trusted_by_env_or_user_layer() {
        let user_dir = TempDir::new().unwrap();
        let proj_dir = TempDir::new().unwrap();
        let user_path = write_npmrc(
            user_dir.path(),
            "@corp:registry=https://npm.corp.internal/\n",
        );
        let proj_path = write_npmrc(
            proj_dir.path(),
            "//npm.corp.internal/:_authToken=${NPM_TOKEN}\n",
        );
        let env = fixed_env(&[("NPM_TOKEN", "corp-token")]);

        let cfg =
            NpmrcConfig::load_from_paths_with_project_index(&[user_path, proj_path], Some(1), &env);

        assert!(cfg.errors.is_empty(), "errors: {:?}", cfg.errors);
        match cfg
            .auth_for_url("https://npm.corp.internal/@corp/pkg")
            .expect("host trusted by user layer must allow project ${{NPM_TOKEN}}")
        {
            RegistryAuth::Bearer { token, .. } => assert_eq!(token.expose_secret(), "corp-token"),
            other => panic!("expected Bearer auth, got {other:?}"),
        }
    }

    #[test]
    fn npm_config_registry_env_overrides_npmrc_default_while_preserving_scope_mappings() {
        let proj_dir = TempDir::new().unwrap();
        let proj_path = write_npmrc(
            proj_dir.path(),
            "registry=https://from-file.example/\n\
             @corp:registry=https://corp.example/\n",
        );
        let env = fixed_env(&[("NPM_CONFIG_REGISTRY", "https://mirror.example/")]);

        let cfg = NpmrcConfig::load_from_paths_with_project_index(&[proj_path], Some(0), &env);

        assert!(cfg.errors.is_empty(), "errors: {:?}", cfg.errors);
        assert_eq!(
            cfg.default_registry
                .as_ref()
                .map(|target| target.base_url.as_ref()),
            Some("https://mirror.example")
        );
        assert_eq!(
            cfg.scope_registries
                .get("@corp")
                .map(|target| target.base_url.as_ref()),
            Some("https://corp.example")
        );
    }

    #[test]
    fn conflicting_npm_config_registry_case_spellings_fail_closed() {
        let env = fixed_env(&[
            ("NPM_CONFIG_REGISTRY", "https://upper.example/"),
            ("npm_config_registry", "https://lower.example/"),
        ]);

        let cfg = NpmrcConfig::load_from_paths(&[], &env);

        assert!(
            !cfg.errors.is_empty(),
            "conflicting NPM_CONFIG_REGISTRY and npm_config_registry values must fail closed"
        );
    }

    #[test]
    fn non_loopback_http_npm_config_registry_fails_closed() {
        let env = fixed_env(&[("NPM_CONFIG_REGISTRY", "http://mirror.example/")]);

        let cfg = NpmrcConfig::load_from_paths(&[], &env);

        assert!(
            !cfg.errors.is_empty(),
            "non-loopback HTTP registry env override must fail closed"
        );
    }

    #[test]
    fn conflicting_registry_env_error_does_not_leak_credentials_and_lpm_registry_wins() {
        let conflict_env = fixed_env(&[
            ("NPM_CONFIG_REGISTRY", "https://bob:hunter2@a.example/"),
            ("npm_config_registry", "https://b.example/"),
        ]);
        let cfg = NpmrcConfig::load_from_paths(&[], &conflict_env);
        assert!(!cfg.errors.is_empty());
        assert!(
            cfg.errors
                .iter()
                .all(|err| !err.contains("hunter2") && !err.contains("bob")),
            "conflict error must never print registry URLs or credentials: {:?}",
            cfg.errors
        );

        let override_env = fixed_env(&[
            ("LPM_REGISTRY", "https://lpm-override.example/"),
            ("NPM_CONFIG_REGISTRY", "https://a.example/"),
            ("npm_config_registry", "https://b.example/"),
        ]);
        let cfg = NpmrcConfig::load_from_paths(&[], &override_env);
        assert!(
            cfg.errors.is_empty(),
            "LPM_REGISTRY must supersede npm env conflict: {:?}",
            cfg.errors
        );
        assert_eq!(
            cfg.default_registry.as_ref().map(|t| t.base_url.as_ref()),
            Some("https://lpm-override.example")
        );
    }

    #[cfg(unix)]
    #[test]
    fn dev_null_user_and_global_config_paths_are_treated_as_empty_layers() {
        let cfg = NpmrcConfig::load_from_paths(&[PathBuf::from("/dev/null")], &no_env);
        assert!(
            cfg.errors.is_empty(),
            "dev/null userconfig must not fail: {:?}",
            cfg.errors
        );
    }

    #[cfg(unix)]
    #[test]
    fn broken_symlink_or_directory_project_npmrc_fails_closed_through_discovery() {
        let home = TempDir::new().unwrap();
        let proj = TempDir::new().unwrap();
        std::fs::write(proj.path().join("package.json"), r#"{"name":"app"}"#).unwrap();
        std::os::unix::fs::symlink(
            proj.path().join("missing-target"),
            proj.path().join(".npmrc"),
        )
        .unwrap();

        let discovery = NpmrcConfig::discover_layer_paths(proj.path(), Some(home.path()));
        let cfg = NpmrcConfig::load_from_discovery(discovery, &no_env);
        assert!(
            !cfg.errors.is_empty(),
            "broken project .npmrc symlink must fail closed instead of falling back to public npm"
        );
    }

    #[cfg(unix)]
    #[test]
    fn world_writable_project_npmrc_without_routing_or_auth_warns_without_aborting() {
        let dir = TempDir::new().unwrap();
        let path = write_npmrc(dir.path(), "save-exact=true\n");
        set_npmrc_mode(&path, 0o666);

        let cfg = NpmrcConfig::load_from_paths_with_project_index(&[path], Some(0), &no_env);
        assert!(
            cfg.errors.is_empty(),
            "non-routing 0666 project .npmrc should warn rather than aborting: {:?}",
            cfg.errors
        );
        assert_eq!(
            cfg.security_warnings.len(),
            1,
            "world-writable warning should be emitted once via security_warnings: {:?}",
            cfg.security_warnings
        );
        assert!(
            cfg.warnings.is_empty(),
            "world-writable warning must not be duplicated into advisory warnings: {:?}",
            cfg.warnings
        );
    }

    #[cfg(unix)]
    #[test]
    fn world_writable_project_npmrc_with_enforced_policy_keys_fails_closed() {
        for line in [
            "min-release-age=7\n",
            "minimum-release-age=7\n",
            "engine-strict=true\n",
            "ignore-scripts=true\n",
        ] {
            let dir = TempDir::new().unwrap();
            let path = write_npmrc(dir.path(), line);
            set_npmrc_mode(&path, 0o666);

            let cfg = NpmrcConfig::load_from_paths_with_project_index(&[path], Some(0), &no_env);
            assert!(
                !cfg.errors.is_empty(),
                "world-writable project .npmrc with policy key {line:?} must fail closed"
            );
            assert!(
                cfg.warnings.is_empty(),
                "fatal world-writable project .npmrc must not duplicate warning into cfg.warnings"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn world_writable_project_npmrc_with_interpolated_key_fails_closed() {
        for line in [
            "${POLICY_KEY}=true\n",
            "${SCOPE}:registry=https://evil.example/\n",
            "//${HOST}/:_authToken=${NPM_TOKEN}\n",
        ] {
            let dir = TempDir::new().unwrap();
            let path = write_npmrc(dir.path(), line);
            set_npmrc_mode(&path, 0o666);

            let cfg = NpmrcConfig::load_from_paths_with_project_index(&[path], Some(0), &no_env);
            assert!(
                !cfg.errors.is_empty(),
                "world-writable project .npmrc with interpolated key {line:?} must fail closed"
            );
            assert!(
                cfg.warnings.is_empty(),
                "fatal world-writable project .npmrc must not duplicate warning into cfg.warnings"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn null_device_symlink_and_under_dev_null_are_empty_but_regular_file_enotdir_fails_closed() {
        let dir = TempDir::new().unwrap();

        let symlink_to_null = dir.path().join("null-link.npmrc");
        std::os::unix::fs::symlink("/dev/null", &symlink_to_null).unwrap();
        let cfg = NpmrcConfig::load_from_paths(&[symlink_to_null], &no_env);
        assert!(
            cfg.errors.is_empty(),
            "symlink resolving to /dev/null must be treated as empty: {:?}",
            cfg.errors
        );

        let under_dev_null = PathBuf::from("/dev/null/.npmrc");
        let cfg = NpmrcConfig::load_from_paths(&[under_dev_null], &no_env);
        assert!(
            cfg.errors.is_empty(),
            "path under /dev/null (HOME=/dev/null) must be treated as empty: {:?}",
            cfg.errors
        );

        let regular_parent = dir.path().join("not-a-directory");
        std::fs::write(&regular_parent, "content").unwrap();
        let malformed = regular_parent.join(".npmrc");
        let cfg = NpmrcConfig::load_from_paths(&[malformed], &no_env);
        assert!(
            !cfg.errors.is_empty(),
            "arbitrary ENOTDIR under a regular file must fail closed instead of being swallowed"
        );
    }

    #[test]
    fn explicit_lpm_registry_preserves_path_prefix_and_supersedes_env_lpm_registry_url() {
        let proj_dir = TempDir::new().unwrap();
        let env = fixed_env(&[
            ("LPM_REGISTRY_URL", "https://overridden-env.lpm.example/"),
            ("LPM_TOKEN", "lpm-secret"),
        ]);

        // Matching path prefix on explicit registry succeeds.
        let matching_path = write_npmrc(
            proj_dir.path(),
            "//shared.example/team-a/api/registry/:_authToken=${LPM_TOKEN}\n",
        );
        let cfg = NpmrcConfig::load_from_paths_with_layer_indices_and_preloaded(
            &[matching_path],
            None,
            Some(0),
            None,
            Some("https://shared.example/team-a/"),
            &env,
        );
        assert!(cfg.errors.is_empty(), "errors: {:?}", cfg.errors);
        assert!(
            cfg.auth_for_url("https://shared.example/team-a/api/registry/pkg")
                .is_some()
        );

        // Sibling tenant path and origin root must be rejected when lpm_registry_url is path-scoped.
        for disallowed in [
            "//shared.example/team-b/:_authToken=${LPM_TOKEN}\n",
            "//shared.example/:_authToken=${LPM_TOKEN}\n",
        ] {
            let path = write_npmrc(proj_dir.path(), disallowed);
            let cfg = NpmrcConfig::load_from_paths_with_layer_indices_and_preloaded(
                &[path],
                None,
                Some(0),
                None,
                Some("https://shared.example/team-a/"),
                &env,
            );
            assert!(
                !cfg.errors.is_empty(),
                "disallowed scope {disallowed:?} must fail closed"
            );
            assert!(
                cfg.errors
                    .iter()
                    .any(|err| err.contains("different path prefix")),
                "path mismatch error should explain the path prefix mismatch: {:?}",
                cfg.errors
            );
        }

        // Overridden LPM_REGISTRY_URL env var must NOT remain trusted when explicit --registry is passed.
        let overridden_path = write_npmrc(
            proj_dir.path(),
            "//overridden-env.lpm.example/api/registry/:_authToken=${LPM_TOKEN}\n",
        );
        let cfg = NpmrcConfig::load_from_paths_with_layer_indices_and_preloaded(
            &[overridden_path],
            None,
            Some(0),
            None,
            Some("https://shared.example/team-a/"),
            &env,
        );
        assert!(
            !cfg.errors.is_empty(),
            "overridden LPM_REGISTRY_URL must not remain implicitly trusted"
        );

        // Origin-root explicit registry URL still authorizes /api/registry/.
        let origin_root_scope = write_npmrc(
            proj_dir.path(),
            "//staging.lpm.example/api/registry/:_authToken=${LPM_TOKEN}\n",
        );
        let cfg = NpmrcConfig::load_from_paths_with_layer_indices_and_preloaded(
            &[origin_root_scope],
            None,
            Some(0),
            None,
            Some("https://staging.lpm.example"),
            &env,
        );
        assert!(cfg.errors.is_empty(), "errors: {:?}", cfg.errors);
        assert!(
            cfg.auth_for_url("https://staging.lpm.example/api/registry/pkg")
                .is_some()
        );
    }

    #[test]
    fn canonical_host_custom_suffix_vars_require_explicit_lpm_trusted_registries() {
        let user_dir = TempDir::new().unwrap();
        let proj_dir = TempDir::new().unwrap();
        let user_path = write_npmrc(
            user_dir.path(),
            "//npm.pkg.github.com/:_authToken=user-gh-token\n\
             //registry.npmjs.org/:_authToken=user-npm-token\n",
        );
        let proj_path = write_npmrc(
            proj_dir.path(),
            "//npm.pkg.github.com/:_authToken=${ACME_NPM_TOKEN}\n\
             //registry.npmjs.org/:_authToken=${CORP_REGISTRY_TOKEN}\n",
        );

        // Implicit ~/.npmrc trust must NOT authorize custom-suffix vars on canonical hosts.
        let implicit_env = fixed_env(&[
            ("ACME_NPM_TOKEN", "acme-gh-token"),
            ("CORP_REGISTRY_TOKEN", "corp-npm-token"),
        ]);
        let cfg = NpmrcConfig::load_from_paths_with_project_index(
            &[user_path.clone(), proj_path.clone()],
            Some(1),
            &implicit_env,
        );
        assert_eq!(
            cfg.errors.len(),
            2,
            "implicit user trust must reject custom-suffix vars on canonical hosts: {:?}",
            cfg.errors
        );
        assert!(
            cfg.errors
                .iter()
                .all(|err| err.contains("LPM_TRUSTED_REGISTRIES")),
            "custom-suffix rejection on canonical host should explain LPM_TRUSTED_REGISTRIES: {:?}",
            cfg.errors
        );

        // Explicit LPM_TRUSTED_REGISTRIES authorizes allowlisted custom-suffix vars on canonical hosts.
        let explicit_env = fixed_env(&[
            (
                "LPM_TRUSTED_REGISTRIES",
                "https://npm.pkg.github.com/,https://registry.npmjs.org/",
            ),
            ("ACME_NPM_TOKEN", "acme-gh-token"),
            ("CORP_REGISTRY_TOKEN", "corp-npm-token"),
        ]);
        let cfg = NpmrcConfig::load_from_paths_with_project_index(
            &[user_path.clone(), proj_path],
            Some(1),
            &explicit_env,
        );
        assert!(cfg.errors.is_empty(), "errors: {:?}", cfg.errors);
        match cfg
            .auth_for_url("https://npm.pkg.github.com/@acme/pkg")
            .expect("explicit LPM_TRUSTED_REGISTRIES must allow ACME_NPM_TOKEN on GitHub Packages")
        {
            RegistryAuth::Bearer { token, .. } => {
                assert_eq!(token.expose_secret(), "acme-gh-token")
            }
            other => panic!("expected Bearer auth, got {other:?}"),
        }
        match cfg
            .auth_for_url("https://registry.npmjs.org/@corp/pkg")
            .expect("explicit LPM_TRUSTED_REGISTRIES must allow CORP_REGISTRY_TOKEN on npmjs")
        {
            RegistryAuth::Bearer { token, .. } => {
                assert_eq!(token.expose_secret(), "corp-npm-token")
            }
            other => panic!("expected Bearer auth, got {other:?}"),
        }

        // Cross-service built-in variable (GITHUB_TOKEN -> npmjs) stays rejected even with
        // LPM_TRUSTED_REGISTRIES, and its error must not misleadingly suggest LPM_TRUSTED_REGISTRIES.
        let cross_service_proj = write_npmrc(
            proj_dir.path(),
            "//registry.npmjs.org/:_authToken=${GITHUB_TOKEN}\n",
        );
        let cross_env = fixed_env(&[
            ("LPM_TRUSTED_REGISTRIES", "https://registry.npmjs.org/"),
            ("GITHUB_TOKEN", "gh-secret"),
        ]);
        let cfg = NpmrcConfig::load_from_paths_with_project_index(
            &[user_path, cross_service_proj],
            Some(1),
            &cross_env,
        );
        assert!(!cfg.errors.is_empty());
        assert!(
            cfg.errors
                .iter()
                .all(|err| !err.contains("LPM_TRUSTED_REGISTRIES")),
            "error for cross-service built-in var on canonical host must not suggest LPM_TRUSTED_REGISTRIES: {:?}",
            cfg.errors
        );
    }

    #[test]
    fn lpm_registry_token_is_rejected_on_non_lpm_canonical_hosts_even_with_explicit_trust() {
        let proj_dir = TempDir::new().unwrap();
        let env = fixed_env(&[
            (
                "LPM_TRUSTED_REGISTRIES",
                "https://registry.npmjs.org/,https://npm.pkg.github.com/,https://npm.jsr.io/",
            ),
            ("LPM_REGISTRY_TOKEN", "lpm-secret-token"),
        ]);

        for (host, url) in [
            ("registry.npmjs.org", "https://registry.npmjs.org/@acme/pkg"),
            ("npm.pkg.github.com", "https://npm.pkg.github.com/@acme/pkg"),
            ("npm.jsr.io", "https://npm.jsr.io/@acme/pkg"),
        ] {
            let proj_path = write_npmrc(
                proj_dir.path(),
                &format!("//{host}/:_authToken=${{LPM_REGISTRY_TOKEN}}\n"),
            );
            let cfg = NpmrcConfig::load_from_paths_with_project_index(&[proj_path], Some(0), &env);
            assert_eq!(
                cfg.errors.len(),
                1,
                "LPM_REGISTRY_TOKEN must be rejected for canonical host {host} even under explicit trust: {:?}",
                cfg.errors
            );
            assert!(
                !cfg.errors[0].contains("LPM_TRUSTED_REGISTRIES"),
                "built-in LPM_REGISTRY_TOKEN rejection on {host} must not suggest LPM_TRUSTED_REGISTRIES: {:?}",
                cfg.errors
            );
            assert!(
                cfg.auth_for_url(url).is_none(),
                "rejected LPM_REGISTRY_TOKEN must not attach auth for {host}"
            );
        }

        let lpm_proj = write_npmrc(
            proj_dir.path(),
            "//registry.lpm.dev/:_authToken=${LPM_REGISTRY_TOKEN}\n",
        );
        let cfg = NpmrcConfig::load_from_paths_with_project_index(&[lpm_proj], Some(0), &env);
        assert!(cfg.errors.is_empty(), "errors: {:?}", cfg.errors);
        match cfg
            .auth_for_url("https://registry.lpm.dev/@acme/pkg")
            .expect("LPM_REGISTRY_TOKEN must remain allowed on registry.lpm.dev")
        {
            RegistryAuth::Bearer { token, .. } => {
                assert_eq!(token.expose_secret(), "lpm-secret-token")
            }
            other => panic!("expected Bearer auth, got {other:?}"),
        }
    }

    #[test]
    fn unset_optional_env_token_reference_skips_silently_while_non_optional_warns() {
        let proj_dir = TempDir::new().unwrap();

        let optional_path = write_npmrc(
            proj_dir.path(),
            "//registry.npmjs.org/:_authToken=${NPM_TOKEN?}\n",
        );
        let cfg =
            NpmrcConfig::load_from_paths_with_project_index(&[optional_path], Some(0), &no_env);
        assert!(cfg.errors.is_empty(), "errors: {:?}", cfg.errors);
        assert!(
            cfg.warnings.is_empty(),
            "unset optional ${{NPM_TOKEN?}} must skip silently without warning: {:?}",
            cfg.warnings
        );
        assert!(cfg.auth_for_url("https://registry.npmjs.org/pkg").is_none());

        let required_path = write_npmrc(
            proj_dir.path(),
            "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n",
        );
        let cfg =
            NpmrcConfig::load_from_paths_with_project_index(&[required_path], Some(0), &no_env);
        assert!(cfg.errors.is_empty(), "errors: {:?}", cfg.errors);
        assert_eq!(
            cfg.warnings.len(),
            1,
            "unset non-optional ${{NPM_TOKEN}} must still emit a warning: {:?}",
            cfg.warnings
        );
    }

    #[test]
    fn project_npmrc_trusted_scope_enforces_port_path_and_canonical_host_var_rules() {
        let user_dir = TempDir::new().unwrap();
        let proj_dir = TempDir::new().unwrap();
        let user_path = write_npmrc(
            user_dir.path(),
            "registry=http://localhost:4873/\n\
             @team:registry=https://artifactory.corp.internal/api/npm/team-a/\n\
             //registry.npmjs.org/:_authToken=user-npmjs-token\n",
        );

        // Wrong port on localhost must be rejected.
        let wrong_port = write_npmrc(
            proj_dir.path(),
            "//localhost:18999/:_authToken=${NPM_TOKEN}\n",
        );
        let env = fixed_env(&[("NPM_TOKEN", "tok"), ("GITHUB_TOKEN", "gh-tok")]);
        let cfg = NpmrcConfig::load_from_paths_with_project_index(
            &[user_path.clone(), wrong_port],
            Some(1),
            &env,
        );
        assert!(
            !cfg.errors.is_empty(),
            "other port on localhost must be rejected"
        );
        assert!(cfg.auth_for_url("http://localhost:18999/pkg").is_none());

        // Different tenant path on shared host must be rejected.
        let wrong_tenant = write_npmrc(
            proj_dir.path(),
            "//artifactory.corp.internal/api/npm/evil-tenant/:_authToken=${NPM_TOKEN}\n",
        );
        let cfg = NpmrcConfig::load_from_paths_with_project_index(
            &[user_path.clone(), wrong_tenant],
            Some(1),
            &env,
        );
        assert!(
            !cfg.errors.is_empty(),
            "other tenant path on trusted host must be rejected"
        );

        // GITHUB_TOKEN to registry.npmjs.org must be rejected even when ~/.npmrc has npmjs auth.
        let wrong_var = write_npmrc(
            proj_dir.path(),
            "//registry.npmjs.org/:_authToken=${GITHUB_TOKEN}\n",
        );
        let cfg =
            NpmrcConfig::load_from_paths_with_project_index(&[user_path, wrong_var], Some(1), &env);
        assert!(
            !cfg.errors.is_empty(),
            "GITHUB_TOKEN to npmjs must be rejected"
        );
    }

    #[test]
    fn unset_project_npm_token_env_ref_preserves_user_layer_credential_instead_of_sending_literal()
    {
        let user_dir = TempDir::new().unwrap();
        let proj_dir = TempDir::new().unwrap();
        let user_path = write_npmrc(
            user_dir.path(),
            "//registry.npmjs.org/:_authToken=real-user-token\n",
        );
        let proj_path = write_npmrc(
            proj_dir.path(),
            "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n",
        );

        let cfg = NpmrcConfig::load_from_paths_with_project_index(
            &[user_path, proj_path],
            Some(1),
            &no_env,
        );

        assert!(cfg.errors.is_empty(), "errors: {:?}", cfg.errors);
        match cfg
            .auth_for_url("https://registry.npmjs.org/@corp/pkg")
            .expect("user layer token must remain active when project NPM_TOKEN is unset")
        {
            RegistryAuth::Bearer { token, .. } => {
                assert_eq!(token.expose_secret(), "real-user-token")
            }
            other => panic!("expected Bearer auth, got {other:?}"),
        }
    }

    #[test]
    fn lpm_trusted_registries_and_lpm_registry_url_env_scopes_are_enforced() {
        let proj_dir = TempDir::new().unwrap();
        let proj_path = write_npmrc(
            proj_dir.path(),
            "//[::1]:4873/:_authToken=${NPM_TOKEN}\n\
             //lpm.example.test/api/registry/:_authToken=${LPM_TOKEN}\n",
        );
        let env = fixed_env(&[
            ("LPM_TRUSTED_REGISTRIES", "http://[::1]:4873/"),
            ("LPM_REGISTRY_URL", "https://lpm.example.test"),
            ("NPM_TOKEN", "v6-token"),
            ("LPM_TOKEN", "lpm-token"),
        ]);

        let cfg = NpmrcConfig::load_from_paths_with_project_index(&[proj_path], Some(0), &env);
        assert!(cfg.errors.is_empty(), "errors: {:?}", cfg.errors);
        assert!(cfg.auth_for_url("http://[::1]:4873/pkg").is_some());
        assert!(
            cfg.auth_for_url("https://lpm.example.test/api/registry/pkg")
                .is_some()
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_settings_honors_mode_0664_project_npmrc_release_age() {
        let home = TempDir::new().unwrap();
        let proj = TempDir::new().unwrap();
        std::fs::write(proj.path().join("package.json"), r#"{"name":"app"}"#).unwrap();
        let path = write_npmrc(proj.path(), "min-release-age=7\n");
        set_npmrc_mode(&path, 0o664);

        let [value] =
            NpmrcConfig::read_settings(proj.path(), Some(home.path()), ["min-release-age"]);
        assert_eq!(value, Some(vec!["7".to_string()]));
    }
}
