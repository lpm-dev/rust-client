//! CLI source-spec discovery for `lpm install <source>`.
//!
//! Resolves local directory paths, local `.tgz`/`.tar.gz` tarballs, remote
//! HTTP(S) tarballs, and public GitHub repository specs passed directly on the
//! command line into `(package_name, manifest_spec)` pairs so they flow through
//! the existing manifest staging, lockfile, and `source_resolution` pipeline.

use super::firewall::{NpmFirewallLookupMode, NpmFirewallPrecheck};
use super::github_source;
use super::source_resolution::{self, TarballDependency, TarballFirewalls};
use crate::save_spec::{
    CliSourceSpec, PreparedPackageSpec, PreparedSourceKind, classify_cli_source_spec,
    validate_discovered_source_package_name,
};
use lpm_common::LpmError;
use lpm_registry::{DownloadedTarball, RegistryClient};
use std::collections::HashMap;
use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

const MAX_ARCHIVE_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
const MAX_LOCAL_TARBALL_BYTES: u64 = lpm_registry::MAX_COMPRESSED_TARBALL_SIZE;

#[derive(Default)]
pub(super) struct CliPrefetchedSources {
    remote_tarballs: HashMap<(String, Option<String>), Arc<DownloadedTarball>>,
    github_commits: HashMap<(String, Option<String>), github_source::ResolvedGitHubSource>,
    github_archives: HashMap<String, Arc<DownloadedTarball>>,
}

pub(super) type CliPrefetchedSourcesHandle = Arc<Mutex<CliPrefetchedSources>>;

tokio::task_local! {
    static CLI_PREFETCHED_SOURCES: CliPrefetchedSourcesHandle;
}

/// Scope an add/install pipeline so remote tarballs and GitHub archives
/// downloaded during CLI source discovery are reused directly by
/// `source_resolution` with a single download and no TOCTOU drift.
pub(super) async fn with_cli_prefetched_sources<F, T>(fut: F) -> T
where
    F: Future<Output = T>,
{
    CLI_PREFETCHED_SOURCES
        .scope(Arc::new(Mutex::new(CliPrefetchedSources::default())), fut)
        .await
}

pub(super) fn current_cli_prefetched_sources() -> Option<CliPrefetchedSourcesHandle> {
    CLI_PREFETCHED_SOURCES.try_with(Arc::clone).ok()
}

pub(super) async fn scope_cli_prefetched_sources<F, T>(
    handle: Option<CliPrefetchedSourcesHandle>,
    fut: F,
) -> T
where
    F: Future<Output = T>,
{
    if let Some(handle) = handle {
        CLI_PREFETCHED_SOURCES.scope(handle, fut).await
    } else {
        fut.await
    }
}

pub(super) fn lookup_prefetched_remote_tarball(
    url: &str,
    declared_integrity: Option<&str>,
) -> Option<Arc<DownloadedTarball>> {
    CLI_PREFETCHED_SOURCES
        .try_with(|cache| {
            cache.lock().ok().and_then(|guard| {
                guard
                    .remote_tarballs
                    .get(&(url.to_string(), declared_integrity.map(str::to_owned)))
                    .cloned()
            })
        })
        .ok()
        .flatten()
}

pub(super) fn lookup_prefetched_github_commit(
    repository: &str,
    normalized_ref: Option<&str>,
) -> Option<github_source::ResolvedGitHubSource> {
    CLI_PREFETCHED_SOURCES
        .try_with(|cache| {
            cache.lock().ok().and_then(|guard| {
                guard
                    .github_commits
                    .get(&(repository.to_string(), normalized_ref.map(str::to_owned)))
                    .cloned()
            })
        })
        .ok()
        .flatten()
}

pub(super) fn lookup_prefetched_github_archive(
    archive_url: &str,
) -> Option<Arc<DownloadedTarball>> {
    CLI_PREFETCHED_SOURCES
        .try_with(|cache| {
            cache
                .lock()
                .ok()
                .and_then(|guard| guard.github_archives.get(archive_url).cloned())
        })
        .ok()
        .flatten()
}

fn record_prefetched_remote_tarball(
    url: String,
    declared_integrity: Option<String>,
    downloaded: Arc<DownloadedTarball>,
) {
    let _ = CLI_PREFETCHED_SOURCES.try_with(|cache| {
        if let Ok(mut guard) = cache.lock() {
            guard
                .remote_tarballs
                .insert((url, declared_integrity), downloaded);
        }
    });
}

fn record_prefetched_github_source(
    repository: String,
    normalized_ref: Option<String>,
    resolved: github_source::ResolvedGitHubSource,
    downloaded: Arc<DownloadedTarball>,
) {
    let _ = CLI_PREFETCHED_SOURCES.try_with(|cache| {
        if let Ok(mut guard) = cache.lock() {
            guard
                .github_archives
                .insert(resolved.archive_url.clone(), downloaded);
            guard
                .github_commits
                .insert((repository, normalized_ref), resolved);
        }
    });
}

#[derive(Clone, Copy)]
pub(super) struct ResolveCliSourceOptions<'a> {
    pub(super) policy_project_dir: &'a Path,
    pub(super) json_output: bool,
    pub(super) force: bool,
    pub(super) strict_integrity: bool,
}

#[derive(Debug)]
pub(super) struct DiscoveryFirewallBypasses {
    released: Option<Arc<super::ReleasedFirewallBypasses>>,
    json_output: bool,
}

impl DiscoveryFirewallBypasses {
    pub(super) fn open(json_output: bool) -> Self {
        Self {
            released: Some(super::OPEN_RELEASES.open()),
            json_output,
        }
    }

    pub(super) fn released(&self) -> &super::ReleasedFirewallBypasses {
        self.released
            .as_deref()
            .expect("DiscoveryFirewallBypasses released handle still owned")
    }

    pub(super) fn into_released(mut self) -> Arc<super::ReleasedFirewallBypasses> {
        self.released
            .take()
            .expect("DiscoveryFirewallBypasses released handle already transferred")
    }

    pub(super) fn settle_after_install_succeeded(mut self) {
        let Some(released) = self.released.take() else {
            return;
        };
        let record = released.close_into(&super::PROCESS_FIREWALL_BYPASSES);
        if record.bypassed.is_empty() || self.json_output {
            return;
        }
        record.print_unshown();
    }

    pub(super) fn settle_for_error(mut self, error: &LpmError) {
        let Some(released) = self.released.take() else {
            return;
        };
        if matches!(error, LpmError::NpmFirewallBlocked(_)) {
            super::close_released_firewall_bypasses(&released, error, None);
            return;
        }
        let record = released.close_into(&super::PROCESS_FIREWALL_BYPASSES);
        if record.bypassed.is_empty() || self.json_output {
            return;
        }
        record.print_unshown();
    }
}

impl Drop for DiscoveryFirewallBypasses {
    fn drop(&mut self) {
        let Some(released) = self.released.take() else {
            return;
        };
        let record = released.close_into(&super::PROCESS_FIREWALL_BYPASSES);
        if record.bypassed.is_empty() || self.json_output {
            return;
        }
        record.print_unshown();
    }
}

#[derive(Debug)]
pub(super) struct ResolvedCliPackageSpecs {
    pub(super) specs: Vec<PreparedPackageSpec>,
    pub(super) firewall_bypasses: DiscoveryFirewallBypasses,
}

/// Resolve CLI install arguments into [`PreparedPackageSpec`] entries.
///
/// Relative local paths are interpreted relative to `invocation_dir`. When
/// `target_manifest_dir` is `Some`, paths are rebased and validated against
/// that manifest directory immediately; when `None` (workspace filtered adds),
/// target-relative validation is deferred to `rebase_prepared_specs_for_member`
/// for each matched member.
pub(super) async fn resolve_cli_package_specs(
    client: &RegistryClient,
    invocation_dir: &Path,
    target_manifest_dir: Option<&Path>,
    specs: &[String],
    options: ResolveCliSourceOptions<'_>,
) -> Result<ResolvedCliPackageSpecs, LpmError> {
    let mut resolved = Vec::with_capacity(specs.len());
    let mut routed_client_cache: Option<Arc<RegistryClient>> = None;
    let firewall_bypasses = DiscoveryFirewallBypasses::open(options.json_output);
    let mut firewall_state_cache: Option<(
        crate::npm_firewall_config::RuntimeFirewall,
        super::socket_firewall::SocketFirewall,
    )> = None;
    let mut discovered_github_commits: HashMap<
        (String, Option<String>),
        github_source::ResolvedGitHubSource,
    > = HashMap::new();
    let mut discovered_github_archives: HashMap<String, (Arc<DownloadedTarball>, String)> =
        HashMap::new();

    for spec in specs {
        match classify_cli_source_spec(spec)? {
            None => resolved.push(PreparedPackageSpec::from_registry_spec(spec)?),
            Some(CliSourceSpec::Local { raw_path, is_link }) => {
                if raw_path.contains('\0') {
                    return Err(LpmError::Usage {
                        kind: lpm_common::UsageKind::InvalidValue,
                        message: "invalid local source path: contains NUL byte".into(),
                    });
                }
                let abs_path = invocation_dir.join(&raw_path);
                let manifest_path = match target_manifest_dir {
                    Some(target_dir) => {
                        manifest_relative_path(invocation_dir, target_dir, &raw_path)
                    }
                    None => normalize_raw_local_path_separators(&raw_path),
                };
                let prefix = if is_link { "link" } else { "file" };
                let manifest_spec = format!("{prefix}:{manifest_path}");

                let meta = tokio::fs::metadata(&abs_path).await.map_err(|error| {
                    LpmError::DependencySource(format!(
                        "local source '{}' ({}) is unreadable: {error}",
                        lpm_common::sanitize_terminal_inline(spec),
                        abs_path.display()
                    ))
                })?;

                let (pkg_name, source_kind) = if meta.is_dir() {
                    if let Some(target_dir) = target_manifest_dir {
                        reject_self_directory_dependency(spec, &abs_path, target_dir)?;
                    }
                    let name = source_resolution::read_local_manifest_identity(&abs_path, None)?
                        .ok_or_else(|| {
                            LpmError::PackageJson(format!(
                                "local directory '{}' ({}) does not contain a package.json",
                                lpm_common::sanitize_terminal_inline(spec),
                                abs_path.display()
                            ))
                        })?
                        .name;
                    (name, PreparedSourceKind::LocalDir)
                } else if meta.is_file() {
                    if is_link {
                        return Err(LpmError::Usage {
                            kind: lpm_common::UsageKind::InvalidValue,
                            message: format!(
                                "`link:` source '{}' must point to a directory, not a file ({}). Use `file:` for tarballs.",
                                lpm_common::sanitize_terminal_inline(spec),
                                abs_path.display()
                            ),
                        });
                    }
                    if target_manifest_dir.is_some() {
                        source_resolution::validate_local_tarball_raw_path(&manifest_path)
                            .map_err(|reason| LpmError::Usage {
                                kind: lpm_common::UsageKind::InvalidValue,
                                message: format!(
                                    "invalid local tarball path '{}': {reason}",
                                    lpm_common::sanitize_terminal_inline(&manifest_path)
                                ),
                            })?;
                    }
                    if meta.len() > MAX_LOCAL_TARBALL_BYTES {
                        return Err(LpmError::DependencySource(format!(
                            "local tarball '{}' exceeds the maximum allowed size ({} bytes)",
                            abs_path.display(),
                            MAX_LOCAL_TARBALL_BYTES
                        )));
                    }
                    let tarball_path = abs_path.clone();
                    let label = abs_path.display().to_string();
                    let name = tokio::task::spawn_blocking(move || {
                        read_package_name_from_tarball_file_with_label(&tarball_path, &label)
                    })
                    .await
                    .map_err(|error| {
                        LpmError::Internal(format!(
                            "local tarball manifest inspect task panicked: {error}"
                        ))
                    })??;
                    (name, PreparedSourceKind::LocalTarball)
                } else {
                    return Err(LpmError::DependencySource(format!(
                        "local source '{}' ({}) is neither a regular file nor a directory",
                        lpm_common::sanitize_terminal_inline(spec),
                        abs_path.display()
                    )));
                };

                resolved.push(PreparedPackageSpec::from_source(
                    spec.clone(),
                    pkg_name,
                    manifest_spec,
                    source_kind,
                )?);
            }
            Some(CliSourceSpec::RemoteTarball {
                manifest_spec,
                url,
                integrity,
            }) => {
                let display_url = crate::install_ui::safe_url_origin(&url);
                if options.strict_integrity && integrity.is_none() {
                    return Err(LpmError::InstallPolicy(format!(
                        "--strict-integrity: tarball URL {display_url} has no declared SRI. \
                         Append `#sha512-...` (or `#sha256-...`) to the URL, or remove --strict-integrity."
                    )));
                }
                let active_client = match routed_client_cache.as_ref() {
                    Some(cached) => Arc::clone(cached),
                    None => {
                        let route_table = source_resolution::load_install_route_table(
                            options.policy_project_dir,
                            client,
                        )?;
                        let configured =
                            Arc::new(source_resolution::configure_install_client_for_routing(
                                client,
                                &route_table,
                                &[],
                                true,
                            )?);
                        routed_client_cache = Some(Arc::clone(&configured));
                        configured
                    }
                };
                if firewall_state_cache.is_none() {
                    let global_config = lpm_cli_config::GlobalConfig::load_checked()?;
                    let npm_firewall = crate::npm_firewall_config::resolve_runtime_firewall(
                        &global_config,
                        options.policy_project_dir,
                        options.json_output,
                        crate::npm_firewall_config::BypassRuleScope::ProjectAndGlobal(
                            options.policy_project_dir,
                        ),
                    )?;
                    let socket_firewall = super::socket_firewall::SocketFirewall::resolve(
                        &global_config,
                        options.policy_project_dir,
                        options.json_output,
                    )?;
                    firewall_state_cache = Some((npm_firewall, socket_firewall));
                }
                if let Some((npm_firewall, socket_firewall)) = firewall_state_cache.as_ref() {
                    let firewalls = TarballFirewalls {
                        npm: Some(NpmFirewallPrecheck {
                            mode: npm_firewall.mode,
                            lookup_mode: NpmFirewallLookupMode::from_env(),
                            policy_profile: npm_firewall.policy_profile,
                            bypass: &npm_firewall.bypass,
                            client: &active_client,
                            force: options.force,
                            released_bypasses: firewall_bypasses.released(),
                        }),
                        socket: socket_firewall,
                    };
                    firewalls
                        .precheck(
                            &[TarballDependency {
                                name: &display_url,
                                url: &url,
                                integrity: integrity.as_deref(),
                            }],
                            options.json_output,
                        )
                        .await?;
                }
                let downloaded = Arc::new(match integrity.as_deref() {
                    Some(expected) => active_client
                        .download_tarball_to_file_with_auth_and_integrity(&url, None, expected)
                        .await
                        .map_err(|error| error.with_integrity_subject(display_url.as_str()))?,
                    None => {
                        active_client
                            .download_tarball_to_file_with_auth(&url, None)
                            .await?
                    }
                });
                let inspect_downloaded = Arc::clone(&downloaded);
                let label = display_url.clone();
                let pkg_name = tokio::task::spawn_blocking(move || {
                    read_package_name_from_tarball_file_with_label(
                        inspect_downloaded.file.path(),
                        &label,
                    )
                })
                .await
                .map_err(|error| {
                    LpmError::Internal(format!(
                        "remote tarball manifest inspect task panicked: {error}"
                    ))
                })??;
                record_prefetched_remote_tarball(url, integrity, downloaded);
                resolved.push(PreparedPackageSpec::from_source(
                    spec.clone(),
                    pkg_name,
                    manifest_spec,
                    PreparedSourceKind::RemoteTarball,
                )?);
            }
            Some(CliSourceSpec::GitHub {
                manifest_spec,
                url,
                refspec,
            }) => {
                let (repository, normalized_ref) =
                    github_source::normalize_github_request(&url, refspec.as_deref())?;
                let commit_key = (repository.canonical_source.clone(), normalized_ref.clone());
                let resolved_git = if let Some(cached) = discovered_github_commits
                    .get(&commit_key)
                    .cloned()
                    .or_else(|| {
                        lookup_prefetched_github_commit(
                            &repository.canonical_source,
                            normalized_ref.as_deref(),
                        )
                    }) {
                    cached
                } else {
                    github_source::resolve_normalized_github_source(
                        &repository,
                        normalized_ref.as_deref(),
                    )
                    .await?
                };
                let (downloaded, pkg_name) = if let Some((cached_download, cached_name)) =
                    discovered_github_archives.get(&resolved_git.archive_url)
                {
                    (Arc::clone(cached_download), cached_name.clone())
                } else {
                    let downloaded = if let Some(cached) =
                        lookup_prefetched_github_archive(&resolved_git.archive_url)
                    {
                        cached
                    } else {
                        Arc::new(
                            github_source::download_github_archive_to_file(
                                &resolved_git.archive_url,
                                None,
                            )
                            .await?,
                        )
                    };
                    let inspect_downloaded = Arc::clone(&downloaded);
                    let label = crate::install_ui::safe_url_origin(&resolved_git.archive_url);
                    let pkg_name = tokio::task::spawn_blocking(move || {
                        read_package_name_from_tarball_file_with_label(
                            inspect_downloaded.file.path(),
                            &label,
                        )
                    })
                    .await
                    .map_err(|error| {
                        LpmError::Internal(format!(
                            "GitHub archive manifest inspect task panicked: {error}"
                        ))
                    })??;
                    discovered_github_archives.insert(
                        resolved_git.archive_url.clone(),
                        (Arc::clone(&downloaded), pkg_name.clone()),
                    );
                    (downloaded, pkg_name)
                };
                discovered_github_commits.insert(commit_key, resolved_git.clone());
                record_prefetched_github_source(
                    repository.canonical_source,
                    normalized_ref,
                    resolved_git,
                    downloaded,
                );
                resolved.push(PreparedPackageSpec::from_source(
                    spec.clone(),
                    pkg_name,
                    manifest_spec,
                    PreparedSourceKind::GitHub,
                )?);
            }
        }
    }
    Ok(ResolvedCliPackageSpecs {
        specs: resolved,
        firewall_bypasses,
    })
}

/// Rebase local `file:`/`link:` source specifiers that were originally resolved
/// relative to `invocation_dir` so they point to the same target from
/// `target_manifest_dir`.
pub(super) fn rebase_prepared_specs_for_member(
    specs: &[PreparedPackageSpec],
    invocation_dir: &Path,
    target_manifest_dir: &Path,
) -> Result<Vec<PreparedPackageSpec>, LpmError> {
    let mut out = Vec::with_capacity(specs.len());
    for spec in specs {
        let crate::save_spec::UserSaveIntent::Source(ref manifest_spec) = spec.intent else {
            out.push(spec.clone());
            continue;
        };
        let (prefix, raw_path) = if let Some(rest) = manifest_spec.strip_prefix("file:") {
            ("file", rest)
        } else if let Some(rest) = manifest_spec.strip_prefix("link:") {
            ("link", rest)
        } else {
            out.push(spec.clone());
            continue;
        };
        let abs_target = invocation_dir.join(raw_path);
        if spec.source_kind == Some(PreparedSourceKind::LocalDir) {
            reject_self_directory_dependency(&spec.raw, &abs_target, target_manifest_dir)?;
        }
        let rebased = manifest_relative_path(invocation_dir, target_manifest_dir, raw_path);
        if spec.source_kind == Some(PreparedSourceKind::LocalTarball) {
            source_resolution::validate_local_tarball_raw_path(&rebased).map_err(|reason| {
                LpmError::Usage {
                    kind: lpm_common::UsageKind::InvalidValue,
                    message: format!(
                        "local tarball '{}' resolves to '{}' relative to target '{}': {reason}",
                        lpm_common::sanitize_terminal_inline(&spec.raw),
                        lpm_common::sanitize_terminal_inline(&rebased),
                        target_manifest_dir.display(),
                    ),
                }
            })?;
        }
        let mut updated = spec.clone();
        updated.intent = crate::save_spec::UserSaveIntent::Source(format!("{prefix}:{rebased}"));
        out.push(updated);
    }
    Ok(out)
}

fn reject_self_directory_dependency(
    raw_spec: &str,
    abs_target: &Path,
    target_manifest_dir: &Path,
) -> Result<(), LpmError> {
    let target_canon =
        std::fs::canonicalize(abs_target).unwrap_or_else(|_| normalize_lexical_path(abs_target));
    let manifest_canon = std::fs::canonicalize(target_manifest_dir)
        .unwrap_or_else(|_| normalize_lexical_path(target_manifest_dir));
    if target_canon == manifest_canon {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message: format!(
                "local source '{}' resolves to the target package directory itself ({}); a package cannot depend on itself",
                lpm_common::sanitize_terminal_inline(raw_spec),
                target_manifest_dir.display()
            ),
        });
    }
    Ok(())
}

fn manifest_relative_path(
    invocation_dir: &Path,
    target_manifest_dir: &Path,
    raw_path: &str,
) -> String {
    let posix_raw = normalize_raw_local_path_separators(raw_path);
    let raw = Path::new(&posix_raw);
    if raw.is_absolute() || invocation_dir == target_manifest_dir {
        return posix_raw;
    }
    let abs_invocation = std::fs::canonicalize(invocation_dir)
        .unwrap_or_else(|_| normalize_lexical_path(invocation_dir));
    let abs_base = std::fs::canonicalize(target_manifest_dir)
        .unwrap_or_else(|_| normalize_lexical_path(target_manifest_dir));
    if abs_invocation == abs_base {
        return posix_raw;
    }
    let abs_base_parts = normalize_lexical_components(&abs_base);
    // Apply `raw.components()` onto `abs_invocation` components rather than
    // calling `.components()` on `abs_invocation.join(raw)`: on Windows,
    // `canonicalize` returns a verbatim `\\?\` path where `Path::components()`
    // does not split `/` or parse `.`/`..` as `CurDir`/`ParentDir`.
    let abs_target_parts = join_lexical_components(&abs_invocation, raw);
    let rebased = relative_path_between_components(&abs_base_parts, &abs_target_parts)
        .map_or_else(|| posix_raw.clone(), |rel| path_to_posix_string(&rel));

    // Lexical normalization collapses `symlink/..` differently from OS traversal.
    // When the original target exists, verify the rebased path resolves to the
    // same canonical target; otherwise fall back to rebasing the canonical path.
    if let Ok(expected_canon) = std::fs::canonicalize(invocation_dir.join(raw_path)) {
        let rebased_canon =
            std::fs::canonicalize(target_manifest_dir.join(&rebased)).or_else(|_| {
                let joined: PathBuf = join_lexical_components(&abs_base, Path::new(&rebased))
                    .into_iter()
                    .collect();
                std::fs::canonicalize(joined)
            });
        if rebased_canon.ok().as_ref() != Some(&expected_canon) {
            let expected_parts = normalize_lexical_components(&expected_canon);
            if let Some(rel) = relative_path_between_components(&abs_base_parts, &expected_parts) {
                return path_to_posix_string(&rel);
            }
        }
    }

    rebased
}

fn normalize_raw_local_path_separators(raw_path: &str) -> String {
    let is_windows_drive = raw_path.len() >= 3
        && raw_path.as_bytes()[0].is_ascii_alphabetic()
        && raw_path.as_bytes()[1] == b':'
        && matches!(raw_path.as_bytes()[2], b'\\' | b'/');
    if is_windows_drive {
        raw_path.to_string()
    } else {
        raw_path.replace('\\', "/")
    }
}

fn push_normalized_component<'a>(parts: &mut Vec<Component<'a>>, component: Component<'a>) {
    match component {
        Component::Prefix(_) => {
            parts.clear();
            parts.push(component);
        }
        Component::RootDir => {
            parts.retain(|part| matches!(part, Component::Prefix(_)));
            parts.push(component);
        }
        Component::CurDir => {}
        Component::ParentDir => {
            if matches!(parts.last(), Some(Component::Normal(_))) {
                parts.pop();
            } else if !parts
                .iter()
                .any(|part| matches!(part, Component::RootDir | Component::Prefix(_)))
            {
                parts.push(component);
            }
        }
        Component::Normal(_) => parts.push(component),
    }
}

fn normalize_lexical_components(path: &Path) -> Vec<Component<'_>> {
    let mut parts = Vec::new();
    for component in path.components() {
        push_normalized_component(&mut parts, component);
    }
    parts
}

fn join_lexical_components<'a>(base: &'a Path, relative: &'a Path) -> Vec<Component<'a>> {
    let mut parts = normalize_lexical_components(base);
    for component in relative.components() {
        push_normalized_component(&mut parts, component);
    }
    parts
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    normalize_lexical_components(path).into_iter().collect()
}

fn relative_path_between_components(
    from_parts: &[Component<'_>],
    to_parts: &[Component<'_>],
) -> Option<PathBuf> {
    if from_parts.first() != to_parts.first() {
        return None;
    }
    let common = from_parts
        .iter()
        .zip(to_parts.iter())
        .take_while(|(a, b)| a == b)
        .count();
    if from_parts[common..]
        .iter()
        .chain(&to_parts[common..])
        .any(|part| matches!(part, Component::Prefix(_) | Component::RootDir))
    {
        return None;
    }
    let mut rel = PathBuf::new();
    for _ in common..from_parts.len() {
        rel.push("..");
    }
    for part in &to_parts[common..] {
        rel.push(part);
    }
    if rel.as_os_str().is_empty() {
        rel.push(".");
    }
    Some(rel)
}

fn path_to_posix_string(path: &Path) -> String {
    let rendered = path.to_string_lossy().replace('\\', "/");
    if rendered.starts_with('.') || rendered.starts_with('/') {
        rendered
    } else {
        format!("./{rendered}")
    }
}

/// Safely extract the declared `"name"` field from `package.json` inside a
/// `.tgz` / `.tar.gz` archive without unpacking to disk.
#[cfg(test)]
pub(super) fn read_package_name_from_tarball_file(path: &Path) -> Result<String, LpmError> {
    let label = path.display().to_string();
    read_package_name_from_tarball_file_with_label(path, &label)
}

pub(super) fn read_package_name_from_tarball_file_with_label(
    path: &Path,
    label: &str,
) -> Result<String, LpmError> {
    let text = lpm_extractor::read_root_package_json_from_tarball_file_with_label(
        path,
        label,
        MAX_ARCHIVE_MANIFEST_BYTES,
    )?;
    let doc: serde_json::Value = serde_json::from_str(lpm_common::strip_utf8_bom_str(&text))
        .map_err(|error| {
            LpmError::PackageJson(format!(
                "invalid package.json inside tarball {label}: {error}",
            ))
        })?;
    let name = doc
        .get("name")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            LpmError::PackageJson(format!(
                "package.json inside tarball {label} is missing a valid `name` field",
            ))
        })?;
    validate_discovered_source_package_name(name)?;
    Ok(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::save_spec::UserSaveIntent;

    fn write_tgz(path: &Path, entry_path: &str, pkg_json: &str) {
        let file = std::fs::File::create(path).unwrap();
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        let bytes = pkg_json.as_bytes();
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, entry_path, bytes).unwrap();
        builder.into_inner().unwrap().finish().unwrap();
    }

    #[test]
    fn read_package_name_from_tarball_handles_npm_and_github_archive_prefixes() {
        let temp = tempfile::tempdir().unwrap();
        let npm_tgz = temp.path().join("npm.tgz");
        write_tgz(
            &npm_tgz,
            "package/package.json",
            r#"{"name":"@scope/local-tarball","version":"1.0.0"}"#,
        );
        assert_eq!(
            read_package_name_from_tarball_file(&npm_tgz).unwrap(),
            "@scope/local-tarball"
        );

        let gh_tgz = temp.path().join("gh.tar.gz");
        write_tgz(
            &gh_tgz,
            "owner-repo-deadbeef/package.json",
            r#"{"name":"gh-widget","version":"2.0.0"}"#,
        );
        assert_eq!(
            read_package_name_from_tarball_file(&gh_tgz).unwrap(),
            "gh-widget"
        );
    }

    #[test]
    fn read_package_name_from_tarball_rejects_invalid_manifest_name() {
        let temp = tempfile::tempdir().unwrap();
        let bad_tgz = temp.path().join("bad.tgz");
        write_tgz(
            &bad_tgz,
            "package/package.json",
            r#"{"name":"../escape","version":"1.0.0"}"#,
        );
        let err = read_package_name_from_tarball_file(&bad_tgz).unwrap_err();
        assert_eq!(err.error_code(), "invalid_package_name");
    }

    #[test]
    fn manifest_relative_path_rebases_for_workspace_member() {
        let root = Path::new("/ws");
        let member = Path::new("/ws/packages/app");
        assert_eq!(
            manifest_relative_path(root, member, "../shared-lib"),
            "../../../shared-lib"
        );
        assert_eq!(
            manifest_relative_path(root, root, "../shared-lib"),
            "../shared-lib"
        );
    }

    #[tokio::test]
    async fn resolve_cli_package_specs_discovers_local_dir_and_tarball_names() {
        let temp = tempfile::tempdir().unwrap();
        let app = temp.path().join("app");
        let lib = temp.path().join("lib");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(
            lib.join("package.json"),
            r#"{"name":"@org/local-lib","version":"1.0.0"}"#,
        )
        .unwrap();
        let tgz = app.join("bundle.tgz");
        write_tgz(
            &tgz,
            "package/package.json",
            r#"{"name":"bundled-pkg","version":"0.1.0"}"#,
        );

        let client = RegistryClient::new();
        let resolved = resolve_cli_package_specs(
            &client,
            &app,
            Some(&app),
            &[
                "../lib".into(),
                "./bundle.tgz".into(),
                "link:../lib".into(),
                "ms@^2.1.3".into(),
            ],
            ResolveCliSourceOptions {
                policy_project_dir: &app,
                json_output: true,
                force: false,
                strict_integrity: false,
            },
        )
        .await
        .unwrap()
        .specs;

        assert_eq!(resolved.len(), 4);
        assert_eq!(resolved[0].name, "@org/local-lib");
        assert_eq!(
            resolved[0].intent,
            UserSaveIntent::Source("file:../lib".into())
        );
        assert_eq!(resolved[1].name, "bundled-pkg");
        assert_eq!(
            resolved[1].intent,
            UserSaveIntent::Source("file:./bundle.tgz".into())
        );
        assert_eq!(resolved[2].name, "@org/local-lib");
        assert_eq!(
            resolved[2].intent,
            UserSaveIntent::Source("link:../lib".into())
        );
        assert_eq!(resolved[3].name, "ms");
        assert_eq!(resolved[3].intent, UserSaveIntent::Range("^2.1.3".into()));

        let link_tgz_err = resolve_cli_package_specs(
            &client,
            &app,
            Some(&app),
            &["link:./bundle.tgz".into()],
            ResolveCliSourceOptions {
                policy_project_dir: &app,
                json_output: true,
                force: false,
                strict_integrity: false,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(link_tgz_err.error_code(), "usage");
    }

    #[tokio::test]
    async fn resolve_cli_package_specs_rejects_self_directory_and_rebased_parent_tarball() {
        let temp = tempfile::tempdir().unwrap();
        let ws = temp.path();
        let app = ws.join("packages/app");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(
            app.join("package.json"),
            r#"{"name":"app-pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        let tgz = ws.join("bundle.tgz");
        write_tgz(
            &tgz,
            "package/package.json",
            r#"{"name":"root-bundle","version":"1.0.0"}"#,
        );

        let client = RegistryClient::new();
        let self_err = resolve_cli_package_specs(
            &client,
            &app,
            Some(&app),
            &[".".into()],
            ResolveCliSourceOptions {
                policy_project_dir: &app,
                json_output: true,
                force: false,
                strict_integrity: false,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(self_err.error_code(), "usage");

        let root_resolved = resolve_cli_package_specs(
            &client,
            ws,
            None,
            &["./bundle.tgz".into()],
            ResolveCliSourceOptions {
                policy_project_dir: ws,
                json_output: true,
                force: false,
                strict_integrity: false,
            },
        )
        .await
        .unwrap()
        .specs;
        let rebase_err = rebase_prepared_specs_for_member(&root_resolved, ws, &app).unwrap_err();
        assert_eq!(rebase_err.error_code(), "usage");
    }

    #[tokio::test]
    async fn resolve_cli_package_specs_defers_member_validation_for_subdirectory_tarball_and_dot_source()
     {
        let temp = tempfile::tempdir().unwrap();
        let ws = temp.path();
        let app = ws.join("packages/app");
        let app_src = app.join("src");
        let lib = ws.join("packages/lib");
        let other = ws.join("packages/other");
        std::fs::create_dir_all(&app_src).unwrap();
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(
            app.join("package.json"),
            r#"{"name":"app-pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            lib.join("package.json"),
            r#"{"name":"lib-pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        write_tgz(
            &app.join("bundle.tgz"),
            "package/package.json",
            r#"{"name":"app-bundle","version":"1.0.0"}"#,
        );

        let client = RegistryClient::new();
        let options = ResolveCliSourceOptions {
            policy_project_dir: ws,
            json_output: true,
            force: false,
            strict_integrity: false,
        };

        // Running `lpm install ../bundle.tgz` from packages/app/src for member packages/app.
        let deferred_tarball =
            resolve_cli_package_specs(&client, &app_src, None, &["../bundle.tgz".into()], options)
                .await
                .unwrap()
                .specs;
        let rebased_for_app =
            rebase_prepared_specs_for_member(&deferred_tarball, &app_src, &app).unwrap();
        assert_eq!(
            rebased_for_app[0].intent,
            UserSaveIntent::Source("file:./bundle.tgz".into())
        );
        let other_err =
            rebase_prepared_specs_for_member(&deferred_tarball, &app_src, &other).unwrap_err();
        assert_eq!(other_err.error_code(), "usage");

        // Running `lpm install . --filter app` from packages/lib.
        let deferred_dot = resolve_cli_package_specs(&client, &lib, None, &[".".into()], options)
            .await
            .unwrap()
            .specs;
        let rebased_dot_for_app =
            rebase_prepared_specs_for_member(&deferred_dot, &lib, &app).unwrap();
        assert_eq!(
            rebased_dot_for_app[0].intent,
            UserSaveIntent::Source("file:../lib".into())
        );
        let self_dot_err = rebase_prepared_specs_for_member(&deferred_dot, &lib, &lib).unwrap_err();
        assert_eq!(self_dot_err.error_code(), "usage");
    }

    #[cfg(unix)]
    #[test]
    fn manifest_relative_path_preserves_target_symlink_during_member_rebase() {
        let temp = tempfile::tempdir().unwrap();
        let real_ws = temp.path().join("real-ws");
        let alias_ws = temp.path().join("alias-ws");
        let app = real_ws.join("packages/app");
        let v1 = real_ws.join("vendor/v1");
        let current = real_ws.join("vendor/current");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(&v1).unwrap();
        std::os::unix::fs::symlink(&v1, &current).unwrap();
        std::os::unix::fs::symlink(&real_ws, &alias_ws).unwrap();

        assert_eq!(
            manifest_relative_path(&alias_ws, &app, "vendor/current"),
            "../../vendor/current"
        );
    }

    #[tokio::test]
    async fn resolve_cli_package_specs_reuses_github_discovery_cache_for_equivalent_arguments() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        const COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let temp = tempfile::tempdir().unwrap();
        let tgz_path = temp.path().join("gh.tgz");
        write_tgz(
            &tgz_path,
            "owner-repo-aaaaaaaa/package.json",
            r#"{"name":"cached-gh-pkg","version":"1.0.0"}"#,
        );
        let tgz_bytes = std::fs::read(&tgz_path).unwrap();

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/owner/repo/commits/main"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "sha": COMMIT })),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/owner/repo/tar.gz/{COMMIT}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(tgz_bytes))
            .expect(1)
            .mount(&server)
            .await;

        let endpoint = format!("{}/", server.uri());
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_GITHUB_API_BASE_URL", endpoint.clone().into()),
            ("LPM_GITHUB_CODELOAD_BASE_URL", endpoint.into()),
        ]);

        let client = RegistryClient::new();
        let resolved = with_cli_prefetched_sources(resolve_cli_package_specs(
            &client,
            temp.path(),
            Some(temp.path()),
            &["owner/repo#main".into(), "github:owner/repo#main".into()],
            ResolveCliSourceOptions {
                policy_project_dir: temp.path(),
                json_output: true,
                force: false,
                strict_integrity: false,
            },
        ))
        .await
        .unwrap()
        .specs;

        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].name, "cached-gh-pkg");
        assert_eq!(resolved[1].name, "cached-gh-pkg");
        assert_eq!(resolved[0].intent, resolved[1].intent);
    }

    #[tokio::test]
    async fn resolve_cli_package_specs_records_bypassed_remote_tarball_when_discovery_fails_early()
    {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let lpm_home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let pkg_name = "cli-discovery-early-fail-bypass-pkg";
        let managed_policy = lpm_home.path().join("managed-security-policy.toml");
        std::fs::write(
            &managed_policy,
            format!("[firewall]\nmode = \"enforce\"\nbypass = [\"{pkg_name}@1.0.0\"]\n"),
        )
        .unwrap();

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/npm-firewall/verdicts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "requestId": "req-cli-discovery-bypass",
                "policyMode": "product_default",
                "summary": {
                    "total": 1,
                    "allow": 0,
                    "warn": 0,
                    "block": 1,
                    "unknown": 0,
                    "matched": 1
                },
                "decisions": [{
                    "decisionId": "decision-cli-discovery-bypass",
                    "name": pkg_name,
                    "version": "1.0.0",
                    "action": "block",
                    "verdict": "suspicious",
                    "reason": "agent control surface",
                    "matchSource": "package",
                    "policyMode": "product_default",
                    "enqueueScan": false,
                    "policy": { "group": "lpm_ai_agent_control_surface" },
                    "display": {
                        "summary": "agent control surface",
                        "reportUrl": format!("https://firewall.lpm.dev/npm/{pkg_name}/v/1.0.0")
                    }
                }]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(lpm_home.path().as_os_str().to_owned())),
            (
                "LPM_SECURITY_POLICY_PATH",
                Some(managed_policy.as_os_str().to_owned()),
            ),
            ("LPM_NPM_FIREWALL", None),
            ("LPM_SOCKET_FIREWALL", Some("off".into())),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
            ),
        ]);

        let client = RegistryClient::new()
            .with_base_url(server.uri())
            .with_token("firewall-token");
        let tarball_url = format!("http://registry.npmjs.org/{pkg_name}/-/{pkg_name}-1.0.0.tgz");
        let err = resolve_cli_package_specs(
            &client,
            project.path(),
            Some(project.path()),
            &[tarball_url],
            ResolveCliSourceOptions {
                policy_project_dir: project.path(),
                json_output: true,
                force: false,
                strict_integrity: false,
            },
        )
        .await
        .expect_err("plain-HTTP npm tarball download must fail after firewall bypass precheck");
        assert_ne!(err.error_code(), "npm_firewall_blocked", "{err}");

        let recorded = super::super::PROCESS_FIREWALL_BYPASSES.take();
        assert!(
            recorded
                .bypassed
                .iter()
                .any(|verdict| verdict.decision.name == pkg_name),
            "bypassed discovery download must be flushed to PROCESS_FIREWALL_BYPASSES on early error: {recorded:?}"
        );
    }

    #[test]
    fn manifest_relative_path_merges_relative_components_with_windows_separators_and_canonical_bases()
     {
        let temp = tempfile::tempdir().unwrap();
        let ws = temp.path();
        let sub = ws.join("packages/sub");
        let app = ws.join("packages/app");
        let shared = ws.join("shared-lib");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(&shared).unwrap();

        assert_eq!(
            manifest_relative_path(&sub, &app, "../../shared-lib"),
            "../../shared-lib"
        );
        assert_eq!(
            manifest_relative_path(&sub, &app, r"..\..\shared-lib"),
            "../../shared-lib"
        );
        assert_eq!(
            manifest_relative_path(ws, &app, r".\packages\.\..\shared-lib"),
            "../../shared-lib"
        );

        let canon_sub = std::fs::canonicalize(&sub).unwrap();
        let canon_app = std::fs::canonicalize(&app).unwrap();
        assert_eq!(
            manifest_relative_path(&canon_sub, &canon_app, "../../shared-lib"),
            "../../shared-lib"
        );

        let base_parts = normalize_lexical_components(Path::new("/ws/packages/app"));
        let target_parts = join_lexical_components(
            Path::new("/ws/packages/sub"),
            Path::new("../shared-lib/./pkg"),
        );
        let rel = relative_path_between_components(&base_parts, &target_parts).unwrap();
        assert_eq!(path_to_posix_string(&rel), "../shared-lib/pkg");

        #[cfg(windows)]
        {
            let verbatim_base = normalize_lexical_components(Path::new(r"\\?\C:\ws\packages\app"));
            let verbatim_target = join_lexical_components(
                Path::new(r"\\?\C:\ws\packages\sub"),
                Path::new("../shared-lib/./pkg"),
            );
            let verbatim_rel =
                relative_path_between_components(&verbatim_base, &verbatim_target).unwrap();
            assert_eq!(path_to_posix_string(&verbatim_rel), "../shared-lib/pkg");
        }
    }

    #[cfg(unix)]
    #[test]
    fn manifest_relative_path_rebases_canonical_target_when_symlink_parent_traversal_diverges() {
        let temp = tempfile::tempdir().unwrap();
        let ws = temp.path();
        let app = ws.join("packages/app");
        let vendor_v1 = ws.join("vendor/v1");
        let vendor_lib = ws.join("vendor/lib");
        let alias = ws.join("alias");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(&vendor_v1).unwrap();
        std::fs::create_dir_all(&vendor_lib).unwrap();
        std::os::unix::fs::symlink(&vendor_v1, &alias).unwrap();

        let expected = std::fs::canonicalize(ws.join("./alias/../lib")).unwrap();
        assert_eq!(expected, std::fs::canonicalize(&vendor_lib).unwrap());

        let rebased_without_decoy = manifest_relative_path(ws, &app, "./alias/../lib");
        assert_eq!(rebased_without_decoy, "../../vendor/lib");
        assert_eq!(
            std::fs::canonicalize(app.join(&rebased_without_decoy)).unwrap(),
            expected
        );

        // Even when a decoy directory exists at the lexically normalized path
        // (`ws/lib`), rebasing must still target `ws/vendor/lib`.
        std::fs::create_dir_all(ws.join("lib")).unwrap();
        let rebased_with_decoy = manifest_relative_path(ws, &app, "./alias/../lib");
        assert_eq!(rebased_with_decoy, "../../vendor/lib");
        assert_eq!(
            std::fs::canonicalize(app.join(&rebased_with_decoy)).unwrap(),
            expected
        );
    }

    #[tokio::test]
    async fn discovery_firewall_bypasses_avoids_duplicate_flush_on_handoff_while_early_drop_flushes()
     {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let lpm_home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let pkg_name = "cli-discovery-handoff-bypass-pkg";
        let managed_policy = lpm_home.path().join("managed-security-policy.toml");
        std::fs::write(
            &managed_policy,
            format!("[firewall]\nmode = \"enforce\"\nbypass = [\"{pkg_name}@1.0.0\"]\n"),
        )
        .unwrap();

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/npm-firewall/verdicts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "requestId": "req-cli-discovery-handoff",
                "policyMode": "product_default",
                "summary": {
                    "total": 1,
                    "allow": 0,
                    "warn": 0,
                    "block": 1,
                    "unknown": 0,
                    "matched": 1
                },
                "decisions": [{
                    "decisionId": "decision-cli-discovery-handoff",
                    "name": pkg_name,
                    "version": "1.0.0",
                    "action": "block",
                    "verdict": "suspicious",
                    "reason": "agent control surface",
                    "matchSource": "package",
                    "policyMode": "product_default",
                    "enqueueScan": false,
                    "policy": { "group": "lpm_ai_agent_control_surface" },
                    "display": {
                        "summary": "agent control surface",
                        "reportUrl": format!("https://firewall.lpm.dev/npm/{pkg_name}/v/1.0.0")
                    }
                }]
            })))
            .mount(&server)
            .await;

        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(lpm_home.path().as_os_str().to_owned())),
            (
                "LPM_SECURITY_POLICY_PATH",
                Some(managed_policy.as_os_str().to_owned()),
            ),
            ("LPM_NPM_FIREWALL", None),
            ("LPM_SOCKET_FIREWALL", Some("off".into())),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
            ),
        ]);

        let _ = super::super::PROCESS_FIREWALL_BYPASSES.take();
        let _ = super::super::BLOCKED_FIREWALL_DOWNLOADS.take();

        let global_config = lpm_cli_config::GlobalConfig::load_checked().unwrap();
        let npm_firewall = crate::npm_firewall_config::resolve_runtime_firewall(
            &global_config,
            project.path(),
            true,
            crate::npm_firewall_config::BypassRuleScope::ProjectAndGlobal(project.path()),
        )
        .unwrap();
        let socket_firewall = super::super::socket_firewall::SocketFirewall::resolve(
            &global_config,
            project.path(),
            true,
        )
        .unwrap();
        let client = Arc::new(
            RegistryClient::new()
                .with_base_url(server.uri())
                .with_token("firewall-token"),
        );
        let tarball_url = format!("https://registry.npmjs.org/{pkg_name}/-/{pkg_name}-1.0.0.tgz");

        async fn precheck_into(
            npm_firewall: &crate::npm_firewall_config::RuntimeFirewall,
            socket_firewall: &super::super::socket_firewall::SocketFirewall,
            client: &Arc<RegistryClient>,
            pkg_name: &str,
            tarball_url: &str,
            bypasses: &DiscoveryFirewallBypasses,
        ) {
            let firewalls = TarballFirewalls {
                npm: Some(NpmFirewallPrecheck {
                    mode: npm_firewall.mode,
                    lookup_mode: NpmFirewallLookupMode::from_env(),
                    policy_profile: npm_firewall.policy_profile,
                    bypass: &npm_firewall.bypass,
                    client,
                    force: false,
                    released_bypasses: bypasses.released(),
                }),
                socket: socket_firewall,
            };
            let dep = TarballDependency {
                name: pkg_name,
                url: tarball_url,
                integrity: None,
            };
            firewalls.precheck(&[dep], true).await.unwrap();
        }

        // 1. Early drop (e.g. typosquat decline or staging error after discovery):
        // must remain unflushed while open, then flush once dropped.
        let early_bypasses = DiscoveryFirewallBypasses::open(true);
        precheck_into(
            &npm_firewall,
            &socket_firewall,
            &client,
            pkg_name,
            &tarball_url,
            &early_bypasses,
        )
        .await;
        assert!(
            super::super::PROCESS_FIREWALL_BYPASSES
                .take()
                .bypassed
                .is_empty(),
            "open discovery guard must not prematurely flush before handoff or drop"
        );
        drop(early_bypasses);
        let early_recorded = super::super::PROCESS_FIREWALL_BYPASSES.take();
        assert_eq!(early_recorded.bypassed.len(), 1);
        assert_eq!(early_recorded.bypassed[0].decision.name, pkg_name);
        let lifted = early_recorded.bypassed[0].clone();

        // 2. Normal handoff to install pipeline + clean settlement:
        // settling records once and dropping the notice guard does not re-flush.
        let handoff_ok = DiscoveryFirewallBypasses::open(true);
        precheck_into(
            &npm_firewall,
            &socket_firewall,
            &client,
            pkg_name,
            &tarball_url,
            &handoff_ok,
        )
        .await;
        assert!(
            super::super::PROCESS_FIREWALL_BYPASSES
                .take()
                .bypassed
                .is_empty()
        );
        {
            let released = handoff_ok.into_released();
            let _notice = super::super::UnsettledFirewallBypassNotice {
                released: &released,
                command_report: None,
                json_output: true,
            };
            let stats = super::super::NpmFirewallPreflightStats {
                mode: npm_firewall.mode,
                bypassed: vec![lifted.clone()],
                ..super::super::NpmFirewallPreflightStats::default()
            };
            super::super::settle_released_firewall_bypasses(&released, &stats).unwrap();
            assert!(released.close().bypassed.is_empty());
        }
        let settled_recorded = super::super::PROCESS_FIREWALL_BYPASSES.take();
        assert_eq!(settled_recorded.bypassed.len(), 1);
        assert_eq!(settled_recorded.bypassed[0].decision.name, pkg_name);

        // 3. Normal handoff to install pipeline + subsequent NpmFirewallBlocked:
        // must route to BLOCKED_FIREWALL_DOWNLOADS so exit_record omits versions
        // already listed in error.bypassed.
        let block_err =
            LpmError::NpmFirewallBlocked(Box::new(lpm_common::NpmFirewallBlockedErrorContext {
                source: lpm_common::NpmFirewallBlockSource::Registry,
                packages: Vec::new(),
                unattributed_count: 0,
                unchecked_reason: None,
                bypassed: vec![lpm_common::NpmFirewallBypassedPackage {
                    name: pkg_name.into(),
                    version: "1.0.0".into(),
                    rule: format!("{pkg_name}@1.0.0"),
                }],
                bypass_command: None,
                bypass_unavailable_reason: None,
            }));
        let handoff_block = DiscoveryFirewallBypasses::open(true);
        precheck_into(
            &npm_firewall,
            &socket_firewall,
            &client,
            pkg_name,
            &tarball_url,
            &handoff_block,
        )
        .await;
        {
            let released = handoff_block.into_released();
            let _notice = super::super::UnsettledFirewallBypassNotice {
                released: &released,
                command_report: None,
                json_output: true,
            };
            super::super::close_released_firewall_bypasses(&released, &block_err, None);
        }
        let process_after_block = super::super::PROCESS_FIREWALL_BYPASSES.take();
        let blocked_after_block = super::super::BLOCKED_FIREWALL_DOWNLOADS.take();
        assert!(
            process_after_block.bypassed.is_empty(),
            "handoff ending in NpmFirewallBlocked must not leak into PROCESS_FIREWALL_BYPASSES"
        );
        let exit_after_block =
            super::super::exit_record(process_after_block, blocked_after_block, &block_err);
        assert!(
            exit_after_block.bypassed.is_empty(),
            "versions already in error.bypassed must not duplicate in security.firewall.bypassed: {exit_after_block:?}"
        );

        // 4. Multi-member settle_for_error(&block_err) also avoids duplicating
        // error.bypassed, and show_unshown never double-prints an already-shown notice.
        let multi_block = DiscoveryFirewallBypasses::open(true);
        precheck_into(
            &npm_firewall,
            &socket_firewall,
            &client,
            pkg_name,
            &tarball_url,
            &multi_block,
        )
        .await;
        multi_block.settle_for_error(&block_err);
        let process_multi = super::super::PROCESS_FIREWALL_BYPASSES.take();
        let blocked_multi = super::super::BLOCKED_FIREWALL_DOWNLOADS.take();
        assert!(process_multi.bypassed.is_empty());
        assert!(
            super::super::exit_record(process_multi, blocked_multi, &block_err)
                .bypassed
                .is_empty()
        );

        let notices = super::super::FirewallBypassNotices::new();
        let mut writes = 0usize;
        notices.show(std::slice::from_ref(&lifted), |_| writes += 1);
        notices.show_unshown(std::slice::from_ref(&lifted), |_| writes += 1);
        assert_eq!(
            writes, 1,
            "show_unshown must not duplicate an already-shown notice"
        );
    }

    #[test]
    fn read_package_name_from_tarball_matches_extractor_strip_and_last_duplicate_wins() {
        let temp = tempfile::tempdir().unwrap();
        let bare_tgz = temp.path().join("bare.tgz");
        write_tgz(
            &bare_tgz,
            "package.json",
            r#"{"name":"bare-root","version":"1.0.0"}"#,
        );
        assert!(
            read_package_name_from_tarball_file(&bare_tgz).is_err(),
            "bare top-level package.json without prefix dir must be rejected to match strip-components=1 extraction"
        );

        let padded_tgz = temp.path().join("padded.tgz");
        write_tgz(
            &padded_tgz,
            "package/package.json",
            r#"{"name":"  padded-pkg  ","version":"1.0.0"}"#,
        );
        assert_eq!(
            read_package_name_from_tarball_file(&padded_tgz)
                .unwrap_err()
                .error_code(),
            "invalid_package_name"
        );

        let dup_tgz = temp.path().join("dup.tgz");
        {
            let file = std::fs::File::create(&dup_tgz).unwrap();
            let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut builder = tar::Builder::new(encoder);
            for body in [
                r#"{"name":"first-pkg","version":"1.0.0"}"#,
                r#"{"name":"second-pkg","version":"1.0.0"}"#,
            ] {
                let bytes = body.as_bytes();
                let mut header = tar::Header::new_gnu();
                header.set_size(bytes.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder
                    .append_data(&mut header, "package/package.json", bytes)
                    .unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
        }
        assert_eq!(
            read_package_name_from_tarball_file(&dup_tgz).unwrap(),
            "second-pkg"
        );
    }
}
