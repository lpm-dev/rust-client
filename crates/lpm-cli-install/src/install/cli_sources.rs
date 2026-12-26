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

/// Resolve CLI install arguments into [`PreparedPackageSpec`] entries for one
/// target manifest directory.
///
/// Relative local paths are interpreted relative to `invocation_dir` (usually
/// the caller's working directory or single project root) and rewritten
/// relative to `target_manifest_dir` when targeting a workspace member.
pub(super) async fn resolve_cli_package_specs(
    client: &RegistryClient,
    invocation_dir: &Path,
    target_manifest_dir: &Path,
    specs: &[String],
    options: ResolveCliSourceOptions<'_>,
) -> Result<Vec<PreparedPackageSpec>, LpmError> {
    let mut resolved = Vec::with_capacity(specs.len());
    let mut routed_client_cache: Option<Arc<RegistryClient>> = None;
    let mut firewall_state_cache: Option<(
        crate::npm_firewall_config::RuntimeFirewall,
        super::socket_firewall::SocketFirewall,
        super::ReleasedFirewallBypasses,
    )> = None;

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
                let manifest_path =
                    manifest_relative_path(invocation_dir, target_manifest_dir, &raw_path);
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
                    reject_self_directory_dependency(spec, &abs_path, target_manifest_dir)?;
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
                    source_resolution::validate_local_tarball_raw_path(&manifest_path).map_err(
                        |reason| LpmError::Usage {
                            kind: lpm_common::UsageKind::InvalidValue,
                            message: format!(
                                "invalid local tarball path '{}': {reason}",
                                lpm_common::sanitize_terminal_inline(&manifest_path)
                            ),
                        },
                    )?;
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
                    firewall_state_cache = Some((
                        npm_firewall,
                        socket_firewall,
                        super::ReleasedFirewallBypasses::default(),
                    ));
                }
                if let Some((npm_firewall, socket_firewall, released_bypasses)) =
                    firewall_state_cache.as_ref()
                {
                    let firewalls = TarballFirewalls {
                        npm: Some(NpmFirewallPrecheck {
                            mode: npm_firewall.mode,
                            lookup_mode: NpmFirewallLookupMode::from_env(),
                            policy_profile: npm_firewall.policy_profile,
                            bypass: &npm_firewall.bypass,
                            client: &active_client,
                            force: options.force,
                            released_bypasses,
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
                let resolved_git = github_source::resolve_normalized_github_source(
                    &repository,
                    normalized_ref.as_deref(),
                )
                .await?;
                let downloaded = Arc::new(
                    github_source::download_github_archive_to_file(&resolved_git.archive_url, None)
                        .await?,
                );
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
    Ok(resolved)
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
    let joined_target = invocation_dir.join(raw);
    let abs_target = std::fs::canonicalize(&joined_target)
        .unwrap_or_else(|_| normalize_lexical_path(&joined_target));
    let abs_base = std::fs::canonicalize(target_manifest_dir)
        .unwrap_or_else(|_| normalize_lexical_path(target_manifest_dir));
    relative_path_between(&abs_base, &abs_target)
        .map_or(posix_raw, |rel| path_to_posix_string(&rel))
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

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.has_root() {
                    out.push(component);
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn relative_path_between(from: &Path, to: &Path) -> Option<PathBuf> {
    let from_parts: Vec<Component<'_>> = from.components().collect();
    let to_parts: Vec<Component<'_>> = to.components().collect();
    if from_parts.first() != to_parts.first() {
        return None;
    }
    let common = from_parts
        .iter()
        .zip(to_parts.iter())
        .take_while(|(a, b)| a == b)
        .count();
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
            &app,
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
        .unwrap();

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
            &app,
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
            &app,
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
            ws,
            &["./bundle.tgz".into()],
            ResolveCliSourceOptions {
                policy_project_dir: ws,
                json_output: true,
                force: false,
                strict_integrity: false,
            },
        )
        .await
        .unwrap();
        let rebase_err = rebase_prepared_specs_for_member(&root_resolved, ws, &app).unwrap_err();
        assert_eq!(rebase_err.error_code(), "usage");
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
