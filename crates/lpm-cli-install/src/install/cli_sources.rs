//! CLI source-spec discovery for `lpm install <source>`.
//!
//! Resolves local directory paths, local `.tgz`/`.tar.gz` tarballs, remote
//! HTTP(S) tarballs, and public GitHub repository specs passed directly on the
//! command line into `(package_name, manifest_spec)` pairs so they flow through
//! the existing manifest staging, lockfile, and `source_resolution` pipeline.

use super::github_source;
use super::source_resolution;
use crate::save_spec::{
    CliSourceSpec, PreparedPackageSpec, classify_cli_source_spec,
    validate_discovered_source_package_name,
};
use lpm_common::LpmError;
use lpm_registry::RegistryClient;
use std::path::{Component, Path, PathBuf};

const MAX_ARCHIVE_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
const MAX_LOCAL_TARBALL_BYTES: u64 = lpm_registry::MAX_COMPRESSED_TARBALL_SIZE;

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
    strict_integrity: bool,
) -> Result<Vec<PreparedPackageSpec>, LpmError> {
    let mut resolved = Vec::with_capacity(specs.len());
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

                let pkg_name = if meta.is_dir() {
                    source_resolution::read_local_manifest_identity(&abs_path, None)?
                        .ok_or_else(|| {
                            LpmError::PackageJson(format!(
                                "local directory '{}' ({}) does not contain a package.json",
                                lpm_common::sanitize_terminal_inline(spec),
                                abs_path.display()
                            ))
                        })?
                        .name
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
                    tokio::task::spawn_blocking(move || {
                        read_package_name_from_tarball_file(&tarball_path)
                    })
                    .await
                    .map_err(|error| {
                        LpmError::Internal(format!(
                            "local tarball manifest inspect task panicked: {error}"
                        ))
                    })??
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
                )?);
            }
            Some(CliSourceSpec::RemoteTarball {
                manifest_spec,
                url,
                integrity,
            }) => {
                let display_url = crate::install_ui::safe_url_origin(&url);
                if strict_integrity && integrity.is_none() {
                    return Err(LpmError::InstallPolicy(format!(
                        "--strict-integrity: tarball URL {display_url} has no declared SRI. \
                         Append `#sha512-...` (or `#sha256-...`) to the URL, or remove --strict-integrity."
                    )));
                }
                let downloaded = match integrity.as_deref() {
                    Some(expected) => client
                        .download_tarball_to_file_with_auth_and_integrity(&url, None, expected)
                        .await
                        .map_err(|error| error.with_integrity_subject(display_url.as_str()))?,
                    None => {
                        client
                            .download_tarball_to_file_with_auth(&url, None)
                            .await?
                    }
                };
                let pkg_name = tokio::task::spawn_blocking(move || {
                    read_package_name_from_tarball_file(downloaded.file.path())
                })
                .await
                .map_err(|error| {
                    LpmError::Internal(format!(
                        "remote tarball manifest inspect task panicked: {error}"
                    ))
                })??;
                resolved.push(PreparedPackageSpec::from_source(
                    spec.clone(),
                    pkg_name,
                    manifest_spec,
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
                let downloaded =
                    github_source::download_github_archive_to_file(&resolved_git.archive_url, None)
                        .await?;
                let pkg_name = tokio::task::spawn_blocking(move || {
                    read_package_name_from_tarball_file(downloaded.file.path())
                })
                .await
                .map_err(|error| {
                    LpmError::Internal(format!(
                        "GitHub archive manifest inspect task panicked: {error}"
                    ))
                })??;
                resolved.push(PreparedPackageSpec::from_source(
                    spec.clone(),
                    pkg_name,
                    manifest_spec,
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
) -> Vec<PreparedPackageSpec> {
    if invocation_dir == target_manifest_dir {
        return specs.to_vec();
    }
    specs
        .iter()
        .map(|spec| {
            let crate::save_spec::UserSaveIntent::Source(ref manifest_spec) = spec.intent else {
                return spec.clone();
            };
            let (prefix, raw_path) = if let Some(rest) = manifest_spec.strip_prefix("file:") {
                ("file", rest)
            } else if let Some(rest) = manifest_spec.strip_prefix("link:") {
                ("link", rest)
            } else {
                return spec.clone();
            };
            let rebased = manifest_relative_path(invocation_dir, target_manifest_dir, raw_path);
            let mut updated = spec.clone();
            updated.intent =
                crate::save_spec::UserSaveIntent::Source(format!("{prefix}:{rebased}"));
            updated
        })
        .collect()
}

fn manifest_relative_path(
    invocation_dir: &Path,
    target_manifest_dir: &Path,
    raw_path: &str,
) -> String {
    let raw = Path::new(raw_path);
    if raw.is_absolute() || invocation_dir == target_manifest_dir {
        return raw_path.to_string();
    }
    let abs_target = normalize_lexical_path(&invocation_dir.join(raw));
    let abs_base = normalize_lexical_path(target_manifest_dir);
    relative_path_between(&abs_base, &abs_target)
        .map_or_else(|| raw_path.to_string(), |rel| path_to_posix_string(&rel))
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
pub(super) fn read_package_name_from_tarball_file(path: &Path) -> Result<String, LpmError> {
    let text =
        lpm_extractor::read_root_package_json_from_tarball_file(path, MAX_ARCHIVE_MANIFEST_BYTES)?;
    let doc: serde_json::Value = serde_json::from_str(lpm_common::strip_utf8_bom_str(&text))
        .map_err(|error| {
            LpmError::PackageJson(format!(
                "invalid package.json inside tarball {}: {error}",
                path.display()
            ))
        })?;
    let name = doc
        .get("name")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            LpmError::PackageJson(format!(
                "package.json inside tarball {} is missing a valid `name` field",
                path.display()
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
            false,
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

        let link_tgz_err =
            resolve_cli_package_specs(&client, &app, &app, &["link:./bundle.tgz".into()], false)
                .await
                .unwrap_err();
        assert_eq!(link_tgz_err.error_code(), "usage");
    }
}
