use super::*;
use lpm_resolver::NpmVersion;
use lpm_resolver::ranges::NpmRange;
use std::collections::BTreeMap;

pub(in crate::install) struct PeerReplayContext<'a> {
    pub client: &'a RegistryClient,
    pub route_table: &'a RouteTable,
    pub offline: bool,
    pub project_dir: &'a Path,
    pub lpm_root: &'a lpm_common::LpmRoot,
    pub store_version: lpm_store::StoreVersion,
    pub package_extensions: &'a lpm_resolver::PackageExtensionSet,
    pub overrides: &'a lpm_resolver::OverrideSet,
    pub removed_peers: &'a BTreeMap<lpm_common::PackageInstanceId, Vec<String>>,
}

#[derive(serde::Deserialize)]
struct PeerManifest {
    #[serde(default, rename = "peerDependencies")]
    requirements: BTreeMap<String, String>,
    #[serde(default, rename = "peerDependenciesMeta")]
    metadata: BTreeMap<String, PeerMetadata>,
}

#[derive(serde::Deserialize)]
struct PeerMetadata {
    #[serde(default)]
    optional: bool,
}

pub(in crate::install) async fn enforce_replayed_peer_dependencies(
    packages: &[InstallPackage],
    root: &lpm_workspace::PackageJson,
    context: PeerReplayContext<'_>,
) -> Result<(), LpmError> {
    let rules = match root.lpm.as_ref() {
        Some(config) => CompiledPeerRules::compile(
            &config.peer_dependency_rules.ignore_missing,
            &config.peer_dependency_rules.allowed_versions,
            &config.peer_dependency_rules.allow_any,
        )
        .map_err(|error| {
            LpmError::PackageJson(format!("invalid lpm.peerDependencyRules: {error}"))
        })?,
        None => CompiledPeerRules::default(),
    };
    let by_instance: HashMap<_, _> = packages
        .iter()
        .filter_map(|package| package.instance_id.map(|id| (id, package)))
        .collect();
    let store = PackageStore::from_root(context.lpm_root);
    let store_v2 = context.store_version.uses_virtual_store().then(|| {
        lpm_store::v2::Store::from_lpm_root_for_version(context.lpm_root, context.store_version)
    });
    let mut tag_metadata = HashMap::new();
    let mut warnings = Vec::new();
    let linked_member_dirs =
        workspace::linked_member_dirs_for_packages(context.project_dir, packages);
    for consumer in packages {
        // A `link:` folder or a linked workspace member resolves its own
        // peers from its own `node_modules`.
        if consumer.is_link_source()
            || consumer
                .linked_member_dir(context.project_dir, &linked_member_dirs)
                .is_some()
        {
            continue;
        }
        let source = consumer
            .source_kind()
            .map_err(|error| LpmError::PeerDependency(error.to_string()))?;
        let source_backed = !matches!(source, lpm_lockfile::Source::Registry { .. });
        let (directory, path, bytes) = match (&store_v2, source) {
            (_, lpm_lockfile::Source::Directory { .. } | lpm_lockfile::Source::Link { .. })
            | (None, _) => {
                let directory = consumer.store_path_or_err(&store, context.project_dir, None)?;
                let path = directory.join("package.json");
                let bytes =
                    lpm_common::read_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
                        .map_err(|error| {
                            LpmError::PeerDependency(format!(
                                "cannot validate peers from {}: {error}",
                                path.display()
                            ))
                        })?;
                (directory, path, bytes)
            }
            (Some(store), _) => {
                let integrity = consumer.integrity.as_deref().ok_or_else(|| {
                    LpmError::PeerDependency(format!(
                        "cannot validate peers for {}@{} without package integrity",
                        consumer.name, consumer.version
                    ))
                })?;
                store.with_resolved_object_dir(integrity, |directory| {
                    let path = directory.join("package.json");
                    let bytes =
                        lpm_common::read_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
                            .map_err(|error| {
                                LpmError::PeerDependency(format!(
                                    "cannot validate peers from {}: {error}",
                                    path.display()
                                ))
                            })?;
                    Ok::<_, LpmError>((directory.to_path_buf(), path, bytes))
                })??
            }
        };
        let invalid = |error: String| {
            LpmError::PeerDependency(format!(
                "cannot validate peers from {}: {error}",
                path.display()
            ))
        };
        let bytes = lpm_common::strip_utf8_bom_bytes(&bytes);
        let mut manifest: PeerManifest =
            serde_json::from_slice(bytes).map_err(|error| invalid(error.to_string()))?;
        let mut optional_meta: Option<BTreeMap<String, bool>> = None;
        if !source_backed && !context.package_extensions.is_empty() {
            let canonical = lpm_resolver::CanonicalKey::from_dep_name(&consumer.name);
            if context.package_extensions.has_rules_for(&canonical)
                && let Ok(version) = NpmVersion::parse(&consumer.version)
            {
                let mut meta: BTreeMap<String, bool> = std::mem::take(&mut manifest.metadata)
                    .into_iter()
                    .map(|(name, entry)| (name, entry.optional))
                    .collect();
                context.package_extensions.apply_to_peer_manifest(
                    &canonical,
                    &version,
                    &mut manifest.requirements,
                    &mut meta,
                );
                optional_meta = Some(meta);
            }
        }
        let source_specs = if source_backed {
            let value =
                serde_json::from_slice(bytes).map_err(|error| invalid(error.to_string()))?;
            source_resolution::source_dep_specs_from_value(&directory, &value)?
                .into_iter()
                .filter(|spec| spec.role == SourceDepRole::Peer)
                .map(|spec| (spec.local_name.clone(), spec))
                .collect::<HashMap<_, _>>()
        } else {
            HashMap::new()
        };
        let removed_for_consumer = consumer
            .instance_id
            .and_then(|id| context.removed_peers.get(&id));
        let mut parsed_consumer_version: Option<Option<NpmVersion>> = None;
        for (local_name, raw_spec) in manifest.requirements {
            let optional = optional_meta.as_ref().map_or_else(
                || {
                    manifest
                        .metadata
                        .get(&local_name)
                        .is_some_and(|entry| entry.optional)
                },
                |meta| meta.get(&local_name).copied().unwrap_or(false),
            );
            let source_spec = source_specs.get(&local_name);
            let spec = source_spec.map_or(raw_spec.as_str(), |spec| spec.raw_spec.as_str());
            let normalized =
                lpm_resolver::normalize_jsr_dependency(&local_name, spec).map_err(|error| {
                    invalid(format!(
                        "peer `{local_name}` has invalid spec '{}': {}",
                        lpm_resolver::spec_without_url_secrets(spec),
                        error.reason(),
                    ))
                })?;
            let spec = normalized.as_deref().unwrap_or(spec);
            let alias = lpm_resolver::ranges::parse_npm_alias(spec);
            let (target_name, range_text) =
                alias.as_ref().map_or((local_name.as_str(), spec), |alias| {
                    (alias.target.as_str(), alias.range.as_str())
                });
            if !source_backed
                && context.overrides.has_removals()
                && context.overrides.may_match_package(target_name)
            {
                let consumer_version = parsed_consumer_version
                    .get_or_insert_with(|| NpmVersion::parse(&consumer.version).ok());
                let persisted_removal_authorized = removed_for_consumer
                    .is_some_and(|peers| peers.iter().any(|p| p == &local_name))
                    && context.overrides.has_any_removal_matching(
                        target_name,
                        Some(&consumer.name),
                        consumer_version.as_ref(),
                    );
                if persisted_removal_authorized
                    || context
                        .overrides
                        .find_unconditional_removal(
                            target_name,
                            Some(&consumer.name),
                            consumer_version.as_ref(),
                        )
                        .is_some()
                {
                    continue;
                }
            }
            let parsed = match source_spec {
                Some(spec) => source_resolution::local_source_peer_range(spec),
                None => NpmRange::parse_registry_spec(range_text).map(Some),
            };
            let range = match parsed {
                Ok(range) => range,
                Err(_) if optional => continue,
                Err(error) => return Err(invalid(error)),
            };
            let source_identity_only = source_spec.is_some_and(|spec| {
                matches!(spec.kind, DepKind::FileDir | DepKind::Link | DepKind::Git)
            });
            let provider = consumer
                .peer_targets
                .get(&local_name)
                .and_then(|id| by_instance.get(id).copied())
                .filter(|provider| source_identity_only || provider.name == target_name);
            if let Some(provider) = provider {
                if source_spec.is_some_and(|spec| !matches!(spec.kind, DepKind::Registry))
                    && !source_peer_matches(
                        spec,
                        target_name,
                        &directory,
                        &provider.source,
                        context.project_dir,
                    )?
                {
                    return Err(invalid(format!(
                        "peer {local_name} has a locked provider from a different source than {spec}"
                    )));
                }
                let version = NpmVersion::parse(&provider.version).ok();
                if rules.allow_any_matches(&local_name)
                    || version.as_ref().is_some_and(|version| {
                        NpmVersion::parse(&consumer.version).is_ok_and(|consumer_version| {
                            rules.allowed_versions_satisfies(
                                &consumer.name,
                                &consumer_version,
                                &local_name,
                                version,
                            )
                        })
                    })
                {
                    continue;
                }
                let needs_prerelease_only_check = range.as_ref().is_some_and(|r| {
                    (r.is_wildcard() || r.is_latest_tag())
                        && version.as_ref().is_some_and(NpmVersion::is_prerelease)
                });
                let dist_tag = range.as_ref().and_then(NpmRange::dist_tag);
                let (tagged_version, prerelease_only_latest) = if dist_tag.is_some()
                    || needs_prerelease_only_check
                {
                    if !tag_metadata.contains_key(target_name) {
                        let route = context.route_table.route_for_package(target_name);
                        let metadata = if context.offline {
                            context
                                .client
                                .cached_package_metadata(target_name, &route)
                                .await
                        } else if target_name.starts_with("@lpm.dev/") {
                            match lpm_common::PackageName::parse(target_name) {
                                Ok(name) => context
                                    .client
                                    .get_package_metadata(&name)
                                    .await
                                    .ok()
                                    .map(Arc::new),
                                Err(error) => {
                                    if dist_tag.is_some() {
                                        return Err(invalid(error.to_string()));
                                    }
                                    None
                                }
                            }
                        } else {
                            context
                                .client
                                .get_npm_metadata_routed(target_name, route)
                                .await
                                .ok()
                                .map(Arc::new)
                        };
                        if let Some(metadata) = metadata {
                            tag_metadata.insert(target_name.to_owned(), metadata);
                        } else if let Some(tag) = dist_tag {
                            return Err(invalid(format!(
                                "strict-peer-dependencies cannot validate peer {local_name} tag `{tag}` offline: fresh registry metadata is unavailable"
                            )));
                        }
                    }
                    if let Some(metadata) = tag_metadata.get(target_name) {
                        let tagged = if let Some(tag) = dist_tag {
                            let raw = if tag == "latest" {
                                metadata.latest_version_tag()
                            } else {
                                metadata.dist_tags.get(tag).map(String::as_str)
                            };
                            raw.map(NpmVersion::parse).transpose().map_err(invalid)?
                        } else {
                            None
                        };
                        let prerelease_only = if needs_prerelease_only_check {
                            let has_stable = metadata.versions.keys().any(|v| {
                                NpmVersion::parse(v).is_ok_and(|parsed| !parsed.is_prerelease())
                            });
                            if has_stable {
                                Some(Err(()))
                            } else {
                                let latest = metadata
                                    .latest_version_tag()
                                    .and_then(|v| NpmVersion::parse(v).ok());
                                Some(Ok(latest))
                            }
                        } else {
                            None
                        };
                        (tagged, prerelease_only)
                    } else {
                        (None, None)
                    }
                } else {
                    (None, None)
                };
                if range.as_ref().is_none_or(|range| {
                    version.as_ref().is_some_and(|version| {
                        range.satisfies_with_dist_tag(version, tagged_version.as_ref())
                            || (needs_prerelease_only_check
                                && match &prerelease_only_latest {
                                    Some(Ok(latest)) => {
                                        latest.as_ref().is_none_or(|l| version <= l)
                                    }
                                    Some(Err(())) => false,
                                    None => true,
                                })
                    })
                }) {
                    continue;
                }
            } else if optional || rules.ignore_missing_matches(&local_name) {
                continue;
            }
            warnings.push(PeerWarning {
                package: consumer.name.clone(),
                version: consumer.version.clone(),
                peer: local_name.clone(),
                target: target_name.to_owned(),
                required_range: range_text.to_owned(),
                resolved_version: provider.map(|provider| provider.version.clone()),
                optional,
            });
        }
    }
    warnings.sort_by(|a, b| {
        a.package
            .cmp(&b.package)
            .then(a.version.cmp(&b.version))
            .then(a.peer.cmp(&b.peer))
    });
    match strict_peer_dependency_error(&warnings, &[]) {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn source_peer_matches(
    spec: &str,
    peer_name: &str,
    consumer_dir: &Path,
    provider_source: &str,
    project_dir: &Path,
) -> Result<bool, LpmError> {
    use lpm_lockfile::Source;
    use lpm_resolver::Specifier;
    let requested = Specifier::parse(spec).map_err(|error| {
        LpmError::PeerDependency(format!(
            "peer `{peer_name}` has invalid spec '{}': {}",
            lpm_resolver::spec_without_url_secrets(spec),
            error.reason(),
        ))
    })?;
    let provider = Source::parse(provider_source)
        .map_err(|error| LpmError::PeerDependency(error.to_string()))?;
    // A link and a copy of one folder are different packages, so each
    // protocol takes only its own kind of provider.
    match (requested, provider) {
        (Specifier::File { path }, Source::Directory { path: provider }) => {
            Ok(consumer_dir.join(path).canonicalize()?
                == project_dir.join(provider).canonicalize()?)
        }
        (Specifier::Link { path }, Source::Link { path: provider }) => {
            Ok(link_folder_path(&consumer_dir.join(path))
                == link_folder_path(&project_dir.join(provider)))
        }
        // The installing project's workspace answers a `workspace:` peer, as
        // it did when the install resolved it, from the member's folder or
        // its publish directory.
        (Specifier::Workspace(raw), Source::Directory { path: provider }) => {
            let full_spec = format!("workspace:{raw}");
            let target_name = lpm_workspace::parse_workspace_protocol(peer_name, &full_spec)
                .map_or(peer_name, |(target, _)| target);
            let workspace = crate::workspace_discovery_cache::discover_workspace(project_dir)
                .map_err(|error| LpmError::Workspace(error.to_string()))?;
            let members = workspace::workspace_member_index(workspace.as_ref())?;
            let Some(member) = members.named(target_name) else {
                return Ok(false);
            };
            let Ok(provider) = project_dir.join(provider).canonicalize() else {
                return Ok(false);
            };
            Ok([&member.package_dir, &member.source_dir]
                .into_iter()
                .any(|dir| dir.canonicalize().is_ok_and(|dir| dir == provider)))
        }
        // A `link:` peer on a workspace member is answered by the member
        // the installing project's workspace links, which its row records
        // by its folder; a copy of any other folder is no link.
        (Specifier::Link { path }, Source::Directory { path: provider }) => {
            let canonical = crate::workspace_discovery_cache::canonicalize_cached;
            let (Ok(provider), Ok(peer_folder)) = (
                canonical(&project_dir.join(provider)),
                canonical(&consumer_dir.join(path)),
            ) else {
                return Ok(false);
            };
            let workspace = crate::workspace_discovery_cache::discover_workspace(project_dir)
                .map_err(|error| LpmError::Workspace(error.to_string()))?;
            let members = workspace::workspace_member_index(workspace.as_ref())?;
            Ok(members.members().iter().any(|member| {
                let dirs = [&member.package_dir, &member.source_dir].map(|dir| canonical(dir).ok());
                let names = |folder: &PathBuf| dirs.iter().flatten().any(|dir| dir == folder);
                names(&provider) && names(&peer_folder)
            }))
        }
        (Specifier::Git { url, refspec }, Source::Git { url: provider }) => Ok(
            lockfile::locked_github_source_matches_request(&provider, &url, refspec.as_deref()),
        ),
        _ => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::source_peer_matches;
    use std::path::Path;

    #[test]
    fn an_invalid_peer_spec_is_named_without_its_url_secrets() {
        let error = source_peer_matches(
            "github:lpm-test-user:lpm-test-secret@example.invalid/x",
            "provider",
            Path::new("."),
            "git+https://github.com/example/provider.git",
            Path::new("."),
        )
        .unwrap_err();

        let message = error.to_string();
        assert!(
            message.contains("peer `provider` has invalid spec '…'"),
            "{message}"
        );
        for secret in ["lpm-test-user", "lpm-test-secret"] {
            assert!(!message.contains(secret), "{message}");
        }
    }

    #[test]
    fn a_link_peer_matches_a_folder_that_does_not_exist_yet_and_no_copy_or_link_swaps_in() {
        let dir = tempfile::tempdir().unwrap();
        let copied = dir.path().join("copied");
        std::fs::create_dir_all(&copied).unwrap();
        std::fs::create_dir_all(dir.path().join("shared")).unwrap();
        let matches = |spec: &str, provider: &str| {
            source_peer_matches(spec, "peer", &copied, provider, dir.path()).unwrap()
        };

        assert!(matches("link:../later", "link+later"));
        assert!(matches("link:../shared", "link+./shared"));
        assert!(matches("file:../shared", "directory+./shared"));
        assert!(!matches("file:../shared", "link+./shared"));
        assert!(!matches("link:../shared", "directory+./shared"));
    }

    #[test]
    fn a_workspace_peer_matches_the_installing_projects_member_from_any_folder() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"ws","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        for (path, manifest) in [
            ("packages/app", r#"{"name":"app","version":"1.0.0"}"#),
            (
                "packages/lib",
                r#"{"name":"lib","version":"1.0.0","publishConfig":{"directory":"dist"}}"#,
            ),
            ("packages/lib/dist", r#"{"name":"lib","version":"1.0.0"}"#),
            ("vendor/copied", r#"{"name":"copied","version":"1.0.0"}"#),
        ] {
            std::fs::create_dir_all(root.join(path)).unwrap();
            std::fs::write(root.join(path).join("package.json"), manifest).unwrap();
        }
        let app = root.join("packages/app");
        let copied = root.join("vendor/copied");

        assert!(
            source_peer_matches("workspace:*", "lib", &copied, "directory+../lib/dist", &app)
                .unwrap(),
            "the copied folder outside the members' globs peers on app's lib, through its publish directory"
        );
        assert!(
            !source_peer_matches(
                "workspace:*",
                "lib",
                &copied,
                "directory+../../vendor/copied",
                &app
            )
            .unwrap()
        );
    }

    #[test]
    fn a_link_peer_matches_the_installing_projects_member_and_no_copy_of_another_folder() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"ws","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        for (path, manifest) in [
            ("packages/app", r#"{"name":"app","version":"1.0.0"}"#),
            ("packages/lib", r#"{"name":"lib","version":"1.0.0"}"#),
            ("vendor/copied", r#"{"name":"copied","version":"1.0.0"}"#),
        ] {
            std::fs::create_dir_all(root.join(path)).unwrap();
            std::fs::write(root.join(path).join("package.json"), manifest).unwrap();
        }
        let app = root.join("packages/app");
        let copied = root.join("vendor/copied");

        assert!(
            source_peer_matches(
                "link:../../packages/lib",
                "lib",
                &copied,
                "directory+../lib",
                &app
            )
            .unwrap()
        );
        assert!(
            !source_peer_matches(
                "link:../../vendor/copied",
                "copied",
                &copied,
                "directory+../../vendor/copied",
                &app
            )
            .unwrap(),
            "a copy of a folder that is no member answers no link"
        );
        assert!(
            !source_peer_matches(
                "link:../../packages/lib",
                "lib",
                &copied,
                "directory+../app",
                &app
            )
            .unwrap(),
            "another member answers no link to lib"
        );
    }

    #[test]
    fn git_peer_replay_preserves_repository_and_pinned_commit_identity() {
        let commit = "a".repeat(40);
        let other_commit = "b".repeat(40);
        let source = format!("git+https://github.com/example/provider.git#{commit}");
        for request in [
            "github:example/provider".to_string(),
            format!("github:example/provider#{commit}"),
        ] {
            assert!(
                source_peer_matches(
                    &request,
                    "provider",
                    Path::new("."),
                    &source,
                    Path::new(".")
                )
                .unwrap()
            );
        }
        for request in [
            "github:example/other".to_string(),
            format!("github:example/provider#{other_commit}"),
        ] {
            assert!(
                !source_peer_matches(
                    &request,
                    "provider",
                    Path::new("."),
                    &source,
                    Path::new(".")
                )
                .unwrap()
            );
        }
    }
}
