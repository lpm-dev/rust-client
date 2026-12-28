use super::project::PackageManager;
use crate::{install_ui, output};
use futures::{StreamExt, TryStreamExt};
use lpm_common::{LpmError, PackageName};
use lpm_registry::{RegistryClient, RouteTable};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub(super) struct DependencyRequirement {
    pub name: String,
    pub spec: String,
    pub section: String,
    pub inserted: bool,
}

/// Whether an add wrote a new package.json entry or changed one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DependencyChange {
    Added,
    /// A new range, or a move to another section.
    Updated,
}

/// A package.json entry an add wrote, as it now stands.
#[derive(Debug, Clone)]
pub(super) struct WrittenDependency {
    pub name: String,
    pub spec: String,
    pub section: &'static str,
    pub change: DependencyChange,
}

/// A dependency `lpm add` plans to install, and whether the package needs
/// it to run or only to develop.
#[derive(Debug, Clone)]
pub(super) struct PlannedDependency {
    pub name: String,
    pub intent: crate::save_spec::UserSaveIntent,
    pub kind: lpm_source_config::DependencyKind,
}

/// What the project's source packages record about its dependencies, which
/// decides what an add may change.
pub(super) struct DependencyOwnership<'a> {
    /// Entries this package inserted, unchanged since, that no other source
    /// package inserted too.
    pub owned: &'a HashMap<String, crate::added_sources_state::AddedSourceDependency>,
    /// Names another source package's record lists, whoever inserted them.
    pub held_by_others: HashSet<String>,
    /// Entries another source package inserted into `devDependencies`, with
    /// the specification it wrote.
    pub placed_dev_by_others: HashMap<String, String>,
}

pub(super) struct DependencyOutcome {
    pub requirements: Vec<DependencyRequirement>,
    /// The entries the add wrote to package.json.
    pub written: Vec<WrittenDependency>,
    /// The install that delivered the dependencies, when one ran.
    pub completion: crate::commands::install::InstallCompletion,
    /// Entries other source packages' records list that now read
    /// differently: every record that lists one follows it.
    pub moved: Vec<MovedDependency>,
    /// Entries this package owned that it removed, as the project has its
    /// own entry for the package in the section it now wants.
    pub yielded: Vec<super::plan::RemovedDependency>,
    /// Whether `handle_dependencies` actually invoked `refresh_dependency_install`.
    pub ran_install: bool,
}

/// A package.json entry other source packages rely on, as an add left it.
#[derive(Debug, Clone)]
pub(super) struct MovedDependency {
    pub name: String,
    pub spec: String,
    pub section: &'static str,
}

/// Collect every dependency the source package would install into the
/// consumer's `package.json`, in stable insertion order with duplicates
/// removed.
///
/// Mirrors the install path in [`handle_dependencies`]:
///
/// 1. Take what `lpm.config.json` declares for the answers: its
///    `dependencies` and `devDependencies` maps, then the lists of each
///    file rule that `delivering_rules` says copies at least one file.
/// 2. When `lpm.config.json` declares no dependencies anywhere, fall back
///    to the package's own `package.json#dependencies + peerDependencies`.
///    This is the legacy path for source packages that ship a plain
///    `package.json` rather than a config-driven manifest.
///
/// `@lpm.dev/*` entries flow through unchanged: source-package deps
/// install identically regardless of whether they resolve through npm,
/// a private registry, or lpm.dev. Auth and access checks happen when
/// the selected package manager (`--pm`) runs its install step; we
/// don't pre-filter here.
///
/// Used by both [`handle_dependencies`] (the actual installer) and
/// [`count_dependencies`] (the dry-run / `--no-install-deps` UX) so the
/// preview, the skip-count message, and the install all walk the same
/// list. Without this shared spine, a config-aware package whose
/// `lpm.config.json#dependencies` was empty but whose `package.json`
/// carried real deps would silently disagree across the three surfaces.
pub(super) fn collect_source_pkg_deps(
    config: &lpm_source_config::SourceConfig,
    selection: &lpm_source_config::Selection<'_>,
    delivering_rules: &[bool],
    extract_dir: &Path,
) -> Result<Vec<PlannedDependency>, LpmError> {
    // Each entry is parsed once. Dedup is by parsed name, not the raw entry
    // string, so `["react", "react@^18"]` collapses to one entry: the first
    // declaration sets the range, and a package any declaration needs at
    // runtime goes to `dependencies`.
    let mut deps: Vec<PlannedDependency> = Vec::new();
    let mut index_by_name: HashMap<String, usize> = HashMap::new();
    let mut push = |raw: &str, kind: lpm_source_config::DependencyKind| -> Result<(), LpmError> {
        let (name, intent) = crate::save_spec::parse_save_intent(raw)
            .map_err(|error| error.into_error(LpmError::SourcePackage))?;
        if matches!(intent, crate::save_spec::UserSaveIntent::Workspace(_)) {
            return Err(LpmError::SourcePackage(format!(
                "source-package dependencies must use registry specifications, not workspace: selectors: {}",
                lpm_common::sanitize_terminal_inline(raw)
            )));
        }
        match index_by_name.get(&name) {
            Some(&index) => {
                if kind == lpm_source_config::DependencyKind::Runtime {
                    deps[index].kind = kind;
                }
            }
            None => {
                index_by_name.insert(name.clone(), deps.len());
                deps.push(PlannedDependency { name, intent, kind });
            }
        }
        Ok(())
    };

    // 1. What lpm.config.json declares: its maps, and the rules that
    //    deliver files.
    for declared in
        selection.dependencies(|index| delivering_rules.get(index).copied().unwrap_or(false))
    {
        push(declared.spec, declared.kind)?;
    }

    // 2. Legacy fallback: package's own `package.json` deps + peerDeps.
    //    Fires only when lpm.config.json declares no dependencies anywhere.
    //    A declared-but-unmatched declaration is a deliberate "no deps for
    //    this configuration" signal from the author, not a request to fall
    //    back.
    //
    //    The package's `package.json` already carries explicit version
    //    ranges per the npm spec (`{"react": "^18"}`). Reconstruct each
    //    entry as `name@range` and push it through the same parser so
    //    the downstream save-spec logic preserves it verbatim.
    if !config.declares_dependencies() {
        let pkg_json_path = extract_dir.join("package.json");
        if let Ok(content) = lpm_common::read_text_file_capped(
            &pkg_json_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) && let Ok(doc) = serde_json::from_str::<serde_json::Value>(&content)
        {
            for section in ["dependencies", "peerDependencies"] {
                if let Some(map) = doc.get(section).and_then(|d| d.as_object()) {
                    for (name, version) in map {
                        let raw = match version.as_str() {
                            Some(v) if !v.is_empty() => format!("{name}@{v}"),
                            _ => name.clone(),
                        };
                        push(&raw, lpm_source_config::DependencyKind::Runtime)?;
                    }
                }
            }
        }
    }

    Ok(deps)
}

/// Count how many dependencies would be installed without actually installing them.
///
/// Returns `collect_source_pkg_deps(...).len()` so dry-run preview and
/// `--no-install-deps` skip-count agree with the install path.
#[cfg(test)]
fn count_dependencies(
    config: &lpm_source_config::SourceConfig,
    selection: &lpm_source_config::Selection<'_>,
    delivering_rules: &[bool],
    extract_dir: &Path,
) -> Result<usize, LpmError> {
    Ok(collect_source_pkg_deps(config, selection, delivering_rules, extract_dir)?.len())
}

/// Reject dependency installation when the project has no package manifest.
pub(super) fn preflight_no_manifest_with_deps(
    project_dir: &Path,
    no_install_deps: bool,
    planned_dependency_count: usize,
) -> Result<(), LpmError> {
    if no_install_deps {
        return Ok(());
    }
    if project_dir.join("package.json").exists() {
        return Ok(());
    }
    if planned_dependency_count == 0 {
        return Ok(());
    }

    Err(LpmError::ProjectFile(
        "this source package declares dependencies, but the project has no \
         `package.json` to record them in.\n\n  \
         Run `lpm init` (or `npm init -y`) first to create a manifest, \
         then re-run `lpm add`.\n\n  \
         To copy the source files without installing the declared dependencies, \
         pass `--no-install-deps` and resolve the imports yourself."
            .to_string(),
    ))
}

/// Compute the version spec to write into the consumer's `package.json`
/// for each collected source-package dependency.
///
/// Pure function over already-resolved metadata so it can be unit-tested
/// without spinning up a registry client. The orchestration (network
/// fetch, intent collection) lives in `handle_dependencies`.
///
/// Author-controlled specs (`Exact` / `Range` / `Wildcard` / `Workspace`)
/// short-circuit through [`crate::save_spec::decide_saved_dependency_spec`]
/// without touching `resolved_latest`. Bare names and dist-tags require
/// a resolved `Version`, which the caller fetched first; a missing one is
/// an internal error, raised before anything is written.
fn build_save_decisions(
    entries: &[(String, crate::save_spec::UserSaveIntent)],
    resolved_latest: &HashMap<String, lpm_semver::Version>,
    save_config: crate::save_spec::SaveConfig,
) -> Result<Vec<(String, String)>, LpmError> {
    // Sentinel never read for direct intents (Wildcard/Workspace/Exact/
    // Range), which short-circuit before `decide_saved_dependency_spec` touches
    // `resolved`). Using a real-but-fake Version keeps the function
    // signature simple — alternative is a duplicate split in this loop.
    let sentinel = lpm_semver::Version::parse("0.0.0").expect("0.0.0 is a valid Version");

    let mut out = Vec::with_capacity(entries.len());
    for (name, intent) in entries {
        let resolved = match intent {
            crate::save_spec::UserSaveIntent::Bare
            | crate::save_spec::UserSaveIntent::DistTag(_) => {
                resolved_latest.get(name).ok_or_else(|| {
                    LpmError::Internal(format!(
                        "no resolved version for source-package dependency '{name}'; every bare \
                         or dist-tag dependency is resolved before its saved specification is chosen"
                    ))
                })?
            }
            _ => &sentinel,
        };
        let decision = crate::save_spec::decide_saved_dependency_spec(
            intent,
            resolved,
            crate::save_spec::SaveFlags::default(),
            save_config,
        );
        out.push((name.clone(), decision.spec_to_write));
    }
    Ok(out)
}

async fn fetch_npm_source_dependency_metadata(
    client: &RegistryClient,
    name: &str,
    route: &lpm_registry::UpstreamRoute,
    resolver_policy: &lpm_resolver::ResolverPolicy,
) -> Result<lpm_registry::PackageMetadata, LpmError> {
    let mut metadata = client
        .get_npm_metadata_routed(name, route.clone())
        .await
        .map_err(|error| {
            unresolved_source_dependency(
                error,
                name,
                format_args!(
                    "could not resolve '{name}' against the registry. The package may not exist \
                     there or your authentication may not grant access. Pin an explicit version \
                     (for example, \"{name}@^1.0\") in lpm.config.json#dependencies."
                ),
            )
        })?;
    crate::release_age_selection::hydrate_release_times_if_needed(
        client,
        &mut metadata,
        resolver_policy,
        crate::release_age_selection::ReleaseTimeMetadataSource::Routed(route),
    )
    .await?;
    Ok(metadata)
}

/// The version a bare name (`tag` "latest") or a dist-tag selects under the
/// project's release-age policy.
fn resolve_source_dependency_version(
    metadata: &lpm_registry::PackageMetadata,
    tag: &str,
    policy: &lpm_resolver::ResolverPolicy,
) -> Result<String, LpmError> {
    if tag == "latest" {
        crate::release_age_selection::latest_allowed_version_or_policy_error(metadata, policy)
    } else {
        crate::release_age_selection::resolve_version_spec_with_policy(metadata, tag, policy)
    }
}

/// Handle npm/LPM dependencies from lpm.config.json.
///
/// Source-package deps install identically regardless of registry origin
/// — npm, private, or `@lpm.dev/*` all flow through `package.json` ➜
/// install via the selected package manager (`--pm`). Auth and access
/// checks happen at the install step, not here.
///
/// Save-spec policy mirrors `lpm install`:
/// - Author-provided ranges (`"react@^18"`, `"lodash@4.17.21"`) are
///   preserved verbatim.
/// - Bare names (`"react"`) and dist-tags (`"react@latest"`) resolve
///   against the registry under the project's release-age policy; the
///   resolved version flows into the user's project save-policy default —
///   typically `^resolved`, or whatever
///   `~/.lpm/config.toml > save-prefix|save-exact` says.
/// - Resolution is **per-package routed** through `RouteTable` so
///   `.npmrc`-declared private registries, the LPM Worker, and the
///   public npm registry all work for bare/dist-tag entries. Mirrors
///   the resolver walker's three-arm dispatch.
/// - Resolution **fails the whole call** before mutating
///   `package.json`. Without this fail-fast posture, a stuck resolve
///   would leave the manifest with stranded entries that the trailing
///   install can't recover.
///
/// **Rollback ownership lives at the caller** ([`run`]). The
/// `ManifestTransaction` snapshot opens before file copy, dependency
/// mutation, and the bare-imports notice, so failures roll back source
/// files alongside the manifest + lockfiles. This function therefore does
/// not own a tx of its own — every error path returns `Err`, which
/// the caller's `?` propagates and the caller's tx Drops.
///
/// `effective_pm` is pre-resolved at the call site (handles
/// `--pm auto`), so this function doesn't re-run detection.
#[expect(
    clippy::too_many_arguments,
    reason = "dependency delivery requires explicit registry, policy, output, and install context"
)]
pub(super) async fn handle_dependencies(
    client: &RegistryClient,
    route_table: &RouteTable,
    project_dir: &Path,
    entries: &[PlannedDependency],
    ownership: &DependencyOwnership<'_>,
    _ecosystem: &str,
    _yes: bool,
    json_output: bool,
    no_engine_strict: bool,
    lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference,
    effective_pm: PackageManager,
    transaction: &mut crate::manifest_tx::ManifestTransaction,
    firewall_bypass_report: &std::sync::Arc<crate::commands::install::FirewallBypassReport>,
) -> Result<DependencyOutcome, LpmError> {
    if entries.is_empty() {
        return Ok(DependencyOutcome {
            requirements: Vec::new(),
            written: Vec::new(),
            completion: crate::commands::install::InstallCompletion::confirmed(),
            moved: Vec::new(),
            yielded: Vec::new(),
            ran_install: false,
        });
    }

    if !json_output {
        install_ui::phase("Installing declared dependencies");
    }

    let pkg_json_path = project_dir.join("package.json");
    let content = match lpm_common::read_text_file_capped(
        &pkg_json_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(content) => content,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => {
            output::warn(
                "no package.json found -- dependencies not installed. Run `lpm install` manually.",
            );
            return Ok(DependencyOutcome {
                requirements: Vec::new(),
                written: Vec::new(),
                completion: crate::commands::install::InstallCompletion::confirmed(),
                moved: Vec::new(),
                yielded: Vec::new(),
                ran_install: false,
            });
        }
        Err(e) => {
            return Err(LpmError::PackageJson(format!(
                "failed to read package.json: {e}"
            )));
        }
    };
    let mut doc: serde_json::Value = serde_json::from_str(&content)
        .map_err(|e| LpmError::PackageJson(format!("failed to parse package.json: {e}")))?;

    enum PlannedEntry {
        RetainExisting {
            name: String,
            section: String,
            spec: String,
        },
        UpdateOwned {
            decision_index: usize,
            section: String,
            previous_spec: String,
            desired_section: &'static str,
            /// Another source package's record lists the entry.
            shared: bool,
        },
        InsertNew {
            decision_index: usize,
            section: &'static str,
        },
        /// Moves another source package's `devDependencies` entry, which
        /// this one needs at runtime, to `dependencies`, as it is.
        Promote { name: String, spec: String },
        /// Drops an entry this package owns where the project has its own
        /// entry in the section the package now wants.
        YieldToProject {
            name: String,
            section: String,
            spec: String,
            kept_section: &'static str,
            kept_spec: String,
            shared: bool,
        },
    }

    let mut planned = Vec::with_capacity(entries.len());
    let mut entries_needing_spec = Vec::with_capacity(entries.len());
    {
        let object = doc.as_object().ok_or_else(|| {
            LpmError::PackageJson("package.json root must be a JSON object".to_string())
        })?;
        for PlannedDependency { name, intent, kind } in entries {
            let existing = [
                "dependencies",
                "devDependencies",
                "optionalDependencies",
                "peerDependencies",
            ]
            .into_iter()
            .find_map(|section| {
                object
                    .get(section)
                    .and_then(serde_json::Value::as_object)
                    .and_then(|dependencies| dependencies.get(name))
                    .and_then(serde_json::Value::as_str)
                    .map(|spec| (section.to_string(), spec.to_string()))
            });
            let in_section = |section: &str| {
                object
                    .get(section)
                    .and_then(serde_json::Value::as_object)
                    .and_then(|dependencies| dependencies.get(name))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string)
            };
            // The entry this package placed, where its record says it put
            // it, unchanged since. Only the sections LPM writes count, so a
            // tampered record can't point the add at another field.
            let owned = ownership.owned.get(name).and_then(|previous| {
                let section = match previous.section.as_str() {
                    "dependencies" => "dependencies",
                    "devDependencies" => "devDependencies",
                    _ => return None,
                };
                in_section(section)
                    .filter(|spec| *spec == previous.spec)
                    .map(|spec| (section, spec))
            });
            if let Some((section, spec)) = owned {
                let shared = ownership.held_by_others.contains(name);
                // Another source package's files may need a shared entry
                // at runtime, so it never moves to devDependencies.
                let desired_section = if shared && section == "dependencies" {
                    "dependencies"
                } else {
                    kind.section()
                };
                if section != desired_section
                    && let Some(kept_spec) = in_section(desired_section)
                {
                    planned.push(PlannedEntry::YieldToProject {
                        name: name.clone(),
                        section: section.to_string(),
                        spec,
                        kept_section: desired_section,
                        kept_spec,
                        shared,
                    });
                } else {
                    let decision_index = entries_needing_spec.len();
                    entries_needing_spec.push((name.clone(), intent.clone()));
                    planned.push(PlannedEntry::UpdateOwned {
                        decision_index,
                        section: section.to_string(),
                        previous_spec: spec,
                        desired_section,
                        shared,
                    });
                }
                continue;
            }
            match existing {
                Some((section, spec)) => {
                    if *kind == lpm_source_config::DependencyKind::Runtime
                        && section == "devDependencies"
                        && ownership.placed_dev_by_others.get(name) == Some(&spec)
                    {
                        planned.push(PlannedEntry::Promote {
                            name: name.clone(),
                            spec,
                        });
                    } else {
                        planned.push(PlannedEntry::RetainExisting {
                            name: name.clone(),
                            section,
                            spec,
                        });
                    }
                }
                None => {
                    let decision_index = entries_needing_spec.len();
                    entries_needing_spec.push((name.clone(), intent.clone()));
                    planned.push(PlannedEntry::InsertNew {
                        decision_index,
                        section: kind.section(),
                    });
                }
            }
        }
    }

    let decisions = if entries_needing_spec.is_empty() {
        Vec::new()
    } else {
        let needs_metadata_fetch = entries_needing_spec.iter().any(|(_, intent)| {
            matches!(
                intent,
                crate::save_spec::UserSaveIntent::DistTag(_)
                    | crate::save_spec::UserSaveIntent::Bare
            )
        });
        let resolved = if needs_metadata_fetch {
            let resolver_policy = crate::release_age_selection::resolver_policy_for_project(
                project_dir,
                None,
                false,
                json_output,
            )?;

            // Bounded routed fetches retain per-package registry policy without
            // serializing metadata latency or retaining unbounded responses.
            const METADATA_CONCURRENCY: usize = 8;
            let resolver_policy = &resolver_policy;
            let resolved_pairs =
                futures::stream::iter(entries_needing_spec.iter().filter_map(|(name, intent)| {
                    let tag = match intent {
                        crate::save_spec::UserSaveIntent::DistTag(tag) => tag.as_str(),
                        crate::save_spec::UserSaveIntent::Bare => "latest",
                        _ => return None,
                    };
                    Some((name.as_str(), tag))
                }))
                .map(|(name, tag)| async move {
                    let package_metadata = if name.starts_with("@lpm.dev/") {
                        let package = PackageName::parse(name).map_err(|error| match error {
                            LpmError::InvalidPackageName(reason) => {
                                LpmError::InvalidPackageName(format!(
                                    "invalid @lpm.dev/* dependency name '{name}': {reason}"
                                ))
                            }
                            other => other,
                        })?;
                        client.get_package_metadata(&package).await.map_err(|error| {
                            unresolved_source_dependency(
                                error,
                                name,
                                format_args!(
                                    "could not resolve '{name}' against lpm.dev. Pin an explicit version \
                                     (for example, \"{name}@^1.0\") in lpm.config.json#dependencies, or run \
                                     `lpm login` to authenticate."
                                ),
                            )
                        })?
                    } else {
                        let route = route_table.route_for_package(name);
                        fetch_npm_source_dependency_metadata(client, name, &route, resolver_policy)
                            .await?
                    };
                    let resolved_version =
                        resolve_source_dependency_version(&package_metadata, tag, resolver_policy)
                            .map_err(|error| {
                                let (error, unreported) =
                                    error.with_note(format_args!("resolving '{name}@{tag}'"));
                                if let Some(note) = unreported {
                                    output::warn(&note);
                                }
                                error
                            })?;
                    let version = lpm_semver::Version::parse(&resolved_version).map_err(|error| {
                        LpmError::Registry(format!(
                            "registry returned non-semver version '{resolved_version}' for '{name}': {error}"
                        ))
                    })?;
                    Ok::<_, LpmError>((name.to_string(), version))
                })
                .buffer_unordered(METADATA_CONCURRENCY)
                .try_collect::<Vec<_>>()
                .await?;
            HashMap::from_iter(resolved_pairs)
        } else {
            HashMap::new()
        };

        // Build the (name, spec_to_write) list using the shared save-spec
        // decision helper. Honors `~/.lpm/config.toml` + `./lpm.toml` save
        // policy — same precedence chain `lpm install <pkg>` uses.
        let save_config = crate::save_config::SaveConfigLoader::load_for_project(project_dir)?;
        build_save_decisions(&entries_needing_spec, &resolved, save_config)?
    };

    // Mutate `package.json` with the resolved specs. The caller's
    // [`ManifestTransaction`] owns the rollback boundary — any `?`
    // error from here on propagates up and the caller's `tx` drops
    // without `commit()`, restoring every snapshotted path (manifest,
    // LPM lockfiles, the selected PM's lockfile, every Step-8 dest
    // file) and invalidating `.lpm/install-hash`.
    let mut requirements = Vec::with_capacity(planned.len());
    let mut written = Vec::with_capacity(entries_needing_spec.len());
    let mut moved = Vec::new();
    let mut yielded = Vec::new();
    {
        let object = doc.as_object_mut().ok_or_else(|| {
            LpmError::PackageJson("package.json root must be a JSON object".to_string())
        })?;
        let mut doc_mutated = false;
        for entry in planned {
            match entry {
                PlannedEntry::RetainExisting {
                    name,
                    section,
                    spec,
                } => {
                    requirements.push(DependencyRequirement {
                        name,
                        spec,
                        section,
                        inserted: false,
                    });
                }
                PlannedEntry::UpdateOwned {
                    decision_index,
                    section,
                    previous_spec,
                    desired_section,
                    shared,
                } => {
                    let (name, desired_spec) = &decisions[decision_index];
                    if shared && (section != desired_section || previous_spec != *desired_spec) {
                        moved.push(MovedDependency {
                            name: name.clone(),
                            spec: desired_spec.clone(),
                            section: desired_section,
                        });
                    }
                    if section != desired_section {
                        object
                            .get_mut(&section)
                            .and_then(serde_json::Value::as_object_mut)
                            .expect("existing dependency section was validated above")
                            .remove(name);
                        dependency_section(object, desired_section)?.insert(
                            name.clone(),
                            serde_json::Value::String(desired_spec.clone()),
                        );
                        doc_mutated = true;
                        written.push(WrittenDependency {
                            name: name.clone(),
                            spec: desired_spec.clone(),
                            section: desired_section,
                            change: DependencyChange::Updated,
                        });
                    } else if previous_spec != *desired_spec {
                        object
                            .get_mut(&section)
                            .and_then(serde_json::Value::as_object_mut)
                            .expect("existing dependency section was validated above")
                            .insert(
                                name.clone(),
                                serde_json::Value::String(desired_spec.clone()),
                            );
                        doc_mutated = true;
                        written.push(WrittenDependency {
                            name: name.clone(),
                            spec: desired_spec.clone(),
                            section: desired_section,
                            change: DependencyChange::Updated,
                        });
                    }
                    requirements.push(DependencyRequirement {
                        name: name.clone(),
                        spec: desired_spec.clone(),
                        section: desired_section.to_string(),
                        inserted: true,
                    });
                }
                PlannedEntry::Promote { name, spec } => {
                    object
                        .get_mut("devDependencies")
                        .and_then(serde_json::Value::as_object_mut)
                        .expect("the promoted entry was found in devDependencies")
                        .remove(&name);
                    dependency_section(object, "dependencies")?
                        .insert(name.clone(), serde_json::Value::String(spec.clone()));
                    doc_mutated = true;
                    moved.push(MovedDependency {
                        name: name.clone(),
                        spec: spec.clone(),
                        section: "dependencies",
                    });
                    written.push(WrittenDependency {
                        name: name.clone(),
                        spec: spec.clone(),
                        section: "dependencies",
                        change: DependencyChange::Updated,
                    });
                    requirements.push(DependencyRequirement {
                        name,
                        spec,
                        section: "dependencies".to_string(),
                        inserted: false,
                    });
                }
                PlannedEntry::YieldToProject {
                    name,
                    section,
                    spec,
                    kept_section,
                    kept_spec,
                    shared,
                } => {
                    if shared {
                        moved.push(MovedDependency {
                            name: name.clone(),
                            spec: kept_spec.clone(),
                            section: kept_section,
                        });
                    }
                    object
                        .get_mut(&section)
                        .and_then(serde_json::Value::as_object_mut)
                        .expect("the owned entry was found in its section")
                        .remove(&name);
                    doc_mutated = true;
                    yielded.push(super::plan::RemovedDependency {
                        name: name.clone(),
                        section,
                        spec,
                    });
                    requirements.push(DependencyRequirement {
                        name,
                        spec: kept_spec,
                        section: kept_section.to_string(),
                        inserted: false,
                    });
                }
                PlannedEntry::InsertNew {
                    decision_index,
                    section,
                } => {
                    let (name, desired_spec) = &decisions[decision_index];
                    dependency_section(object, section)?.insert(
                        name.clone(),
                        serde_json::Value::String(desired_spec.clone()),
                    );
                    doc_mutated = true;
                    written.push(WrittenDependency {
                        name: name.clone(),
                        spec: desired_spec.clone(),
                        section,
                        change: DependencyChange::Added,
                    });
                    requirements.push(DependencyRequirement {
                        name: name.clone(),
                        spec: desired_spec.clone(),
                        section: section.to_string(),
                        inserted: true,
                    });
                }
            }
        }

        if doc_mutated {
            let mut updated = serde_json::to_string_pretty(&doc).map_err(|e| {
                LpmError::PackageJson(format!("failed to serialize package.json: {e}"))
            })?;
            updated.push('\n');
            transaction
                .snapshot_path_with_bytes_if_unchanged(&pkg_json_path, content.as_bytes().to_vec())
                .map_err(|error| {
                    LpmError::PackageJson(format!("failed to snapshot package.json: {error}"))
                })?;
            transaction
                .restore_only_if_unchanged(&pkg_json_path, content.as_bytes())
                .map_err(|error| {
                    LpmError::PackageJson(format!(
                        "failed to guard package.json before write: {error}"
                    ))
                })?;
            crate::install_recovery::write_manifest(&pkg_json_path, &content, &updated)
                .map_err(|e| LpmError::PackageJson(format!("failed to write package.json: {e}")))?;
            transaction
                .restore_only_if_unchanged(&pkg_json_path, updated.as_bytes())
                .map_err(|error| {
                    LpmError::PackageJson(format!(
                        "failed to protect package.json from concurrent edits: {error}"
                    ))
                })?;
        }
    }

    // Snapshot lockfiles right before invoking the package manager so
    // dependency-free or early-failing targets never disturb unrelated
    // lockfiles, while a failed install still rolls back any partial lockfile
    // it wrote. Post-install guards are armed right after refresh succeeds.
    let lockfile_paths =
        super::snapshot_lockfiles_for_install(project_dir, effective_pm, transaction)?;

    // Dispatch to the selected package manager. EVERY failure path
    // returns `Err`, which drops the caller's tx and rolls back the
    // manifest + lockfiles + dest files + invalidates
    // `.lpm/install-hash`. Warning and continuing here would leave users with a
    // half-applied manifest the trailing install never finished
    // filling in.
    let completion = refresh_dependency_install(
        client,
        project_dir,
        json_output,
        no_engine_strict,
        lpm_skills_preference,
        effective_pm,
        firewall_bypass_report,
    )
    .await?;
    super::guard_lockfiles_after_install(&lockfile_paths, transaction)?;

    Ok(DependencyOutcome {
        requirements,
        written,
        completion,
        moved,
        yielded,
        ran_install: true,
    })
}

/// The `section` object of a package.json, created when it's missing.
fn dependency_section<'m>(
    manifest: &'m mut serde_json::Map<String, serde_json::Value>,
    section: &str,
) -> Result<&'m mut serde_json::Map<String, serde_json::Value>, LpmError> {
    manifest
        .entry(section)
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .ok_or_else(|| LpmError::PackageJson(format!("package.json {section} must be an object")))
}

/// `firewall_bypass_report` collects what LPM Firewall bypass rules let
/// through when LPM runs the install.
pub(super) async fn refresh_dependency_install(
    client: &RegistryClient,
    project_dir: &Path,
    json_output: bool,
    no_engine_strict: bool,
    lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference,
    effective_pm: PackageManager,
    firewall_bypass_report: &std::sync::Arc<crate::commands::install::FirewallBypassReport>,
) -> Result<crate::commands::install::InstallCompletion, LpmError> {
    match effective_pm {
        PackageManager::Lpm => {
            // Use the injected client so post-add `lpm install` carries
            // the selected registry and shared session.
            let lpm_root = lpm_common::LpmRoot::from_env()?;
            // The add reconciles dependency skills itself once it commits.
            crate::commands::install::defer_dependency_skills(
                crate::commands::install::run_with_options_with_lpm_root(
                    client,
                    project_dir,
                    json_output,
                    false, // offline
                    crate::commands::install::FrozenLockfileMode::Never,
                    false, // force
                    false, // allow_new
                    false, // strict_integrity
                    no_engine_strict,
                    None, // strict_peer_dependencies_override
                    None, // linker_override
                    lpm_skills_preference,
                    true,  // no_security_summary
                    false, // auto_build
                    None,  // target_set: shadcn-style add never targets multiple workspace members
                    None,  // direct_versions_out: shadcn-style add does not finalize placeholders
                    None, // requested_add_count: `lpm add` is source-copy, not install add-path reporting
                    None, // script_policy_override: `lpm add` does not expose policy flags
                    None, // advisor_override: `lpm add` does not expose `--advisor`
                    None, // min_release_age_override: shadcn-style add uses the chain
                    &[],
                    crate::provenance_fetch::DriftIgnorePolicy::default(), // drift-ignore: `lpm add` does not expose drift-override flags
                    // verify-policy: `lpm add` does not expose its own
                    // `--unverified-provenance{,-all}` flags; honors the
                    // operator-persistent posture chain (env +
                    // `[sigstore] verify` config) for uniformity with
                    // `lpm install`.
                    crate::provenance_fetch::resolve_verify_policy_no_cli(),
                    crate::commands::install::InstallOmitPolicy::default(),
                    // `lpm add` does not surface its
                    // own sandbox-mode flags. The env / config / default
                    // chain inside `rebuild::run` still applies.
                    false, // strict_sandbox
                    false, // no_sandbox
                    false, // verbose: internal pipeline, no user-facing Done footer
                    false, // audit_after_install: internal pipeline never runs audit
                    false, // timing: add does not expose install's --timing flag
                    &[],
                    false, // the enclosing add command owns stdout reporting
                    json_output,
                    Some(
                        crate::commands::install::InstallCallerContext::reporting_firewall_bypasses(
                            std::sync::Arc::clone(firewall_bypass_report),
                        ),
                    ),
                    lpm_root,
                ),
            )
            .await
            .map_err(nested_install_failure)
        }
        PackageManager::Npm | PackageManager::Pnpm | PackageManager::Yarn | PackageManager::Bun => {
            let pm_name = effective_pm.command();
            let mut command = std::process::Command::new(pm_name);
            command.arg("install").current_dir(project_dir);
            if json_output {
                command.stdout(std::process::Stdio::null());
            }
            let status = command.status().map_err(|e| {
                LpmError::Script(format!(
                    "{pm_name} install failed to spawn: {e}. \
                         package.json + lockfile rolled back to pre-add state."
                ))
            })?;
            if !status.success() {
                return Err(LpmError::Script(format!(
                    "{pm_name} install exited with non-zero status. \
                     package.json + lockfile rolled back to pre-add state."
                )));
            }
            Ok(crate::commands::install::InstallCompletion::confirmed())
        }
    }
}

/// Lockfile paths to snapshot for the selected package manager.
///
/// Returns the per-PM lockfile(s) so a partial install — the install
/// step that fails after writing a partial lockfile — gets rolled back
/// alongside `package.json`. Without this, rolling back the manifest
/// alone would leave a manifest/lockfile split-brain on `--pm npm`,
/// `--pm pnpm`, `--pm yarn`, or `--pm bun`.
///
/// Returns an empty vec for `lpm`: its lockfiles `lpm.lock` and
/// `lpm.lockb` are already snapshotted by the caller.
pub(super) fn pm_lockfile_paths(pm: PackageManager, project_dir: &Path) -> Vec<PathBuf> {
    let names: &[&str] = match pm {
        PackageManager::Npm => &["package-lock.json", "npm-shrinkwrap.json"],
        PackageManager::Pnpm => &["pnpm-lock.yaml"],
        PackageManager::Yarn => &["yarn.lock"],
        PackageManager::Bun => &["bun.lock", "bun.lockb"],
        PackageManager::Lpm => return Vec::new(),
    };
    let mut roots = Vec::with_capacity(2);
    roots.push(project_dir.to_path_buf());
    if let Some(location) = lpm_workspace::find_workspace_location(project_dir)
        .ok()
        .flatten()
        && location.undeclared_project.is_none()
        && !lpm_workspace::is_same_directory(&location.root, project_dir)
    {
        roots.push(location.root);
    }
    let mut paths = Vec::with_capacity(roots.len() * names.len());
    for root in roots {
        for name in names {
            paths.push(root.join(name));
        }
    }
    paths
}

/// The registry's error for a source-package dependency it couldn't resolve,
/// under its own code, with `advice` joined to it or warned when the error
/// can't carry text.
fn unresolved_source_dependency(
    error: LpmError,
    name: &str,
    advice: std::fmt::Arguments<'_>,
) -> LpmError {
    let (error, unreported) = error.with_registry_subject(name).with_note(advice);
    if let Some(note) = unreported {
        output::warn(&note);
    }
    error
}

/// The error `lpm add` reports when its nested install fails: the install's
/// own, so a firewall block, a resolution failure or a cancelled prompt keeps
/// its code and exit status. The caller's transaction restores the project
/// once the error propagates past it, which a failure, unlike a cancel, also
/// says; the restore's outcome isn't known yet here.
fn nested_install_failure(error: LpmError) -> LpmError {
    if matches!(error, LpmError::ExitCode(_)) {
        return error;
    }
    let (error, unreported) =
        error.with_note("restoring package.json and lockfiles to their pre-add state");
    if let Some(note) = unreported {
        output::warn(&note);
    }
    error
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::path::Path;

    #[test]
    fn a_prompt_cancelled_inside_the_nested_install_keeps_its_exit_status() {
        let cancelled = nested_install_failure(LpmError::ExitCode(130));

        assert!(matches!(cancelled, LpmError::ExitCode(130)));
    }

    #[test]
    fn a_failed_nested_install_keeps_the_install_error_code() {
        let failure = nested_install_failure(LpmError::Lockfile("lpm.lock is out of date".into()));

        assert_eq!(failure.error_code(), "lockfile");
        assert_eq!(
            failure.to_string(),
            "lockfile error: lpm.lock is out of date; restoring package.json and lockfiles to \
             their pre-add state"
        );
    }

    // -----------------------------------------------------------------
    // Source-package dependency collection
    //
    // Source packages can declare deps from any registry — npm, private,
    // or `@lpm.dev/*`. The collector must NOT pre-filter by name; auth
    // and access checks happen when the selected package manager (`--pm`)
    // runs its install step.
    // -----------------------------------------------------------------

    mod source_pkg_deps {
        use super::*;
        use crate::save_spec::UserSaveIntent;

        fn write_pkg_json(dir: &Path, body: serde_json::Value) {
            std::fs::write(
                dir.join("package.json"),
                serde_json::to_string_pretty(&body).unwrap(),
            )
            .unwrap();
        }

        fn collect(
            config: serde_json::Value,
            answers: &HashMap<String, String>,
            extract_dir: &Path,
        ) -> Result<Vec<(String, UserSaveIntent)>, LpmError> {
            let config = lpm_source_config::SourceConfig::from_validated(config).unwrap();
            let answers = answers
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            let delivering_rules = vec![true; config.files.as_ref().map_or(0, Vec::len)];
            Ok(collect_source_pkg_deps(
                &config,
                &lpm_source_config::Selection::new(&config, &answers),
                &delivering_rules,
                extract_dir,
            )?
            .into_iter()
            .map(|dependency| (dependency.name, dependency.intent))
            .collect())
        }

        fn count(
            config: serde_json::Value,
            answers: &HashMap<String, String>,
            extract_dir: &Path,
        ) -> Result<usize, LpmError> {
            let config = lpm_source_config::SourceConfig::from_validated(config).unwrap();
            let answers = answers
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            count_dependencies(
                &config,
                &lpm_source_config::Selection::new(&config, &answers),
                &[],
                extract_dir,
            )
        }

        /// Project name strings out of a `(name, intent)` collection, so
        /// the "did this package end up in the result" assertions stay
        /// readable.
        fn names(deps: &[(String, UserSaveIntent)]) -> Vec<String> {
            deps.iter().map(|(n, _)| n.clone()).collect()
        }

        #[test]
        fn config_json_path_collects_lpm_dev_and_npm_deps_together() {
            // A source package declares a mix of registries under the
            // same conditional. All three must survive to the install
            // step — the collector is registry-agnostic by contract.
            let extract = tempfile::tempdir().unwrap();
            let lpm_config = serde_json::json!({
                "dependencies": {
                    "icons": {
                        "lucide": [
                            "lucide-react",
                            "@lpm.dev/owner.icon-helpers",
                            "@private-scope/icon-utils",
                        ]
                    }
                }
            });
            let inline = HashMap::from([("icons".to_string(), "lucide".to_string())]);

            let deps = collect(lpm_config, &inline, extract.path()).unwrap();
            let names = names(&deps);

            assert!(
                names.contains(&"lucide-react".to_string()),
                "npm-published deps must flow through: {names:?}"
            );
            assert!(
                names.contains(&"@lpm.dev/owner.icon-helpers".to_string()),
                "@lpm.dev/* deps must flow through: {names:?}"
            );
            assert!(
                names.contains(&"@private-scope/icon-utils".to_string()),
                "private-registry-style names must flow through: {names:?}"
            );
            assert_eq!(deps.len(), 3, "no duplicates introduced: {names:?}");

            // Bare names (no `@version`) should land as `Bare` intent —
            // the helper that consumes this list resolves bare entries
            // against the registry to write `^resolvedLatest`, while
            // explicit ranges short-circuit verbatim.
            for (_, intent) in &deps {
                assert!(
                    matches!(intent, UserSaveIntent::Bare),
                    "bare entries must classify as Bare, got {intent:?}"
                );
            }
        }

        #[test]
        fn config_json_preserves_author_provided_version_ranges() {
            // Authors who pin a specific range get it preserved verbatim
            // through to package.json — no resolve, no caret default.
            // Mirrors `lpm install zod@^4.3.0` semantics from.
            let extract = tempfile::tempdir().unwrap();
            let lpm_config = serde_json::json!({
                "dependencies": {
                    "icons": {
                        "lucide": [
                            "lucide-react@^0.400.0",   // Range
                            "@lpm.dev/owner.tools@1.2.3", // Exact
                            "react@latest",            // DistTag
                            "lodash@*",                // explicit Wildcard
                        ]
                    }
                }
            });
            let inline = HashMap::from([("icons".to_string(), "lucide".to_string())]);

            let deps = collect(lpm_config, &inline, extract.path()).unwrap();
            assert_eq!(deps.len(), 4, "{deps:?}");

            let by_name: HashMap<String, UserSaveIntent> = deps.into_iter().collect();
            assert_eq!(
                by_name.get("lucide-react"),
                Some(&UserSaveIntent::Range("^0.400.0".to_string())),
            );
            assert_eq!(
                by_name.get("@lpm.dev/owner.tools"),
                Some(&UserSaveIntent::Exact("1.2.3".to_string())),
            );
            assert_eq!(
                by_name.get("react"),
                Some(&UserSaveIntent::DistTag("latest".to_string())),
            );
            assert_eq!(by_name.get("lodash"), Some(&UserSaveIntent::Wildcard));
        }

        #[test]
        fn dedup_is_by_name_first_entry_wins() {
            // Author writes the same package twice with different
            // intents — say a pinned range under one conditional and a
            // bare name under another. First-write-wins keeps the more
            // restrictive declaration when the order is "specific then
            // general," matching how authors typically read top-down.
            let extract = tempfile::tempdir().unwrap();
            let lpm_config = serde_json::json!({
                "dependencies": {
                    "ui": {
                        "minimal": ["react@^18.2.0", "react"]
                    }
                }
            });
            let inline = HashMap::from([("ui".to_string(), "minimal".to_string())]);

            let deps = collect(lpm_config, &inline, extract.path()).unwrap();

            assert_eq!(deps.len(), 1, "duplicates collapse: {deps:?}");
            assert_eq!(
                deps[0],
                (
                    "react".to_string(),
                    UserSaveIntent::Range("^18.2.0".to_string())
                ),
                "first declaration's intent wins"
            );
        }

        #[test]
        fn legacy_package_json_fallback_collects_lpm_dev_and_npm_deps_together() {
            // When `lpm.config.json#dependencies` is absent or its
            // conditionals don't match, the collector falls back to
            // the package's own `package.json#dependencies` +
            // `peerDependencies`. The same registry-agnostic rule
            // applies: every name flows through, and the package.json
            // version range is preserved as the intent (so the trailing
            // install writes that exact range, not `*`).
            let extract = tempfile::tempdir().unwrap();
            write_pkg_json(
                extract.path(),
                serde_json::json!({
                    "name": "source-pkg",
                    "version": "1.0.0",
                    "dependencies": {
                        "react": "^18",
                        "@lpm.dev/owner.runtime": "^1",
                    },
                    "peerDependencies": {
                        "@private-scope/peer-shim": "^2",
                    }
                }),
            );

            let deps = collect(serde_json::json!({}), &HashMap::new(), extract.path()).unwrap();
            let by_name: HashMap<String, UserSaveIntent> = deps.iter().cloned().collect();

            assert_eq!(
                by_name.get("react"),
                Some(&UserSaveIntent::Range("^18".to_string())),
                "package.json version range must be preserved as the intent"
            );
            assert_eq!(
                by_name.get("@lpm.dev/owner.runtime"),
                Some(&UserSaveIntent::Range("^1".to_string())),
                "@lpm.dev/* in legacy fallback must flow through with its declared range"
            );
            assert_eq!(
                by_name.get("@private-scope/peer-shim"),
                Some(&UserSaveIntent::Range("^2".to_string())),
                "peerDependencies must flow through with their declared range"
            );
            assert_eq!(deps.len(), 3, "{deps:?}");
        }

        #[test]
        fn legacy_fallback_does_not_fire_when_config_json_yielded_deps() {
            // Once `lpm.config.json#dependencies` produces any deps,
            // the legacy fallback is skipped. Without this, a config-
            // json package would also pull in its own package.json
            // deps, doubling up.
            let extract = tempfile::tempdir().unwrap();
            write_pkg_json(
                extract.path(),
                serde_json::json!({
                    "dependencies": { "should-not-appear": "*" }
                }),
            );

            let lpm_config = serde_json::json!({
                "dependencies": {
                    "icons": { "lucide": ["lucide-react"] }
                }
            });
            let inline = HashMap::from([("icons".to_string(), "lucide".to_string())]);

            let deps = collect(lpm_config, &inline, extract.path()).unwrap();

            assert_eq!(names(&deps), vec!["lucide-react".to_string()]);
            assert!(
                !names(&deps).contains(&"should-not-appear".to_string()),
                "legacy fallback must not fire when config-json produced deps: {deps:?}"
            );
        }

        #[test]
        fn legacy_fallback_does_not_fire_when_dependencies_field_present_but_unmatched() {
            // Author contract: declaring `dependencies` in
            // `lpm.config.json` — even with conditional branches that
            // don't match the consumer's selected config — opts out of
            // the legacy package.json fallback. The author's empty/
            // unmatched signal IS the answer ("no deps for this
            // config"), not a cue to silently fall back.
            //
            // Pre-tightening, the gate was `deps.is_empty()` which
            // fired the fallback whenever no conditional matched —
            // contradicting the schema description and pulling
            // package.json deps the author didn't ask for.
            let extract = tempfile::tempdir().unwrap();
            write_pkg_json(
                extract.path(),
                serde_json::json!({
                    "dependencies": {
                        "would-leak-without-gate": "*",
                        "@lpm.dev/owner.would-also-leak": "*",
                    }
                }),
            );

            let lpm_config = serde_json::json!({
                "dependencies": {
                    "icons": { "lucide": ["lucide-react"] }
                }
            });
            // Consumer picks a value that doesn't match any inner key.
            let inline = HashMap::from([("icons".to_string(), "phosphor".to_string())]);

            let deps = collect(lpm_config, &inline, extract.path()).unwrap();

            assert!(
                deps.is_empty(),
                "declared `dependencies` with no matching conditional must yield zero deps, NOT trigger the legacy fallback: {deps:?}"
            );
        }

        #[test]
        fn legacy_fallback_fires_only_when_dependencies_field_absent() {
            // The fallback IS the right answer when `lpm.config.json`
            // ships without a `dependencies` field — the author hasn't
            // declared a config-driven contract, so we read the
            // package's own `package.json` deps as the source of truth.
            // Tests both shapes: lpm_config = None (no config file) and
            // lpm_config = Some(...) without a `dependencies` key.
            let extract = tempfile::tempdir().unwrap();
            write_pkg_json(
                extract.path(),
                serde_json::json!({
                    "dependencies": { "react": "^18" }
                }),
            );

            // Shape A: no lpm.config.json at all.
            let deps_a = collect(serde_json::json!({}), &HashMap::new(), extract.path()).unwrap();
            assert_eq!(names(&deps_a), vec!["react".to_string()]);
            assert_eq!(deps_a[0].1, UserSaveIntent::Range("^18".to_string()));

            // Shape B: lpm.config.json present but no `dependencies` field.
            let lpm_config_no_deps = serde_json::json!({
                "ecosystem": "js",
                "files": [{ "src": "src/**" }]
            });
            let deps_b = collect(lpm_config_no_deps, &HashMap::new(), extract.path()).unwrap();
            assert_eq!(names(&deps_b), vec!["react".to_string()]);
            assert_eq!(deps_b[0].1, UserSaveIntent::Range("^18".to_string()));
        }

        #[test]
        fn count_dependencies_agrees_with_collect() {
            // Preview / `--no-install-deps` skip-count must report the
            // same number the install path will actually install. The
            // `count_dependencies` must follow the same collector as the
            // install path; config-only counting or registry filtering
            // would undercount.
            let extract = tempfile::tempdir().unwrap();

            // Case A: config-json path, mixed registries.
            let lpm_config = serde_json::json!({
                "dependencies": {
                    "icons": {
                        "lucide": ["lucide-react", "@lpm.dev/owner.helpers"]
                    }
                }
            });
            let inline_a = HashMap::from([("icons".to_string(), "lucide".to_string())]);
            let count_a = count(lpm_config.clone(), &inline_a, extract.path()).unwrap();
            let collect_a = collect(lpm_config, &inline_a, extract.path())
                .unwrap()
                .len();
            assert_eq!(count_a, collect_a, "count must agree with collect");
            assert_eq!(count_a, 2, "both @lpm.dev/* and npm names counted");

            // Case B: legacy-fallback path triggered (empty config-json
            // conditionals + populated package.json).
            write_pkg_json(
                extract.path(),
                serde_json::json!({
                    "dependencies": { "react": "*", "@lpm.dev/owner.runtime": "*" }
                }),
            );
            let count_b = count(serde_json::json!({}), &HashMap::new(), extract.path()).unwrap();
            let collect_b = collect(serde_json::json!({}), &HashMap::new(), extract.path())
                .unwrap()
                .len();
            assert_eq!(count_b, collect_b);
            assert_eq!(count_b, 2);
        }

        #[test]
        fn multi_select_values_fan_out_across_selections() {
            // Comma-separated multi-select values pull deps from each
            // matching inner key. Regression: the comma-split logic
            // must not drop names that happen to share any prefix.
            let extract = tempfile::tempdir().unwrap();
            let lpm_config = serde_json::json!({
                "dependencies": {
                    "icons": {
                        "lucide": ["lucide-react"],
                        "heroicons": ["@heroicons/react"],
                    }
                }
            });
            let inline = HashMap::from([("icons".to_string(), "lucide,heroicons".to_string())]);

            let deps = collect(lpm_config, &inline, extract.path()).unwrap();
            let names = names(&deps);

            assert!(names.contains(&"lucide-react".to_string()));
            assert!(names.contains(&"@heroicons/react".to_string()));
            assert_eq!(deps.len(), 2);
        }

        // ───── build_save_decisions ────────────────────────────────────
        //
        // Decision-layer tests inject a fake `resolved_latest` so they
        // don't need a real registry. The collector → resolver →
        // build_save_decisions chain runs end-to-end in workflow tests;
        // here we exercise the policy logic in isolation.

        fn v(s: &str) -> lpm_semver::Version {
            lpm_semver::Version::parse(s).unwrap()
        }

        #[test]
        fn source_dependency_latest_tag_selects_latest_policy_allowed_version() {
            let metadata: lpm_registry::PackageMetadata =
                serde_json::from_value(serde_json::json!({
                    "name": "release-age-source-dep",
                    "dist-tags": { "latest": "1.1.0" },
                    "versions": {
                        "1.0.0": {
                            "name": "release-age-source-dep",
                            "version": "1.0.0"
                        },
                        "1.1.0": {
                            "name": "release-age-source-dep",
                            "version": "1.1.0"
                        }
                    },
                    "time": {
                        "1.0.0": "2025-01-01T00:00:00.000Z",
                        "1.1.0": "2999-01-01T00:00:00.000Z"
                    }
                }))
                .unwrap();
            let policy =
                lpm_resolver::ResolverPolicy::new(86_400, lpm_resolver::TrustPolicyMode::Off);

            let resolved = resolve_source_dependency_version(&metadata, "latest", &policy).unwrap();

            assert_eq!(resolved, "1.0.0");
        }

        #[test]
        fn build_save_decisions_bare_name_gets_caret_resolved() {
            // The default: a bare name resolves to the latest
            // version and writes back as `^x.y.z`. This is the
            // user-visible improvement over a broad `*` write.
            let entries = vec![("react".to_string(), UserSaveIntent::Bare)];
            let mut resolved = HashMap::new();
            resolved.insert("react".to_string(), v("18.3.1"));

            let out =
                build_save_decisions(&entries, &resolved, crate::save_spec::SaveConfig::default())
                    .unwrap();

            assert_eq!(
                out,
                vec![("react".to_string(), "^18.3.1".to_string())],
                "bare name must resolve to caret range"
            );
        }

        #[test]
        fn build_save_decisions_explicit_range_preserved_verbatim() {
            // Author-pinned range short-circuits before any resolve —
            // we don't even consult `resolved_latest` for these intents.
            let entries = vec![(
                "react".to_string(),
                UserSaveIntent::Range("^18.0.0".to_string()),
            )];
            let resolved = HashMap::new(); // intentionally empty

            let out =
                build_save_decisions(&entries, &resolved, crate::save_spec::SaveConfig::default())
                    .unwrap();

            assert_eq!(out, vec![("react".to_string(), "^18.0.0".to_string())]);
        }

        #[test]
        fn build_save_decisions_explicit_exact_preserved_verbatim() {
            let entries = vec![(
                "lodash".to_string(),
                UserSaveIntent::Exact("4.17.21".to_string()),
            )];
            let out = build_save_decisions(
                &entries,
                &HashMap::new(),
                crate::save_spec::SaveConfig::default(),
            )
            .unwrap();
            assert_eq!(out, vec![("lodash".to_string(), "4.17.21".to_string())]);
        }

        #[test]
        fn build_save_decisions_explicit_wildcard_preserved() {
            // The author asked for `*` — a deliberate "any version"
            // signal. preserves user wildcards verbatim.
            let entries = vec![("any-thing".to_string(), UserSaveIntent::Wildcard)];
            let out = build_save_decisions(
                &entries,
                &HashMap::new(),
                crate::save_spec::SaveConfig::default(),
            )
            .unwrap();
            assert_eq!(out, vec![("any-thing".to_string(), "*".to_string())]);
        }

        #[test]
        fn build_save_decisions_dist_tag_resolved_to_caret() {
            // `react@latest` and `react@beta` both resolve via the
            // registry (the helper expects the caller to have already
            // followed the tag → version indirection). Stable resolved
            // versions get the caret default; prereleases pin exact for
            // safety.
            let entries = vec![(
                "react".to_string(),
                UserSaveIntent::DistTag("latest".to_string()),
            )];
            let mut resolved = HashMap::new();
            resolved.insert("react".to_string(), v("18.3.1"));

            let out =
                build_save_decisions(&entries, &resolved, crate::save_spec::SaveConfig::default())
                    .unwrap();
            assert_eq!(out, vec![("react".to_string(), "^18.3.1".to_string())]);
        }

        #[test]
        fn build_save_decisions_dist_tag_prerelease_pins_exact() {
            // Prerelease-exact safety: a `next` tag resolving to a
            // prerelease shouldn't auto-widen via caret. Without this,
            // installing `@latest` could later jump to a stable `^1.0`
            // and surprise the consumer with a major bump.
            let entries = vec![(
                "react".to_string(),
                UserSaveIntent::DistTag("next".to_string()),
            )];
            let mut resolved = HashMap::new();
            resolved.insert("react".to_string(), v("19.0.0-rc.1"));

            let out =
                build_save_decisions(&entries, &resolved, crate::save_spec::SaveConfig::default())
                    .unwrap();
            assert_eq!(
                out,
                vec![("react".to_string(), "19.0.0-rc.1".to_string())],
                "prereleases pin exact, no caret widening"
            );
        }

        #[test]
        fn build_save_decisions_fails_fast_when_bare_unresolved() {
            // Every bare entry is resolved, or the command failed with the
            // registry's own error, before save decisions are built. A
            // missing one must still fail before the caller mutates
            // package.json, or the consumer ends up with a stranded entry
            // the trailing install can't recover.
            let entries = vec![("nonexistent".to_string(), UserSaveIntent::Bare)];
            let resolved = HashMap::new();

            let err =
                build_save_decisions(&entries, &resolved, crate::save_spec::SaveConfig::default())
                    .expect_err("missing resolved version must error");

            assert_eq!(err.error_code(), "internal");
            let msg = format!("{err}");
            assert!(
                msg.contains("nonexistent"),
                "error must name the unresolvable package: {msg}"
            );
        }

        #[test]
        fn build_save_decisions_honors_save_exact_config() {
            // User config `save-exact = true` (set in `~/.lpm/config.toml`)
            // applies to source-package deps the same way it applies to
            // `lpm install <pkg>` — bare entries write the exact version,
            // not a caret range.
            let entries = vec![("react".to_string(), UserSaveIntent::Bare)];
            let mut resolved = HashMap::new();
            resolved.insert("react".to_string(), v("18.3.1"));

            let save_config = crate::save_spec::SaveConfig {
                save_exact: true,
                ..Default::default()
            };
            let out = build_save_decisions(&entries, &resolved, save_config).unwrap();

            assert_eq!(
                out,
                vec![("react".to_string(), "18.3.1".to_string())],
                "save-exact config writes exact, no prefix"
            );
        }

        #[test]
        fn build_save_decisions_mix_of_intents_in_one_pass() {
            // End-to-end: a single source package's collected entries
            // span every intent variant the author can produce. The
            // helper has to handle all four in one call.
            let entries = vec![
                ("react".to_string(), UserSaveIntent::Bare),
                (
                    "lucide-react".to_string(),
                    UserSaveIntent::Range("^0.400.0".to_string()),
                ),
                (
                    "lodash".to_string(),
                    UserSaveIntent::Exact("4.17.21".to_string()),
                ),
                (
                    "@lpm.dev/owner.tools".to_string(),
                    UserSaveIntent::DistTag("latest".to_string()),
                ),
            ];
            let mut resolved = HashMap::new();
            resolved.insert("react".to_string(), v("18.3.1"));
            resolved.insert("@lpm.dev/owner.tools".to_string(), v("2.0.0"));

            let out =
                build_save_decisions(&entries, &resolved, crate::save_spec::SaveConfig::default())
                    .unwrap();

            assert_eq!(
                out,
                vec![
                    ("react".to_string(), "^18.3.1".to_string()),
                    ("lucide-react".to_string(), "^0.400.0".to_string()),
                    ("lodash".to_string(), "4.17.21".to_string()),
                    ("@lpm.dev/owner.tools".to_string(), "^2.0.0".to_string()),
                ],
            );
        }

        // Hard-error before any side effects when a deps-declaring
        // source package would land in a project with no manifest.
        // The preflight runs before prompts and file copies.

        #[test]
        fn preflight_errors_when_config_json_declares_deps_and_no_manifest() {
            let project = tempfile::tempdir().unwrap();

            let err = preflight_no_manifest_with_deps(project.path(), false, 1)
                .expect_err("preflight must hard-error");

            let msg = format!("{err}");
            assert!(
                msg.contains("lpm init") || msg.contains("npm init"),
                "error must point at `lpm init` / `npm init -y`: {msg}"
            );
            assert!(
                msg.contains("no `package.json`") || msg.contains("no package.json"),
                "error must explain the missing manifest: {msg}"
            );
            assert!(
                msg.contains("--no-install-deps"),
                "error must surface the --no-install-deps escape hatch: {msg}"
            );
        }

        #[test]
        fn preflight_errors_when_legacy_package_json_fallback_yields_deps_and_no_consumer_manifest()
        {
            // The source ships an `lpm.config.json` without a
            // `dependencies` field but the package's own
            // `package.json` declares deps. The legacy fallback in
            // `collect_source_pkg_deps` picks those up; preflight
            // should still fire.
            let project = tempfile::tempdir().unwrap();
            let extract = tempfile::tempdir().unwrap();
            std::fs::write(
                extract.path().join("package.json"),
                r#"{"name":"src-pkg","version":"1.0.0","dependencies":{"react":"^18"}}"#,
            )
            .unwrap();

            let lpm_config = serde_json::json!({ "ecosystem": "js", "files": [] });
            let planned = collect(lpm_config, &HashMap::new(), extract.path()).unwrap();

            let err = preflight_no_manifest_with_deps(project.path(), false, planned.len())
                .expect_err("preflight must catch legacy-fallback deps too");
            assert!(format!("{err}").contains("lpm init"));
        }

        #[test]
        fn preflight_passes_when_consumer_has_package_json() {
            let project = tempfile::tempdir().unwrap();
            std::fs::write(project.path().join("package.json"), "{}").unwrap();

            preflight_no_manifest_with_deps(project.path(), false, 1)
                .expect("manifest exists, preflight must pass");
        }

        #[test]
        fn preflight_passes_when_source_declares_no_deps() {
            // Files-only source package (just shadcn-style components,
            // no dep declarations) is safe to land in a no-manifest
            // project — bare imports surface separately.
            let project = tempfile::tempdir().unwrap();

            preflight_no_manifest_with_deps(project.path(), false, 0)
                .expect("no deps + no manifest must pass");
        }

        #[test]
        fn preflight_passes_under_no_install_deps_flag() {
            // The user explicitly opted out of dep installation, so
            // they accept responsibility for the consequences.
            // Preflight respects that and lets the run proceed.
            let project = tempfile::tempdir().unwrap();

            preflight_no_manifest_with_deps(project.path(), true, 1)
                .expect("--no-install-deps must bypass preflight");
        }

        #[test]
        fn preflight_passes_for_simple_path_no_lpm_config() {
            // Simple-path tarballs (no `lpm.config.json`) intentionally
            // skip auto-install entirely; the bare-imports notice at
            // The bare-imports notice surfaces what the user needs. Preflight has
            // nothing to enforce here.
            let project = tempfile::tempdir().unwrap();

            preflight_no_manifest_with_deps(project.path(), false, 0)
                .expect("simple-path with no lpm.config.json must pass");
        }

        // ── pm_lockfile_paths ─────────────────────────────────────────
        //
        // The per-PM lockfile snapshot list governs how broad the
        // rollback boundary is. Each arm needs its own lockfile in the
        // snapshot or an `npm install` (or pnpm/yarn/bun) partial-write
        // followed by failure leaves a manifest/lockfile split-brain.

        #[test]
        fn pm_lockfile_paths_lpm_returns_empty() {
            // `lpm.lock` and `lpm.lockb` are already snapshotted by the
            // caller (the LPM lockfiles are the manifest-tx defaults);
            // returning them here would double-list and is needless.
            let dir = tempfile::tempdir().unwrap();
            let paths = pm_lockfile_paths(PackageManager::Lpm, dir.path());
            assert!(paths.is_empty(), "{paths:?}");
        }

        #[test]
        fn pm_lockfile_paths_npm_returns_package_lock() {
            let dir = tempfile::tempdir().unwrap();
            let paths = pm_lockfile_paths(PackageManager::Npm, dir.path());
            assert_eq!(
                paths,
                vec![
                    dir.path().join("package-lock.json"),
                    dir.path().join("npm-shrinkwrap.json"),
                ]
            );
        }

        #[test]
        fn pm_lockfile_paths_include_workspace_root_lockfiles() {
            let directory = tempfile::tempdir().unwrap();
            let member = directory.path().join("packages/app");
            std::fs::create_dir_all(&member).unwrap();
            std::fs::write(
                directory.path().join("package.json"),
                r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
            )
            .unwrap();
            std::fs::write(member.join("package.json"), r#"{"name":"app"}"#).unwrap();

            let paths = pm_lockfile_paths(PackageManager::Pnpm, &member);

            assert_eq!(
                paths,
                vec![
                    member.join("pnpm-lock.yaml"),
                    directory.path().join("pnpm-lock.yaml"),
                ]
            );
        }

        #[test]
        fn pm_lockfile_paths_pnpm_returns_pnpm_lock_yaml() {
            let dir = tempfile::tempdir().unwrap();
            let paths = pm_lockfile_paths(PackageManager::Pnpm, dir.path());
            assert_eq!(paths, vec![dir.path().join("pnpm-lock.yaml")]);
        }

        #[test]
        fn pm_lockfile_paths_yarn_returns_yarn_lock() {
            let dir = tempfile::tempdir().unwrap();
            let paths = pm_lockfile_paths(PackageManager::Yarn, dir.path());
            assert_eq!(paths, vec![dir.path().join("yarn.lock")]);
        }

        #[test]
        fn pm_lockfile_paths_bun_returns_both_text_and_binary_lockfiles() {
            // bun ships both `.lock` (newer text format) and `.lockb`
            // (older binary format); which one bun writes depends on
            // version + flags. Snapshot both as optional so whichever
            // bun touches is rolled back.
            let dir = tempfile::tempdir().unwrap();
            let paths = pm_lockfile_paths(PackageManager::Bun, dir.path());
            assert_eq!(
                paths,
                vec![dir.path().join("bun.lock"), dir.path().join("bun.lockb"),]
            );
        }

        #[tokio::test]
        async fn source_dependency_resolution_hydrates_release_times_for_recently_modified_npm_pkg()
        {
            use wiremock::matchers::{header, method, path};
            use wiremock::{Mock, MockServer, ResponseTemplate};

            let server = MockServer::start().await;
            let tmp = tempfile::tempdir().unwrap();
            let client = RegistryClient::new()
                .with_npm_registry_url(server.uri())
                .with_cache_dir(Some(tmp.path().to_path_buf()));

            let abbreviated = serde_json::json!({
                "name": "recent-dep",
                "modified": "2025-01-03T00:00:00.000Z",
                "dist-tags": { "latest": "2.0.0" },
                "versions": {
                    "1.0.0": { "name": "recent-dep", "version": "1.0.0" },
                    "2.0.0": { "name": "recent-dep", "version": "2.0.0" }
                }
            });
            let full = serde_json::json!({
                "name": "recent-dep",
                "modified": "2025-01-03T00:00:00.000Z",
                "versions": {
                    "1.0.0": { "name": "recent-dep", "version": "1.0.0" },
                    "2.0.0": { "name": "recent-dep", "version": "2.0.0" }
                },
                "time": {
                    "modified": "2025-01-03T00:00:00.000Z",
                    "1.0.0": "2024-12-01T00:00:00.000Z",
                    "2.0.0": "2025-01-03T00:00:00.000Z"
                }
            });

            Mock::given(method("GET"))
                .and(path("/recent-dep"))
                .and(header("Accept", "application/vnd.npm.install-v1+json"))
                .respond_with(ResponseTemplate::new(200).set_body_json(abbreviated))
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/recent-dep"))
                .and(header("Accept", "application/json"))
                .respond_with(ResponseTemplate::new(200).set_body_json(full))
                .expect(1)
                .mount(&server)
                .await;

            let policy = lpm_resolver::ResolverPolicy::new_with_release_age_excludes_at_unix(
                86_400,
                Default::default(),
                std::iter::empty(),
                1_735_862_400,
            );
            let metadata = fetch_npm_source_dependency_metadata(
                &client,
                "recent-dep",
                &lpm_registry::UpstreamRoute::NpmDirect,
                &policy,
            )
            .await
            .expect("should fetch and hydrate release times");
            let selected = resolve_source_dependency_version(&metadata, "latest", &policy)
                .expect("should select cooldown-allowed 1.0.0 instead of failing closed");
            assert_eq!(selected, "1.0.0");
        }
    }
}
