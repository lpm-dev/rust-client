use super::*;

/// placeholder spec written into the manifest for bare installs whose
/// final save spec depends on the resolved version. The full install
/// pipeline sees this as the `latest` dist-tag (matching npm/pnpm, including
/// prerelease `latest` tags with cooldown fallback), and
/// [`finalize_packages_in_manifest`] then replaces it with the
/// resolved-version-derived spec.
pub(super) const STAGE_PLACEHOLDER: &str = "latest";
pub(super) const STAGE_PLACEHOLDER_LOWEST_DIRECT: &str = "latest";

fn read_manifest_text(path: &Path) -> Result<String, LpmError> {
    match lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES) {
        Ok(content) => Ok(content),
        Err(lpm_common::BoundedReadError::NotFound { .. }) => Err(LpmError::NotFound(format!(
            "no package.json at {}",
            path.display()
        ))),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn manifest_install_deps(pkg: &lpm_workspace::PackageJson) -> HashMap<String, String> {
    let mut deps = HashMap::with_capacity(
        pkg.dependencies.len() + pkg.dev_dependencies.len() + pkg.optional_dependencies.len(),
    );
    deps.extend(
        pkg.dependencies
            .iter()
            .map(|(name, range)| (name.clone(), range.clone())),
    );
    for (name, range) in &pkg.dev_dependencies {
        deps.entry(name.clone()).or_insert_with(|| range.clone());
    }
    deps.extend(
        pkg.optional_dependencies
            .iter()
            .map(|(name, range)| (name.clone(), range.clone())),
    );
    deps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_finalized_dependency_on_a_versionless_member_or_the_named_root_has_a_version() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{ "name": "root-lib", "version": "2.1.0", "workspaces": ["packages/*"] }"#,
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("packages/bare")).unwrap();
        std::fs::write(
            dir.path().join("packages/bare/package.json"),
            r#"{ "name": "bare" }"#,
        )
        .unwrap();
        let workspace = lpm_workspace::discover_workspace(dir.path())
            .unwrap()
            .expect("a workspace");

        assert_eq!(
            finalized_dependency_version("bare", None, Some(&workspace)).unwrap(),
            "0.0.0"
        );
        assert_eq!(
            finalized_dependency_version("root-lib", None, Some(&workspace)).unwrap(),
            "2.1.0"
        );
        assert!(finalized_dependency_version("absent", None, Some(&workspace)).is_err());
    }

    #[test]
    fn an_existing_spec_that_does_not_parse_is_named_without_its_url_secrets() {
        for (spec, shown) in [
            (
                "github:https://example.invalid/x?sig=a'lpm-test-token",
                "'github:https://example.invalid/x'",
            ),
            (
                "jsr:https://example.invalid/x?token=abc lpm-test-token",
                "'jsr:https://example.invalid/x'",
            ),
            ("lpm-test-user:lpm-test-secret@example.invalid/x.tgz", "'…'"),
        ] {
            let error = parse_manifest_spec("widget", spec).unwrap_err();
            let message = error.to_string();
            assert_eq!(error.error_code(), "package_json", "{message}");
            assert!(
                message.contains(&format!(
                    "dep 'widget' in package.json has invalid spec {shown}"
                )),
                "{message}"
            );
            for secret in ["lpm-test-user", "lpm-test-secret", "lpm-test-token"] {
                assert!(!message.contains(secret), "{message}");
            }
        }

        let mut deps = HashMap::from([(
            "path".to_owned(),
            "jsr:https://example.invalid/x?token=abc lpm-test-token".to_owned(),
        )]);
        let message = normalize_jsr_manifest_deps(&mut deps)
            .unwrap_err()
            .to_string();
        assert!(
            message.contains("invalid spec 'jsr:https://example.invalid/x'"),
            "{message}"
        );
        assert!(!message.contains("lpm-test-token"), "{message}");
    }

    #[test]
    fn optional_dependency_overrides_duplicate_regular_and_dev_dependencies() {
        let package: lpm_workspace::PackageJson = serde_json::from_value(serde_json::json!({
            "name": "manifest-merge",
            "version": "1.0.0",
            "dependencies": { "shared": "1.0.0" },
            "devDependencies": { "shared": "2.0.0" },
            "optionalDependencies": { "shared": "3.0.0" }
        }))
        .expect("valid package manifest");

        assert_eq!(
            manifest_install_deps(&package)
                .get("shared")
                .map(String::as_str),
            Some("3.0.0")
        );
    }

    #[test]
    fn stage_packages_updates_existing_dev_or_optional_dependency_in_place() {
        let temp = tempfile::tempdir().unwrap();
        let pkg_path = temp.path().join("package.json");
        std::fs::write(
            &pkg_path,
            serde_json::to_string_pretty(&serde_json::json!({
                "name": "in-place",
                "version": "1.0.0",
                "devDependencies": { "vitest": "^1.0.0" },
                "optionalDependencies": { "fsevents": "^2.3.0" }
            }))
            .unwrap(),
        )
        .unwrap();

        let staged = stage_packages_to_manifest(
            &pkg_path,
            &["vitest@^2.0.0".into(), "fsevents@^2.3.3".into()],
            false,
            crate::save_spec::SaveFlags::default(),
        )
        .unwrap();

        assert_eq!(staged.entries[0].dep_key, "devDependencies");
        assert_eq!(staged.entries[1].dep_key, "optionalDependencies");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&pkg_path).unwrap()).unwrap();
        assert!(doc.get("dependencies").is_none());
        assert_eq!(doc["devDependencies"]["vitest"], "^2.0.0");
        assert_eq!(doc["optionalDependencies"]["fsevents"], "^2.3.3");
    }

    #[test]
    fn stage_packages_save_dev_moves_dependency_out_of_dependencies_without_duplicating() {
        let temp = tempfile::tempdir().unwrap();
        let pkg_path = temp.path().join("package.json");
        std::fs::write(
            &pkg_path,
            serde_json::to_string_pretty(&serde_json::json!({
                "name": "move-dev",
                "version": "1.0.0",
                "dependencies": { "typescript": "^5.0.0" }
            }))
            .unwrap(),
        )
        .unwrap();

        let staged = stage_packages_to_manifest(
            &pkg_path,
            &["typescript".into()],
            true,
            crate::save_spec::SaveFlags::default(),
        )
        .unwrap();

        assert_eq!(staged.entries[0].dep_key, "devDependencies");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&pkg_path).unwrap()).unwrap();
        assert!(doc["dependencies"].get("typescript").is_none());
        assert_eq!(doc["devDependencies"]["typescript"], "^5.0.0");
    }
}

pub(super) fn normalize_jsr_manifest_deps(
    deps: &mut HashMap<String, String>,
) -> Result<(), LpmError> {
    for (name, spec) in deps.iter_mut() {
        if let Some(normalized) =
            lpm_resolver::normalize_jsr_dependency(name, spec).map_err(|err| {
                LpmError::PackageJson(format!(
                    "dep '{name}' in package.json has invalid spec '{}': {}",
                    lpm_resolver::spec_without_url_secrets(spec),
                    err.reason(),
                ))
            })?
        {
            *spec = normalized;
        }
    }
    Ok(())
}

pub(super) fn direct_release_age_canonicals(deps: &HashMap<String, String>) -> Vec<CanonicalKey> {
    let mut canonicals: Vec<CanonicalKey> = deps
        .iter()
        .map(|(name, range)| {
            lpm_resolver::ranges::parse_npm_alias(range).map_or_else(
                || CanonicalKey::from_dep_name(name),
                |alias| CanonicalKey::from_dep_name(&alias.target),
            )
        })
        .collect();
    canonicals.sort_by_key(ToString::to_string);
    canonicals.dedup();
    canonicals
}

/// Outcome of staging a single dependency into the manifest.
#[derive(Debug, Clone)]
pub enum StagedKind {
    /// Stage wrote the user's verbatim explicit spec (Exact / Range /
    /// Wildcard / Workspace). Finalize is a no-op.
    Final,
    /// Stage wrote the [`STAGE_PLACEHOLDER`] for a bare install. Finalize
    /// must replace it with `decide_saved_dependency_spec(intent, resolved,
    /// flags, config)`.
    Placeholder,
    /// Stage wrote the user's dist-tag literal (`latest`, `beta`, `next`,
    /// etc.) so the resolver can honor that tag. Finalize still replaces the
    /// staged tag with the resolved save spec.
    DistTag,
    /// Stage left the manifest untouched because the dep already exists
    /// and the bare reinstall came with no rewrite-forcing flag. /// "no churn" rule. Finalize is a no-op.
    Skipped,
}

/// Per-package record produced by [`stage_packages_with_catalog_policy`].
#[derive(Debug, Clone)]
pub struct StagedEntry {
    pub name: String,
    pub dep_key: &'static str,
    pub intent: crate::save_spec::UserSaveIntent,
    pub kind: StagedKind,
}

#[derive(Debug, Clone)]
pub(super) struct DeferredManifestBuffer {
    pub(super) original_content: String,
    pub(super) original_fingerprint: crate::manifest_tx::FileFingerprint,
    pub(super) staged_doc: serde_json::Value,
    pub(super) doc_mutated: bool,
}

/// Snapshot of one manifest's stage step. Returned to the caller so the
/// finalize step can replay the per-entry decisions after resolution.
#[derive(Debug, Clone)]
pub struct StagedManifest {
    pub pkg_json_path: PathBuf,
    pub entries: Vec<StagedEntry>,
    pub(super) deferred: Option<DeferredManifestBuffer>,
}

impl StagedManifest {
    /// Whether this stage produced any deferred entries that finalize must
    /// rewrite. Used by callers to skip the finalize re-read entirely when
    /// every entry was either final or skipped.
    pub fn needs_finalize(&self) -> bool {
        self.entries
            .iter()
            .any(|e| matches!(e.kind, StagedKind::Placeholder | StagedKind::DistTag))
    }

    pub(super) fn has_deferred_buffer(&self) -> bool {
        self.deferred.is_some()
    }

    /// Fail closed before downloading or mutating install state if a concurrent
    /// on-disk edit made `package.json` invalid JSON.
    pub(super) fn validate_deferred_disk_manifest(&self) -> Result<(), LpmError> {
        let Some(deferred) = self.deferred.as_ref() else {
            return Ok(());
        };
        let current_fp = crate::manifest_tx::PathFingerprint::from_path(&self.pkg_json_path)
            .map_err(LpmError::Io)?;
        if current_fp == crate::manifest_tx::PathFingerprint::File(deferred.original_fingerprint) {
            return Ok(());
        }
        let current_content = read_manifest_text(&self.pkg_json_path)?;
        let current_doc: serde_json::Value = serde_json::from_str(lpm_common::strip_utf8_bom_str(
            &current_content,
        ))
        .map_err(|e| {
            LpmError::PackageJson(format!(
                "{} changed on disk during install and is no longer valid JSON: {e}",
                self.pkg_json_path.display()
            ))
        })?;
        if !current_doc.is_object() {
            return Err(LpmError::PackageJson(format!(
                "{} root must be a JSON object",
                self.pkg_json_path.display()
            )));
        }
        Ok(())
    }

    pub(super) fn has_unpublished_changes(&self) -> bool {
        self.deferred.as_ref().is_some_and(|buf| buf.doc_mutated)
    }

    pub(super) fn overlay_staged_package(
        &self,
        pkg: &mut lpm_workspace::PackageJson,
    ) -> Result<(), LpmError> {
        let Some(buf) = self.deferred.as_ref().filter(|buf| buf.doc_mutated) else {
            return Ok(());
        };
        let staged_pkg: lpm_workspace::PackageJson = serde_json::from_value(buf.staged_doc.clone())
            .map_err(|error| {
                LpmError::PackageJson(format!("failed to parse staged package.json: {error}"))
            })?;
        staged_pkg
            .validate_dependency_specs_at(Some(&self.pkg_json_path))
            .map_err(LpmError::PackageJson)?;
        pkg.dependencies = staged_pkg.dependencies;
        pkg.dev_dependencies = staged_pkg.dev_dependencies;
        pkg.optional_dependencies = staged_pkg.optional_dependencies;
        Ok(())
    }
}

/// Mutate `pkg_json_path` to reflect the user's
/// install request as far as it can be determined without running the
/// resolver, and return a [`StagedManifest`] describing what still needs
/// to be patched after resolution.
///
/// Per-entry behavior:
///
/// - **Explicit user input** ([`UserSaveIntent::Exact`],
///   [`UserSaveIntent::Range`], [`UserSaveIntent::Wildcard`],
///   [`UserSaveIntent::Workspace`]) — write the verbatim string. Finalize
///   skips these.
/// - **Dist-tag** (`@latest`, `@beta`, `@next`, etc.) — write the tag
///   literal so the resolver honors that tag, mark [`StagedKind::DistTag`],
///   and let finalize rewrite it to the resolved save spec.
/// - **Bare**, dep already in target dep table, no rewrite-forcing flag —
///   leave the manifest entry alone ("no-churn" rule). Finalize skips it.
/// - **Bare**, otherwise — write [`STAGE_PLACEHOLDER`] so the resolver picks
///   up the new dep. Finalize will replace it with the final save spec once
///   the resolved version is known.
///
/// Reads → mutates → atomically rewrites the manifest in one go. Does
/// NOT touch the lockfile, the install pipeline, or any other manifest.
/// The caller is expected to wrap this call (and the install pipeline +
/// finalize) in a [`crate::manifest_tx::ManifestTransaction`] so a failed
/// install rolls the manifest bytes back to their pre-stage state.
///
/// Returns `Err(LpmError::NotFound)` if the manifest is missing,
/// `Err(LpmError::PackageJson)` for parse/serialize failures.
#[cfg(test)]
pub fn stage_packages_to_manifest(
    pkg_json_path: &Path,
    package_specs: &[String],
    save_dev: bool,
    flags: crate::save_spec::SaveFlags,
) -> Result<StagedManifest, LpmError> {
    stage_packages_to_manifest_with_omit(
        pkg_json_path,
        package_specs,
        save_dev,
        flags,
        InstallOmitPolicy::default(),
    )
}

#[cfg(test)]
pub(crate) fn stage_packages_to_manifest_with_omit(
    pkg_json_path: &Path,
    package_specs: &[String],
    save_dev: bool,
    flags: crate::save_spec::SaveFlags,
    omit_policy: InstallOmitPolicy,
) -> Result<StagedManifest, LpmError> {
    let prepared: Vec<crate::save_spec::PreparedPackageSpec> = package_specs
        .iter()
        .map(|spec| crate::save_spec::PreparedPackageSpec::from_registry_spec(spec))
        .collect::<Result<Vec<_>, _>>()?;
    stage_packages_with_catalog_policy(
        pkg_json_path,
        &prepared,
        save_dev,
        flags,
        &CatalogSavePolicy::manual(),
        STAGE_PLACEHOLDER,
        omit_policy,
    )
}

fn ensure_dep_section_object(doc: &mut serde_json::Value, dep_key: &str) -> Result<(), LpmError> {
    match doc.get(dep_key) {
        Some(serde_json::Value::Object(_)) => Ok(()),
        None | Some(serde_json::Value::Null) => {
            let root = doc.as_object_mut().ok_or_else(|| {
                LpmError::PackageJson("package.json root must be a JSON object".into())
            })?;
            root.insert(dep_key.to_string(), serde_json::json!({}));
            Ok(())
        }
        Some(_) => Err(LpmError::PackageJson(format!(
            "package.json `{dep_key}` must be a JSON object"
        ))),
    }
}

/// Insert `(name, value)` into `doc[dep_key]`, keeping the existing key
/// position when updating an existing entry, inserting in sorted order when
/// the group is already sorted alphabetically, and appending otherwise.
fn insert_dependency_preserving_order(
    doc: &mut serde_json::Value,
    dep_key: &str,
    name: &str,
    value: serde_json::Value,
) -> Result<(), LpmError> {
    ensure_dep_section_object(doc, dep_key)?;
    let map = doc
        .get_mut(dep_key)
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| {
            LpmError::PackageJson(format!("package.json `{dep_key}` must be a JSON object"))
        })?;
    if map.contains_key(name) {
        map.insert(name.to_string(), value);
        return Ok(());
    }
    let already_sorted = {
        let mut prev: Option<&str> = None;
        let mut sorted = true;
        for key in map.keys() {
            if let Some(p) = prev
                && p > key.as_str()
            {
                sorted = false;
                break;
            }
            prev = Some(key.as_str());
        }
        sorted
    };
    if !already_sorted {
        map.insert(name.to_string(), value);
        return Ok(());
    }
    let existing = std::mem::take(map);
    let mut inserted = false;
    for (k, v) in existing {
        if !inserted && k.as_str() > name {
            map.insert(name.to_string(), value.clone());
            inserted = true;
        }
        map.insert(k, v);
    }
    if !inserted {
        map.insert(name.to_string(), value);
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn stage_packages_with_catalog_policy(
    pkg_json_path: &Path,
    package_specs: &[crate::save_spec::PreparedPackageSpec],
    save_dev: bool,
    flags: crate::save_spec::SaveFlags,
    catalog_policy: &CatalogSavePolicy,
    bare_placeholder: &str,
    omit_policy: InstallOmitPolicy,
) -> Result<StagedManifest, LpmError> {
    stage_packages_with_catalog_policy_mode(
        pkg_json_path,
        package_specs,
        save_dev,
        flags,
        catalog_policy,
        bare_placeholder,
        omit_policy,
        false,
    )
}

pub(super) fn stage_packages_in_memory_with_catalog_policy(
    pkg_json_path: &Path,
    package_specs: &[crate::save_spec::PreparedPackageSpec],
    save_dev: bool,
    flags: crate::save_spec::SaveFlags,
    catalog_policy: &CatalogSavePolicy,
    bare_placeholder: &str,
    omit_policy: InstallOmitPolicy,
) -> Result<StagedManifest, LpmError> {
    stage_packages_with_catalog_policy_mode(
        pkg_json_path,
        package_specs,
        save_dev,
        flags,
        catalog_policy,
        bare_placeholder,
        omit_policy,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn stage_packages_with_catalog_policy_mode(
    pkg_json_path: &Path,
    package_specs: &[crate::save_spec::PreparedPackageSpec],
    save_dev: bool,
    flags: crate::save_spec::SaveFlags,
    catalog_policy: &CatalogSavePolicy,
    bare_placeholder: &str,
    omit_policy: InstallOmitPolicy,
    defer_publish: bool,
) -> Result<StagedManifest, LpmError> {
    use crate::save_spec::UserSaveIntent;

    let content = read_manifest_text(pkg_json_path)?;
    let mut doc: serde_json::Value = serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))
        .map_err(|e| LpmError::PackageJson(e.to_string()))?;

    let force_rewrite = flags.forces_rewrite();
    let mut entries: Vec<StagedEntry> = Vec::with_capacity(package_specs.len());
    // Track whether `doc` has been mutated. no-churn rule: when
    // every spec hits the Skipped branch, we must NOT rewrite the file —
    // re-serializing through serde_json::to_string_pretty would normalize
    // indentation and add a trailing newline, which counts as a manifest
    // mutation and trips the placeholder-survival invariant.
    let mut doc_mutated = false;

    for prepared in package_specs {
        let name = prepared.name.clone();
        let intent = prepared.intent.clone();
        let is_bare_reinstall = matches!(intent, UserSaveIntent::Bare);

        // Determine target section matching `manifest_install_deps` effective
        // precedence (`optionalDependencies` > `dependencies` > `devDependencies`)
        // while respecting `--prod` / `--omit` so an active omit never leaves a
        // requested package in an omitted section.
        let in_optional = doc
            .get("optionalDependencies")
            .and_then(serde_json::Value::as_object)
            .is_some_and(|m| m.contains_key(&name));
        let in_deps = doc
            .get("dependencies")
            .and_then(serde_json::Value::as_object)
            .is_some_and(|m| m.contains_key(&name));
        let in_dev = doc
            .get("devDependencies")
            .and_then(serde_json::Value::as_object)
            .is_some_and(|m| m.contains_key(&name));

        let dep_key: &'static str = if save_dev {
            "devDependencies"
        } else if in_optional
            && (!omit_policy.optional
                || (!in_deps && !in_dev && is_bare_reinstall && !force_rewrite))
        {
            "optionalDependencies"
        } else if in_deps {
            "dependencies"
        } else if in_dev && !omit_policy.dev {
            "devDependencies"
        } else {
            "dependencies"
        };

        // On a no-churn bare reinstall where the package already lives in its
        // effective section and no conflicting/shadowing sibling needs cleanup,
        // do NOT touch sibling sections or rewrite the file.
        let existing_spec_in_target = doc
            .get(dep_key)
            .and_then(serde_json::Value::as_object)
            .and_then(|m| m.get(&name))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let has_conflicting_sibling = (save_dev && (in_deps || in_optional))
            || (omit_policy.optional && dep_key != "optionalDependencies" && in_optional);
        if is_bare_reinstall
            && !force_rewrite
            && !has_conflicting_sibling
            && existing_spec_in_target.is_some()
        {
            entries.push(StagedEntry {
                name,
                dep_key,
                intent,
                kind: StagedKind::Skipped,
            });
            continue;
        }

        // Remove duplicates from sibling sections when moving (`-D`, `--prod`,
        // `--omit`) or rewriting an explicit version/range/tag. Ordered by
        // `manifest_install_deps` precedence so moving a duplicated package
        // preserves the highest-precedence range.
        let mut moved_existing_spec: Option<String> = None;
        for other_key in ["optionalDependencies", "dependencies", "devDependencies"] {
            if other_key == dep_key {
                continue;
            }
            let mut emptied = false;
            if let Some(map) = doc
                .get_mut(other_key)
                .and_then(serde_json::Value::as_object_mut)
                && let Some(removed) = map.shift_remove(&name)
            {
                doc_mutated = true;
                if moved_existing_spec.is_none() {
                    moved_existing_spec = removed.as_str().map(str::to_owned);
                }
                if map.is_empty() {
                    emptied = true;
                }
            }
            if emptied && let Some(root) = doc.as_object_mut() {
                root.shift_remove(other_key);
            }
        }

        // Tier 1: explicit user input → write verbatim, mark Final.
        let explicit_literal: Option<String> = match &intent {
            UserSaveIntent::Wildcard => Some("*".to_string()),
            UserSaveIntent::Exact(s)
            | UserSaveIntent::Range(s)
            | UserSaveIntent::Workspace(s)
            | UserSaveIntent::Source(s) => Some(s.clone()),
            UserSaveIntent::Bare | UserSaveIntent::DistTag(_) => None,
        };

        if let Some(literal) = explicit_literal {
            insert_dependency_preserving_order(
                &mut doc,
                dep_key,
                &name,
                serde_json::Value::String(literal),
            )?;
            doc_mutated = true;
            entries.push(StagedEntry {
                name,
                dep_key,
                intent,
                kind: StagedKind::Final,
            });
            continue;
        }

        if let UserSaveIntent::DistTag(tag) = &intent {
            insert_dependency_preserving_order(
                &mut doc,
                dep_key,
                &name,
                serde_json::Value::String(tag.clone()),
            )?;
            doc_mutated = true;
            entries.push(StagedEntry {
                name,
                dep_key,
                intent,
                kind: StagedKind::DistTag,
            });
            continue;
        }

        // Tier 2: bare reinstall moving sections or preserving source specs.
        // Moving into devDependencies removes higher-precedence siblings
        // (optionalDependencies > dependencies), so their range wins over a
        // previously shadowed devDependencies entry.
        let effective_existing = if save_dev && moved_existing_spec.is_some() {
            moved_existing_spec
                .as_deref()
                .or(existing_spec_in_target.as_deref())
        } else {
            existing_spec_in_target
                .as_deref()
                .or(moved_existing_spec.as_deref())
        };
        let preserve_source = if is_bare_reinstall && force_rewrite {
            effective_existing
                .map(|spec| {
                    let effective =
                        resolve_catalog_policy_manifest_spec(&name, spec, catalog_policy)?;
                    manifest_spec_has_source(&name, &effective)
                })
                .transpose()?
                .unwrap_or(false)
        } else {
            false
        };
        if is_bare_reinstall
            && let Some(kept_spec) = effective_existing
            && (!force_rewrite || preserve_source)
        {
            if existing_spec_in_target.as_deref() != Some(kept_spec) {
                insert_dependency_preserving_order(
                    &mut doc,
                    dep_key,
                    &name,
                    serde_json::Value::String(kept_spec.to_string()),
                )?;
                doc_mutated = true;
            }
            entries.push(StagedEntry {
                name,
                dep_key,
                intent,
                kind: StagedKind::Skipped,
            });
            continue;
        }

        // Tier 3: bare install without an existing entry, OR an existing
        // entry that the user explicitly opted to rewrite via a flag.
        // When `--catalog` or `catalogMode` (`strict`/`prefer`) already has an
        // entry for this package, stage that catalog range so resolution stays
        // inside the catalog's version bounds instead of jumping to `latest`.
        let catalog_stage_range =
            if let Some(catalog_name) = catalog_policy.forced_catalog.as_deref() {
                catalog_policy.optional_catalog_entry(catalog_name, &name)
            } else if matches!(
                catalog_policy.mode,
                lpm_workspace::CatalogMode::Strict | lpm_workspace::CatalogMode::Prefer
            ) {
                catalog_policy.optional_catalog_entry("default", &name)
            } else {
                None
            };
        let staged_spec = catalog_stage_range.map_or(bare_placeholder, String::as_str);
        insert_dependency_preserving_order(
            &mut doc,
            dep_key,
            &name,
            serde_json::Value::String(staged_spec.to_string()),
        )?;
        doc_mutated = true;
        entries.push(StagedEntry {
            name,
            dep_key,
            intent,
            kind: StagedKind::Placeholder,
        });
    }

    if defer_publish {
        let original_fingerprint =
            crate::manifest_tx::FileFingerprint::from_bytes(content.as_bytes());
        return Ok(StagedManifest {
            pkg_json_path: pkg_json_path.to_path_buf(),
            entries,
            deferred: Some(DeferredManifestBuffer {
                original_content: content,
                original_fingerprint,
                staged_doc: doc,
                doc_mutated,
            }),
        });
    }

    // Only rewrite the file if we actually changed the document. The
    // all-Skipped path leaves the manifest exactly as the user wrote it,
    // including their original whitespace and trailing newline (or lack
    // thereof). This is what the row 12 no-churn workflow test asserts
    // byte-for-byte.
    if doc_mutated {
        let updated = lpm_common::json_edit::format_json_like_original(&content, &doc)
            .map_err(|e| LpmError::PackageJson(e.to_string()))?;
        let staged_placeholders: Vec<crate::install_recovery::StagedPlaceholder> = entries
            .iter()
            .filter(|entry| matches!(entry.kind, StagedKind::Placeholder | StagedKind::DistTag))
            .map(|entry| crate::install_recovery::StagedPlaceholder {
                section: entry.dep_key.to_string(),
                name: entry.name.clone(),
                staged_spec: doc
                    .get(entry.dep_key)
                    .and_then(serde_json::Value::as_object)
                    .and_then(|map| map.get(&entry.name))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string),
            })
            .collect();
        crate::install_recovery::write_manifest_with_staged_placeholders(
            pkg_json_path,
            &content,
            updated,
            &staged_placeholders,
        )?;
    }

    Ok(StagedManifest {
        pkg_json_path: pkg_json_path.to_path_buf(),
        entries,
        deferred: None,
    })
}

/// Build a `name → Version` map for
/// every direct dependency in the resolver's output. Used by the /// finalize step to look up the resolved version of placeholder-staged
/// deps without ambiguity.
///
/// Why this lives next to the install pipeline (not next to the
/// lockfile reader): the resolver's `InstallPackage` struct already
/// carries `is_direct: bool`, computed from membership in the staged
/// manifest's `dependencies` map. Reading the same information from the
/// on-disk lockfile post-install would require either a lockfile-format
/// extension (the lockfile has no direct/transitive flag) or a
/// vulnerable-to-collision flat name scan over `lockfile.packages`.
///
/// This function trusts the resolver's `is_direct` and ignores every
/// transitive entry. If the same name appears as direct more than once
/// (which would be a resolver bug, not a bug), the LAST entry
/// wins and we log a warning.
///
/// Returns an empty map if `packages` is empty or has no direct entries.
pub(super) fn collect_direct_versions(
    packages: &[InstallPackage],
) -> HashMap<String, lpm_semver::Version> {
    let mut map = HashMap::new();
    for p in packages.iter().filter(|p| p.is_direct) {
        match lpm_semver::Version::parse(&p.version) {
            Ok(v) => {
                let slots = p
                    .root_link_names
                    .as_deref()
                    .filter(|names| !names.is_empty());
                if let Some(slots) = slots {
                    for slot in slots {
                        if map.insert(slot.clone(), v.clone()).is_some() {
                            tracing::warn!(
                                "dependency slot `{}` appears as a direct dep more than once \
                                 in resolver output — last entry wins. This indicates a resolver bug.",
                                slot
                            );
                        }
                    }
                } else if map.insert(p.name.clone(), v).is_some() {
                    tracing::warn!(
                        "package `{}` appears as a direct dep more than once \
                         in resolver output — last entry wins. This indicates a resolver bug.",
                        p.name
                    );
                }
            }
            Err(e) => {
                tracing::warn!(
                    "resolved version `{}` for direct dep `{}` did not parse \
                     as semver: {e}. Finalize will surface a missing-version error.",
                    p.version,
                    p.name
                );
            }
        }
    }
    map
}

pub(super) fn enforce_registry_integrity_policy(
    packages: &[InstallPackage],
    strict_integrity: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    for package in packages {
        if package.integrity.is_some() || !install_package_is_registry_source(package) {
            continue;
        }
        if strict_integrity {
            return Err(LpmError::InstallPolicy(format!(
                "--strict-integrity: registry package {}@{} has no dist.integrity or dist.shasum. \
                 Refusing to install an unverified registry tarball.",
                package.name, package.version
            )));
        }
        tracing::warn!(
            target: "lpm_cli::install",
            package = %package.name,
            version = %package.version,
            "registry package has no dist.integrity or dist.shasum; download will be verified only after trust-on-first-use"
        );
        if !json_output {
            output::warn(&format!(
                "registry package {}@{} has no integrity hash; pinning trust-on-first-use",
                lpm_common::sanitize_terminal_inline(&package.name),
                lpm_common::sanitize_terminal_inline(&package.version)
            ));
        }
    }
    Ok(())
}

/// Hydrate missing integrity hashes (and any missing registry signatures or
/// publish timestamps) for replayed registry rows before spawning download
/// overlap or running signature verification.
///
/// Returns the `install_pkg_key` set of every registry row that started with
/// `integrity: None`, so mutable installs write back only repaired rows while
/// frozen installs verify in memory without touching `lpm.lock`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn hydrate_missing_lockfile_integrities(
    client: &RegistryClient,
    route_table: &RouteTable,
    packages: &mut [InstallPackage],
    packages_for_lockfile: Option<&mut [InstallPackage]>,
    packages_as_published: Option<&mut [InstallPackage]>,
    strict_integrity: bool,
    frozen_lockfile_active: bool,
    json_output: bool,
) -> Result<HashSet<String>, LpmError> {
    let mut missing_keys = HashSet::new();
    let mut unique_targets: Vec<(String, String, String)> = Vec::new();
    let mut seen_targets: HashSet<(String, String, String)> = HashSet::new();
    for package in packages.iter() {
        if package.integrity.is_some() || !install_package_is_registry_source(package) {
            continue;
        }
        if strict_integrity {
            return Err(LpmError::InstallPolicy(format!(
                "--strict-integrity: lpm.lock has no integrity hash for {}@{}. \
                 Run `lpm install` without --strict-integrity to repair lpm.lock.",
                package.name, package.version,
            )));
        }
        missing_keys.insert(install_pkg_key(package));
        let coord = (
            package.name.clone(),
            package.version.clone(),
            package.source.clone(),
        );
        if seen_targets.insert(coord.clone()) {
            unique_targets.push(coord);
        }
    }
    if unique_targets.is_empty() {
        return Ok(missing_keys);
    }

    struct HydratedVersion {
        integrity: Option<String>,
        signatures: Vec<lpm_registry::RegistrySignature>,
        published_at: Option<String>,
    }

    // Group requested versions by package name so each packument is fetched
    // once and hydrated with bounded concurrency.
    let mut versions_by_name: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for (name, version, source) in unique_targets {
        versions_by_name
            .entry(name)
            .or_default()
            .push((version, source));
    }

    type HydratedCoord = (String, String, String);

    use futures::stream::{self, StreamExt as _, TryStreamExt as _};
    const HYDRATION_CONCURRENCY: usize = 16;

    let hydrated_batches: Vec<Vec<(HydratedCoord, HydratedVersion)>> =
        stream::iter(versions_by_name.into_iter().map(|(name, version_sources)| async move {
            let is_lpm = lpm_common::package_name::is_lpm_package(&name);
            let route = (!is_lpm).then(|| route_table.route_for_package(&name));
            let mut metadata = if is_lpm {
                let pkg_name = lpm_common::PackageName::parse(&name)?;
                client.get_package_metadata(&pkg_name).await
            } else {
                client
                    .get_npm_metadata_routed(&name, route.clone().expect("npm route"))
                    .await
            }
            .map_err(|error| {
                LpmError::Lockfile(format!(
                    "lpm.lock has no integrity hash for {name}, and registry metadata \
                     could not be fetched to verify it: {error}"
                ))
            })?;

            // If a cached packument is missing any locked version, revalidate once.
            let missing_from_cached = version_sources
                .iter()
                .any(|(version, _)| metadata.version(version).is_none());
            if missing_from_cached {
                let refreshed = if is_lpm {
                    let pkg_name = lpm_common::PackageName::parse(&name)?;
                    client
                        .revalidate_package_metadata_with_timings(&pkg_name)
                        .await
                        .map(|result| result.metadata)
                } else {
                    client
                        .revalidate_npm_metadata_routed(&name, route.clone().expect("npm route"))
                        .await
                };
                if let Ok(fresh) = refreshed {
                    metadata = fresh;
                }
            }

            let mut results = Vec::with_capacity(version_sources.len());
            for (version, source) in version_sources {
                let exact_fallback;
                let (ver, published_at) = if let Some(ver) = metadata.version(&version) {
                    (ver, metadata.time.get(&version).cloned())
                } else if !is_lpm {
                    exact_fallback = client
                        .get_npm_version_metadata_routed(
                            &name,
                            &version,
                            route.clone().expect("npm route"),
                        )
                        .await
                        .map_err(|error| {
                            LpmError::Lockfile(format!(
                                "lpm.lock has no integrity hash for {name}@{version}, and version \
                                 {version} was not found in registry metadata: {error}"
                            ))
                        })?;
                    let ver = exact_fallback.version(&version).ok_or_else(|| {
                        LpmError::Lockfile(format!(
                            "lpm.lock has no integrity hash for {name}@{version}, and version \
                             {version} was not found in registry metadata"
                        ))
                    })?;
                    (ver, exact_fallback.time.get(&version).cloned())
                } else {
                    return Err(LpmError::Lockfile(format!(
                        "lpm.lock has no integrity hash for {name}@{version}, and version \
                         {version} was not found in registry metadata"
                    )));
                };

                let integrity = ver.integrity_or_shasum().map(std::borrow::Cow::into_owned);
                if let Some(ref sri) = integrity {
                    lpm_common::Sri::parse(sri)?;
                } else if frozen_lockfile_active {
                    return Err(LpmError::Lockfile(format!(
                        "Frozen lockfile error: lpm.lock has no integrity hash for {name}@{version}, \
                         and registry metadata provides no dist.integrity or dist.shasum"
                    )));
                }
                let signatures = ver
                    .dist
                    .as_ref()
                    .and_then(|dist| dist.signatures.clone())
                    .unwrap_or_default();

                results.push((
                    (name.clone(), version, source),
                    HydratedVersion {
                        integrity,
                        signatures,
                        published_at,
                    },
                ));
            }
            Ok::<_, LpmError>(results)
        }))
        .buffer_unordered(HYDRATION_CONCURRENCY)
        .try_collect()
        .await?;

    let mut hydrated_by_coord: HashMap<(String, String, String), HydratedVersion> = HashMap::new();
    let mut frozen_verified_labels: Vec<String> = Vec::new();
    for batch in hydrated_batches {
        for (coord, hydrated) in batch {
            if frozen_lockfile_active && hydrated.integrity.is_some() {
                frozen_verified_labels.push(format!(
                    "{}@{}",
                    lpm_common::sanitize_terminal_inline(&coord.0),
                    lpm_common::sanitize_terminal_inline(&coord.1),
                ));
            }
            hydrated_by_coord.insert(coord, hydrated);
        }
    }

    if frozen_lockfile_active && !frozen_verified_labels.is_empty() && !json_output {
        frozen_verified_labels.sort();
        frozen_verified_labels.dedup();
        if frozen_verified_labels.len() == 1 {
            output::warn(&format!(
                "lpm.lock has no integrity hash for {}; verifying against registry metadata \
                 without modifying lpm.lock (run `lpm install` to repair lpm.lock)",
                frozen_verified_labels[0],
            ));
        } else {
            let preview: Vec<&str> = frozen_verified_labels
                .iter()
                .take(5)
                .map(String::as_str)
                .collect();
            let suffix = if frozen_verified_labels.len() > preview.len() {
                format!(
                    ", and {} more",
                    frozen_verified_labels.len() - preview.len()
                )
            } else {
                String::new()
            };
            output::warn(&format!(
                "lpm.lock has no integrity hash for {} packages ({}{}); verifying against \
                 registry metadata without modifying lpm.lock (run `lpm install` to repair lpm.lock)",
                frozen_verified_labels.len(),
                preview.join(", "),
                suffix,
            ));
        }
    }

    let apply_hydrated = |slice: &mut [InstallPackage]| {
        for package in slice {
            if !install_package_is_registry_source(package) {
                continue;
            }
            let coord = (
                package.name.clone(),
                package.version.clone(),
                package.source.clone(),
            );
            let Some(hydrated) = hydrated_by_coord.get(&coord) else {
                continue;
            };
            if package.integrity.is_none()
                && let Some(sri) = hydrated.integrity.as_ref()
            {
                package.integrity = Some(sri.clone());
            }
            if package.registry_signatures.is_empty() && !hydrated.signatures.is_empty() {
                package.registry_signatures = hydrated.signatures.clone();
            }
            if package.registry_published_at.is_none()
                && let Some(published_at) = hydrated.published_at.as_ref()
            {
                package.registry_published_at = Some(published_at.clone());
            }
        }
    };

    apply_hydrated(packages);
    if let Some(lockfile_slice) = packages_for_lockfile {
        apply_hydrated(lockfile_slice);
    }
    if let Some(published_slice) = packages_as_published {
        apply_hydrated(published_slice);
    }

    Ok(missing_keys)
}

pub(super) async fn enforce_registry_signature_policy(
    client: Arc<RegistryClient>,
    route_table: &RouteTable,
    packages: &mut [InstallPackage],
    json_output: bool,
    allow_metadata_hydration: bool,
    timings: Option<Arc<crate::registry_signatures::RegistrySignatureTimings>>,
) -> Result<(), LpmError> {
    let inputs = registry_signature_inputs_from_install_packages(packages);
    if inputs.is_empty() {
        return Ok(());
    }

    let report = crate::registry_signatures::verify_packages_with_timings(
        client,
        route_table.clone(),
        inputs,
        allow_metadata_hydration,
        timings,
    )
    .await;

    if report.has_failures() {
        if !json_output {
            install_ui::warn_untrusted(&format!(
                "Registry signatures · {} verified · {} not verified",
                report.verified(),
                report.not_verified()
            ));
            for package in report.not_verified_packages().take(10) {
                let reason = package
                    .reason
                    .as_ref()
                    .map_or_else(|| "not verified".to_string(), |reason| reason.human());
                let package_id = package.package_id();
                install_ui::detail_line(crate::install_ui::terminal_line!(
                    "  {}  {}",
                    install_ui::yellow(&package_id),
                    lpm_common::sanitize_terminal_inline(&reason)
                ));
            }
        }
        return Err(LpmError::InstallPolicy(registry_signature_failure_message(
            &report,
        )));
    }

    // Propagate any metadata hydrated during signature verification back onto
    // the install packages so downstream tarball downloads verify the exact
    // integrity digest covered by the verified signature.
    for (package, result) in packages.iter_mut().zip(report.packages.iter()) {
        if package.integrity.is_none()
            && let Some(sri) = result.hydrated_integrity.as_ref()
        {
            package.integrity = Some(sri.clone());
        }
        if package.registry_signatures.is_empty() && !result.hydrated_signatures.is_empty() {
            package.registry_signatures = result.hydrated_signatures.clone();
        }
        if package.registry_published_at.is_none()
            && let Some(published_at) = result.hydrated_published_at.as_ref()
        {
            package.registry_published_at = Some(published_at.clone());
        }
    }

    if !json_output {
        install_ui::done_untrusted(&format!(
            "Registry signatures verified · {} verified",
            report.verified()
        ));
    }
    Ok(())
}

pub(super) fn registry_signature_failure_message(
    report: &crate::registry_signatures::RegistrySignatureReport,
) -> String {
    let sample = report
        .not_verified_packages()
        .take(5)
        .map(|package| {
            let reason = package
                .reason
                .as_ref()
                .map_or_else(|| "not verified".to_string(), |reason| reason.human());
            format!("{} ({reason})", package.package_id())
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "registry signature verification failed for {} package(s): {}",
        report.not_verified(),
        sample
    )
}

pub(super) fn registry_signature_inputs_from_install_packages(
    packages: &[InstallPackage],
) -> Vec<crate::registry_signatures::RegistrySignatureInput> {
    packages
        .iter()
        .map(
            |package| crate::registry_signatures::RegistrySignatureInput {
                name: package.name.clone(),
                version: package.version.clone(),
                source: Some(package.source.clone()),
                resolved_url: None,
                integrity: package.integrity.clone(),
                signatures: package.registry_signatures.clone(),
                published_at: package.registry_published_at.clone(),
            },
        )
        .collect()
}

pub(super) fn lockfile_registry_signatures(
    signatures: &[lpm_registry::RegistrySignature],
) -> Vec<lpm_lockfile::LockedRegistrySignature> {
    signatures
        .iter()
        .map(|signature| lpm_lockfile::LockedRegistrySignature {
            keyid: signature.keyid.clone(),
            sig: signature.sig.clone(),
        })
        .collect()
}

pub(super) fn install_registry_signatures(
    signatures: &[lpm_lockfile::LockedRegistrySignature],
) -> Vec<lpm_registry::RegistrySignature> {
    signatures
        .iter()
        .map(|signature| lpm_registry::RegistrySignature {
            keyid: signature.keyid.clone(),
            sig: signature.sig.clone(),
        })
        .collect()
}

pub(super) fn install_package_is_registry_source(package: &InstallPackage) -> bool {
    matches!(
        package.source_kind(),
        Ok(lpm_lockfile::Source::Registry { .. })
    )
}

/// Replay the stage decisions against the
/// current manifest using the resolver's output, replacing any
/// deferred entries with the final save spec computed by
/// [`crate::save_spec::decide_saved_dependency_spec`].
///
/// `resolved_versions` maps direct-dep names → the concrete version
/// the resolver picked. Deferred entries missing from this map are treated
/// as "the resolver dropped them", which is a hard error: the install
/// pipeline succeeded but failed to resolve a top-level dep, which would
/// silently leave a provisional spec in the manifest. Better to surface it.
///
/// Reads the manifest fresh from disk so any unrelated edits the install
/// pipeline made (it doesn't make any today, but this future-proofs us)
/// are preserved. Atomic rewrite, same pretty-print conventions as stage.
///
/// Skips entirely if [`StagedManifest::needs_finalize`] is `false` — nothing
/// to do, and we avoid the read/write round-trip.
#[cfg(test)]
pub fn finalize_packages_in_manifest(
    staged: &StagedManifest,
    resolved_versions: &HashMap<String, lpm_semver::Version>,
    flags: crate::save_spec::SaveFlags,
    config: crate::save_spec::SaveConfig,
) -> Result<(), LpmError> {
    finalize_packages_in_manifest_with_catalog_policy(
        staged,
        resolved_versions,
        flags,
        config,
        &CatalogSavePolicy::manual(),
    )
}

pub(super) struct PreFetchWrittenManifest {
    pub(super) baseline_doc: Option<serde_json::Value>,
    pub(super) written_doc: serde_json::Value,
    pub(super) written_fingerprint: crate::manifest_tx::FileFingerprint,
}

pub struct AddManifestFinalizer<'a> {
    pub(super) staged: &'a StagedManifest,
    pub(super) save_flags: crate::save_spec::SaveFlags,
    pub(super) save_config: crate::save_spec::SaveConfig,
    pub(super) catalog_policy: &'a CatalogSavePolicy,
    pub(super) cleanup_unused_catalogs: bool,
    pub(super) finalized: &'a std::sync::atomic::AtomicBool,
    pub(super) disk_mutated: Option<&'a std::sync::atomic::AtomicBool>,
    pub(super) manifest_written: Option<&'a std::sync::atomic::AtomicBool>,
    pub(super) rebased_original: Option<&'a std::sync::Mutex<Option<Vec<u8>>>>,
    pub(super) pre_fetch_written: Option<PreFetchWrittenManifest>,
}

impl AddManifestFinalizer<'_> {
    pub(super) fn mark_disk_mutated(&self) {
        if let Some(flag) = self.disk_mutated {
            flag.store(true, std::sync::atomic::Ordering::Release);
        }
    }

    pub(super) fn mark_manifest_written(&self) {
        if let Some(flag) = self.manifest_written {
            flag.store(true, std::sync::atomic::Ordering::Release);
        }
        self.mark_disk_mutated();
    }

    pub(super) fn rebase_rollback_snapshot(&self, user_edited_bytes: &[u8]) {
        if let Some(slot) = self.rebased_original {
            *slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some(user_edited_bytes.to_vec());
        }
    }
}

pub(super) struct FinalizeManifestResult {
    pub(super) doc_mutated: bool,
    pub(super) concurrent_dep_drift: bool,
    pub(super) warnings: Vec<serde_json::Value>,
    pub(super) baseline_doc: Option<serde_json::Value>,
    pub(super) written_doc: Option<serde_json::Value>,
    pub(super) written_fingerprint: Option<crate::manifest_tx::FileFingerprint>,
}

fn concurrent_dependency_sections_changed(
    orig_doc: &serde_json::Value,
    current_doc: &serde_json::Value,
    staged_doc: &serde_json::Value,
    staged_entries: &[StagedEntry],
) -> bool {
    let is_intentionally_touched = |section: &str, key: &str| {
        staged_entries.iter().any(|entry| {
            if entry.name != key {
                return false;
            }
            if entry.dep_key == section {
                return true;
            }
            // Sibling duplicate removed when moving between dep sections,
            // only if the user did not concurrently modify that sibling entry.
            let orig_sibling = orig_doc
                .get(section)
                .and_then(serde_json::Value::as_object)
                .and_then(|m| m.get(key));
            let cur_sibling = current_doc
                .get(section)
                .and_then(serde_json::Value::as_object)
                .and_then(|m| m.get(key));
            matches!(
                section,
                "dependencies" | "devDependencies" | "optionalDependencies"
            ) && orig_sibling.is_some()
                && (cur_sibling == orig_sibling || cur_sibling.is_none())
                && staged_doc
                    .get(section)
                    .and_then(serde_json::Value::as_object)
                    .and_then(|m| m.get(key))
                    .is_none()
        })
    };
    for section in [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
        "peerDependenciesMeta",
    ] {
        let orig_map = orig_doc.get(section).and_then(serde_json::Value::as_object);
        let cur_map = current_doc
            .get(section)
            .and_then(serde_json::Value::as_object);
        if let Some(orig) = orig_map {
            for (k, v) in orig {
                if is_intentionally_touched(section, k) {
                    continue;
                }
                if cur_map.and_then(|m| m.get(k)) != Some(v) {
                    return true;
                }
            }
        }
        if let Some(cur) = cur_map {
            for (k, v) in cur {
                if is_intentionally_touched(section, k) {
                    continue;
                }
                if orig_map.and_then(|m| m.get(k)) != Some(v) {
                    return true;
                }
            }
        }
    }
    for section in ["bundledDependencies", "bundleDependencies", "overrides"] {
        if orig_doc.get(section) != current_doc.get(section) {
            return true;
        }
    }
    false
}

#[cfg(test)]
pub(super) fn finalize_packages_in_manifest_with_catalog_policy(
    staged: &StagedManifest,
    resolved_versions: &HashMap<String, lpm_semver::Version>,
    flags: crate::save_spec::SaveFlags,
    config: crate::save_spec::SaveConfig,
    catalog_policy: &CatalogSavePolicy,
) -> Result<(), LpmError> {
    finalize_packages_in_manifest_with_catalog_policy_changed(
        staged,
        resolved_versions,
        flags,
        config,
        catalog_policy,
    )?;
    Ok(())
}

#[cfg(test)]
pub(super) fn finalize_packages_in_manifest_with_catalog_policy_changed(
    staged: &StagedManifest,
    resolved_versions: &HashMap<String, lpm_semver::Version>,
    flags: crate::save_spec::SaveFlags,
    config: crate::save_spec::SaveConfig,
    catalog_policy: &CatalogSavePolicy,
) -> Result<bool, LpmError> {
    Ok(
        finalize_packages_in_manifest_with_catalog_policy_changed_with_hook(
            staged,
            resolved_versions,
            flags,
            config,
            catalog_policy,
            false,
            |_| {},
            || {},
        )?
        .doc_mutated,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn finalize_packages_in_manifest_with_catalog_policy_changed_with_hook(
    staged: &StagedManifest,
    resolved_versions: &HashMap<String, lpm_semver::Version>,
    flags: crate::save_spec::SaveFlags,
    config: crate::save_spec::SaveConfig,
    catalog_policy: &CatalogSavePolicy,
    json_output: bool,
    on_rebase: impl FnOnce(&[u8]),
    on_before_write: impl FnOnce(),
) -> Result<FinalizeManifestResult, LpmError> {
    let has_unpublished_deferred = staged.has_unpublished_changes();
    if !has_unpublished_deferred
        && !staged.needs_finalize()
        && !catalog_policy.can_rewrite_manifest()
    {
        return Ok(FinalizeManifestResult {
            doc_mutated: false,
            concurrent_dep_drift: false,
            warnings: Vec::new(),
            baseline_doc: None,
            written_doc: None,
            written_fingerprint: None,
        });
    }

    let (content, mut doc, mut doc_mutated, expected_fingerprint) = if let Some(deferred) =
        staged.deferred.as_ref()
    {
        (
            deferred.original_content.clone(),
            deferred.staged_doc.clone(),
            deferred.doc_mutated,
            Some(deferred.original_fingerprint),
        )
    } else {
        let content = read_manifest_text(&staged.pkg_json_path)?;
        let doc: serde_json::Value = serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))
            .map_err(|e| LpmError::PackageJson(e.to_string()))?;
        (content, doc, false, None)
    };

    for entry in &staged.entries {
        let dep_key = entry.dep_key;
        if catalog_policy.can_rewrite_manifest() {
            let manifest_spec = doc[dep_key][&entry.name].as_str().ok_or_else(|| {
                LpmError::Internal(format!(
                    "catalogMode: missing staged specification for `{}`",
                    entry.name
                ))
            })?;
            let effective_spec =
                resolve_catalog_policy_manifest_spec(&entry.name, manifest_spec, catalog_policy)?;
            if !catalog_save_targets_registry(&entry.name, &effective_spec, catalog_policy)? {
                continue;
            }
        }
        let resolved = resolved_versions.get(&entry.name);

        if let Some(catalog_name) = catalog_policy.forced_catalog.as_deref() {
            let catalog_range = catalog_policy.catalog_entry(catalog_name, &entry.name)?;
            let resolved = resolved.ok_or_else(|| {
                LpmError::Internal(format!(
                    "{}: resolver did not report a concrete version for `{}`",
                    forced_catalog_flag(catalog_name),
                    entry.name
                ))
            })?;
            if catalog_range_matches_resolved(&entry.name, catalog_range, resolved)? {
                let catalog_ref = catalog_reference(catalog_name);
                if doc[dep_key][&entry.name].as_str() != Some(catalog_ref.as_str()) {
                    doc[dep_key][&entry.name] = serde_json::Value::String(catalog_ref);
                    doc_mutated = true;
                }
                continue;
            }

            let requested_spec = catalog_mode_requested_spec(&entry.intent, resolved);
            return Err(forced_catalog_mismatch_error(
                catalog_name,
                &entry.name,
                &requested_spec,
                catalog_range,
            ));
        }

        if !matches!(catalog_policy.mode, lpm_workspace::CatalogMode::Manual) {
            if let Some(catalog_range) =
                catalog_policy.optional_catalog_entry("default", &entry.name)
            {
                let resolved = resolved.ok_or_else(|| {
                    LpmError::Internal(format!(
                        "catalogMode: resolver did not report a concrete version for `{}`",
                        entry.name
                    ))
                })?;
                if catalog_range_matches_resolved(&entry.name, catalog_range, resolved)? {
                    if doc[dep_key][&entry.name].as_str() != Some("catalog:") {
                        doc[dep_key][&entry.name] =
                            serde_json::Value::String("catalog:".to_string());
                        doc_mutated = true;
                    }
                    continue;
                }

                let requested_spec = catalog_mode_requested_spec(&entry.intent, resolved);
                match catalog_policy.mode {
                    lpm_workspace::CatalogMode::Strict => {
                        return Err(catalog_mode_mismatch_error(
                            &entry.name,
                            &requested_spec,
                            catalog_range,
                        ));
                    }
                    lpm_workspace::CatalogMode::Prefer => {
                        output::warn(&format!(
                            "Catalog version mismatch for {}: using direct version {} instead of catalog:{}.",
                            lpm_common::sanitize_terminal_inline(&entry.name),
                            lpm_common::sanitize_terminal_inline(&requested_spec),
                            lpm_common::sanitize_terminal_inline(catalog_range)
                        ));
                    }
                    lpm_workspace::CatalogMode::Manual => unreachable!("guarded above"),
                }
            } else if matches!(catalog_policy.mode, lpm_workspace::CatalogMode::Strict) {
                return Err(LpmError::Workspace(format!(
                    "catalogMode strict rejected {}: no default catalog entry exists for this package",
                    entry.name
                )));
            }
        }

        if matches!(entry.kind, StagedKind::Placeholder | StagedKind::DistTag) {
            let staged_spec = match (&entry.kind, &entry.intent) {
                (StagedKind::Placeholder, _) => STAGE_PLACEHOLDER.to_string(),
                (StagedKind::DistTag, crate::save_spec::UserSaveIntent::DistTag(tag)) => {
                    tag.clone()
                }
                _ => unreachable!("deferred staged entry must be bare placeholder or dist-tag"),
            };

            let resolved = resolved.ok_or_else(|| {
                LpmError::Internal(format!(
                    "finalize: resolver did not report a concrete version for `{}` \
                     (staged with provisional spec `{staged_spec}`). Refusing to leave the \
                     provisional spec in {}.",
                    entry.name,
                    staged.pkg_json_path.display(),
                ))
            })?;

            let decision = crate::save_spec::decide_saved_dependency_spec(
                &entry.intent,
                resolved,
                flags,
                config,
            );

            doc[dep_key][&entry.name] = serde_json::Value::String(decision.spec_to_write);
            doc_mutated = true;
        }
    }

    if doc_mutated {
        if let Some(expected_fp) = expected_fingerprint {
            let current_fp = crate::manifest_tx::PathFingerprint::from_path(&staged.pkg_json_path)
                .map_err(LpmError::Io)?;
            if current_fp != crate::manifest_tx::PathFingerprint::File(expected_fp) {
                let current_content = read_manifest_text(&staged.pkg_json_path)?;
                let mut current_doc: serde_json::Value = serde_json::from_str(
                    lpm_common::strip_utf8_bom_str(&current_content),
                )
                .map_err(|e| {
                    LpmError::PackageJson(format!(
                        "{} changed on disk during install and is no longer valid JSON: {e}",
                        staged.pkg_json_path.display()
                    ))
                })?;
                if !current_doc.is_object() {
                    return Err(LpmError::PackageJson(format!(
                        "{} root must be a JSON object",
                        staged.pkg_json_path.display()
                    )));
                }
                let pre_merge_baseline_doc = current_doc.clone();
                let orig_doc: serde_json::Value =
                    serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))
                        .map_err(|e| LpmError::PackageJson(e.to_string()))?;
                let mut warnings = Vec::new();
                let mut concurrent_dep_drift = concurrent_dependency_sections_changed(
                    &orig_doc,
                    &current_doc,
                    &doc,
                    &staged.entries,
                );
                let mut merged_mutated = false;
                for entry in &staged.entries {
                    let dep_key = entry.dep_key;
                    let Some(desired_val) = doc
                        .get(dep_key)
                        .and_then(serde_json::Value::as_object)
                        .and_then(|m| m.get(&entry.name))
                        .cloned()
                    else {
                        continue;
                    };
                    // Remove sibling duplicates if our staged doc removed them and the
                    // sibling entry still matches what was originally on disk.
                    for other_key in ["optionalDependencies", "dependencies", "devDependencies"] {
                        if other_key == dep_key {
                            continue;
                        }
                        let orig_sibling = orig_doc
                            .get(other_key)
                            .and_then(serde_json::Value::as_object)
                            .and_then(|m| m.get(&entry.name));
                        let staged_sibling = doc
                            .get(other_key)
                            .and_then(serde_json::Value::as_object)
                            .and_then(|m| m.get(&entry.name));
                        if orig_sibling.is_some()
                            && staged_sibling.is_none()
                            && let Some(cur_map) = current_doc
                                .get_mut(other_key)
                                .and_then(serde_json::Value::as_object_mut)
                            && cur_map.get(&entry.name) == orig_sibling
                        {
                            cur_map.shift_remove(&entry.name);
                            merged_mutated = true;
                            if cur_map.is_empty()
                                && let Some(root) = current_doc.as_object_mut()
                            {
                                root.shift_remove(other_key);
                            }
                        }
                    }
                    let orig_val = orig_doc
                        .get(dep_key)
                        .and_then(serde_json::Value::as_object)
                        .and_then(|m| m.get(&entry.name));
                    let cur_val = current_doc
                        .get(dep_key)
                        .and_then(serde_json::Value::as_object)
                        .and_then(|m| m.get(&entry.name))
                        .cloned();
                    match cur_val {
                        None => {
                            if orig_val.is_some() {
                                // The user concurrently removed an existing dependency that
                                // this command was updating; preserve the deletion instead
                                // of resurrecting it.
                                concurrent_dep_drift = true;
                                let message = format!(
                                    "{} was edited concurrently for `{}`; keeping your removal",
                                    staged.pkg_json_path.display(),
                                    lpm_common::sanitize_terminal_inline(&entry.name),
                                );
                                if !json_output {
                                    output::warn(&message);
                                }
                                warnings.push(serde_json::json!({
                                    "code": "concurrent_manifest_edit",
                                    "package": entry.name,
                                    "path": staged.pkg_json_path.display().to_string(),
                                    "message": message,
                                }));
                            } else {
                                insert_dependency_preserving_order(
                                    &mut current_doc,
                                    dep_key,
                                    &entry.name,
                                    desired_val,
                                )?;
                                merged_mutated = true;
                            }
                        }
                        Some(ref existing)
                            if Some(existing) == orig_val
                                || (staged.deferred.is_none()
                                    && matches!(existing.as_str(), Some("*" | "latest"))) =>
                        {
                            if existing != &desired_val {
                                insert_dependency_preserving_order(
                                    &mut current_doc,
                                    dep_key,
                                    &entry.name,
                                    desired_val,
                                )?;
                                merged_mutated = true;
                            }
                        }
                        Some(ref existing) if existing == &desired_val => {}
                        Some(_) => {
                            concurrent_dep_drift = true;
                            let message = format!(
                                "{} was edited concurrently for `{}`; keeping your edit",
                                staged.pkg_json_path.display(),
                                lpm_common::sanitize_terminal_inline(&entry.name),
                            );
                            if !json_output {
                                output::warn(&message);
                            }
                            warnings.push(serde_json::json!({
                                "code": "concurrent_manifest_edit",
                                "package": entry.name,
                                "path": staged.pkg_json_path.display().to_string(),
                                "message": message,
                            }));
                        }
                    }
                }
                if concurrent_dep_drift {
                    let message = format!(
                        "{} dependencies changed concurrently during install; your edits were preserved. Run `lpm install` to reconcile `lpm.lock` and `node_modules`.",
                        staged.pkg_json_path.display(),
                    );
                    if !json_output {
                        output::warn(&message);
                    }
                    warnings.push(serde_json::json!({
                        "code": "concurrent_manifest_edit",
                        "path": staged.pkg_json_path.display().to_string(),
                        "message": message,
                    }));
                }
                let mut written_fingerprint = None;
                let mut written_doc = None;
                let mut baseline_doc = None;
                if merged_mutated {
                    let updated = lpm_common::json_edit::format_json_like_original(
                        &current_content,
                        &current_doc,
                    )
                    .map_err(|e| LpmError::PackageJson(e.to_string()))?;
                    written_fingerprint = Some(crate::manifest_tx::FileFingerprint::from_bytes(
                        updated.as_bytes(),
                    ));
                    written_doc = Some(current_doc);
                    baseline_doc = Some(pre_merge_baseline_doc);
                    crate::install_recovery::write_manifest_merging_concurrent_edit(
                        &staged.pkg_json_path,
                        &current_content,
                        &current_content,
                        Some(updated.as_bytes()),
                        || {
                            on_rebase(current_content.as_bytes());
                            on_before_write();
                        },
                    )?;
                } else if crate::install_recovery::has_active_record(&staged.pkg_json_path) {
                    crate::install_recovery::write_manifest_merging_concurrent_edit(
                        &staged.pkg_json_path,
                        &current_content,
                        &current_content,
                        None,
                        || on_rebase(current_content.as_bytes()),
                    )?;
                }
                return Ok(FinalizeManifestResult {
                    doc_mutated: merged_mutated,
                    concurrent_dep_drift,
                    warnings,
                    baseline_doc,
                    written_doc,
                    written_fingerprint,
                });
            }
        }
        let updated = lpm_common::json_edit::format_json_like_original(&content, &doc)
            .map_err(|e| LpmError::PackageJson(e.to_string()))?;
        let written_fingerprint = Some(crate::manifest_tx::FileFingerprint::from_bytes(
            updated.as_bytes(),
        ));
        crate::install_recovery::write_manifest_with_verified_hook(
            &staged.pkg_json_path,
            &content,
            updated,
            on_before_write,
        )?;
        return Ok(FinalizeManifestResult {
            doc_mutated,
            concurrent_dep_drift: false,
            warnings: Vec::new(),
            baseline_doc: None,
            written_doc: Some(doc),
            written_fingerprint,
        });
    }
    Ok(FinalizeManifestResult {
        doc_mutated,
        concurrent_dep_drift: false,
        warnings: Vec::new(),
        baseline_doc: None,
        written_doc: None,
        written_fingerprint: None,
    })
}

/// Compute the rollback baseline for a concurrently edited manifest: start from
/// the user's on-disk document and revert only the dependency entries that this
/// install staged/published back to their pre-install values (including moved
/// sibling entries), while preserving all concurrent user edits.
fn rollback_baseline_for_concurrent_edit(
    current_content: &str,
    current_doc: &serde_json::Value,
    orig_doc: &serde_json::Value,
    pre_fetch_written_doc: &serde_json::Value,
    staged_entries: &[StagedEntry],
) -> Result<String, LpmError> {
    let mut baseline_doc = current_doc.clone();
    for entry in staged_entries {
        let dep_key = entry.dep_key;
        let orig_val = orig_doc
            .get(dep_key)
            .and_then(serde_json::Value::as_object)
            .and_then(|m| m.get(&entry.name));
        let written_val = pre_fetch_written_doc
            .get(dep_key)
            .and_then(serde_json::Value::as_object)
            .and_then(|m| m.get(&entry.name));
        let cur_val = baseline_doc
            .get(dep_key)
            .and_then(serde_json::Value::as_object)
            .and_then(|m| m.get(&entry.name))
            .cloned();
        let primary_matches_written = written_val.is_some() && cur_val.as_ref() == written_val;
        if primary_matches_written && written_val != orig_val {
            match orig_val {
                Some(orig) => {
                    insert_dependency_preserving_order(
                        &mut baseline_doc,
                        dep_key,
                        &entry.name,
                        orig.clone(),
                    )?;
                }
                None => {
                    let orig_had_section = orig_doc.get(dep_key).is_some();
                    if let Some(map) = baseline_doc
                        .get_mut(dep_key)
                        .and_then(serde_json::Value::as_object_mut)
                    {
                        map.shift_remove(&entry.name);
                        if map.is_empty()
                            && !orig_had_section
                            && let Some(root) = baseline_doc.as_object_mut()
                        {
                            root.shift_remove(dep_key);
                        }
                    }
                }
            }
        }
        if primary_matches_written {
            for other_key in ["optionalDependencies", "dependencies", "devDependencies"] {
                if other_key == dep_key {
                    continue;
                }
                let orig_sibling = orig_doc
                    .get(other_key)
                    .and_then(serde_json::Value::as_object)
                    .and_then(|m| m.get(&entry.name));
                let written_sibling = pre_fetch_written_doc
                    .get(other_key)
                    .and_then(serde_json::Value::as_object)
                    .and_then(|m| m.get(&entry.name));
                let cur_sibling = baseline_doc
                    .get(other_key)
                    .and_then(serde_json::Value::as_object)
                    .and_then(|m| m.get(&entry.name));
                if let Some(orig) = orig_sibling
                    && written_sibling.is_none()
                    && cur_sibling.is_none()
                {
                    insert_dependency_preserving_order(
                        &mut baseline_doc,
                        other_key,
                        &entry.name,
                        orig.clone(),
                    )?;
                }
            }
        }
    }
    lpm_common::json_edit::format_json_like_original(current_content, &baseline_doc)
        .map_err(|e| LpmError::PackageJson(e.to_string()))
}

/// Best-effort failure/cancellation reconciliation for a manifest written at
/// pre-fetch finalization: if the user edited `package.json` while fetches were
/// running and the install then failed or was cancelled, rebase the recovery
/// record and rollback snapshot to the user's edited document with only this
/// install's staged entries reverted so rollback preserves user edits and does
/// not leave a conflicting pending recovery journal behind.
pub(super) fn reconcile_post_fetch_concurrent_manifest_edit_on_failure(
    staged: &StagedManifest,
    pre_fetch: &PreFetchWrittenManifest,
    on_rebase: impl FnOnce(&[u8]),
) {
    let Ok(current_fp) = crate::manifest_tx::PathFingerprint::from_path(&staged.pkg_json_path)
    else {
        return;
    };
    if current_fp == crate::manifest_tx::PathFingerprint::File(pre_fetch.written_fingerprint) {
        return;
    }
    let Ok(current_content) = read_manifest_text(&staged.pkg_json_path) else {
        return;
    };
    let Ok(current_doc) =
        serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&current_content))
    else {
        return;
    };
    if !current_doc.is_object() {
        return;
    }
    let orig_doc: serde_json::Value = if let Some(baseline) = pre_fetch.baseline_doc.as_ref() {
        baseline.clone()
    } else if let Some(deferred) = staged.deferred.as_ref() {
        let Ok(doc) =
            serde_json::from_str(lpm_common::strip_utf8_bom_str(&deferred.original_content))
        else {
            return;
        };
        doc
    } else {
        return;
    };
    let Ok(rollback_baseline) = rollback_baseline_for_concurrent_edit(
        &current_content,
        &current_doc,
        &orig_doc,
        &pre_fetch.written_doc,
        &staged.entries,
    ) else {
        return;
    };
    let _ = crate::install_recovery::write_manifest_merging_concurrent_edit(
        &staged.pkg_json_path,
        &current_content,
        &rollback_baseline,
        None,
        || on_rebase(rollback_baseline.as_bytes()),
    );
}

/// After downloads complete, detect whether the user edited `package.json` on
/// disk while fetches were running after pre-fetch finalization wrote it.
/// If unchanged, returns immediately with zero work. If edited, merges the
/// finalized `staged.entries` into the user's on-disk document while preserving
/// their edits and rebasing recovery/rollback snapshots to their edited bytes.
pub(super) fn reconcile_post_fetch_concurrent_manifest_edit(
    staged: &StagedManifest,
    pre_fetch: &PreFetchWrittenManifest,
    json_output: bool,
    on_rebase: impl FnOnce(&[u8]),
) -> Result<FinalizeManifestResult, LpmError> {
    let pre_fetch_written_doc = &pre_fetch.written_doc;
    let pre_fetch_written_fingerprint = pre_fetch.written_fingerprint;
    let current_fp = crate::manifest_tx::PathFingerprint::from_path(&staged.pkg_json_path)
        .map_err(LpmError::Io)?;
    if current_fp == crate::manifest_tx::PathFingerprint::File(pre_fetch_written_fingerprint) {
        return Ok(FinalizeManifestResult {
            doc_mutated: false,
            concurrent_dep_drift: false,
            warnings: Vec::new(),
            baseline_doc: None,
            written_doc: None,
            written_fingerprint: Some(pre_fetch_written_fingerprint),
        });
    }
    let current_content = read_manifest_text(&staged.pkg_json_path)?;
    let mut current_doc: serde_json::Value =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&current_content)).map_err(|e| {
            LpmError::PackageJson(format!(
                "{} changed on disk during install and is no longer valid JSON: {e}",
                staged.pkg_json_path.display()
            ))
        })?;
    if !current_doc.is_object() {
        return Err(LpmError::PackageJson(format!(
            "{} root must be a JSON object",
            staged.pkg_json_path.display()
        )));
    }
    let orig_doc: serde_json::Value = if let Some(baseline) = pre_fetch.baseline_doc.as_ref() {
        baseline.clone()
    } else if let Some(deferred) = staged.deferred.as_ref() {
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&deferred.original_content))
            .map_err(|e| LpmError::PackageJson(e.to_string()))?
    } else {
        pre_fetch_written_doc.clone()
    };
    let mut warnings = Vec::new();
    let mut concurrent_dep_drift = concurrent_dependency_sections_changed(
        &orig_doc,
        &current_doc,
        pre_fetch_written_doc,
        &staged.entries,
    );
    let pre_merge_current_doc = current_doc.clone();
    let mut merged_mutated = false;
    for entry in &staged.entries {
        let dep_key = entry.dep_key;
        let Some(desired_val) = pre_fetch_written_doc
            .get(dep_key)
            .and_then(serde_json::Value::as_object)
            .and_then(|m| m.get(&entry.name))
            .cloned()
        else {
            continue;
        };
        for other_key in ["optionalDependencies", "dependencies", "devDependencies"] {
            if other_key == dep_key {
                continue;
            }
            let orig_sibling = orig_doc
                .get(other_key)
                .and_then(serde_json::Value::as_object)
                .and_then(|m| m.get(&entry.name));
            let staged_sibling = pre_fetch_written_doc
                .get(other_key)
                .and_then(serde_json::Value::as_object)
                .and_then(|m| m.get(&entry.name));
            if orig_sibling.is_some()
                && staged_sibling.is_none()
                && let Some(cur_map) = current_doc
                    .get_mut(other_key)
                    .and_then(serde_json::Value::as_object_mut)
                && cur_map.get(&entry.name) == orig_sibling
            {
                cur_map.shift_remove(&entry.name);
                merged_mutated = true;
                if cur_map.is_empty()
                    && let Some(root) = current_doc.as_object_mut()
                {
                    root.shift_remove(other_key);
                }
            }
        }
        let orig_val = orig_doc
            .get(dep_key)
            .and_then(serde_json::Value::as_object)
            .and_then(|m| m.get(&entry.name));
        let cur_val = current_doc
            .get(dep_key)
            .and_then(serde_json::Value::as_object)
            .and_then(|m| m.get(&entry.name))
            .cloned();
        match cur_val {
            None => {
                if orig_val.is_some() {
                    concurrent_dep_drift = true;
                    let message = format!(
                        "{} was edited concurrently for `{}`; keeping your removal",
                        staged.pkg_json_path.display(),
                        lpm_common::sanitize_terminal_inline(&entry.name),
                    );
                    if !json_output {
                        output::warn(&message);
                    }
                    warnings.push(serde_json::json!({
                        "code": "concurrent_manifest_edit",
                        "package": entry.name,
                        "path": staged.pkg_json_path.display().to_string(),
                        "message": message,
                    }));
                } else {
                    insert_dependency_preserving_order(
                        &mut current_doc,
                        dep_key,
                        &entry.name,
                        desired_val,
                    )?;
                    merged_mutated = true;
                }
            }
            Some(ref existing) if Some(existing) == orig_val => {
                if existing != &desired_val {
                    insert_dependency_preserving_order(
                        &mut current_doc,
                        dep_key,
                        &entry.name,
                        desired_val,
                    )?;
                    merged_mutated = true;
                }
            }
            Some(ref existing) if existing == &desired_val => {}
            Some(_) => {
                concurrent_dep_drift = true;
                let message = format!(
                    "{} was edited concurrently for `{}`; keeping your edit",
                    staged.pkg_json_path.display(),
                    lpm_common::sanitize_terminal_inline(&entry.name),
                );
                if !json_output {
                    output::warn(&message);
                }
                warnings.push(serde_json::json!({
                    "code": "concurrent_manifest_edit",
                    "package": entry.name,
                    "path": staged.pkg_json_path.display().to_string(),
                    "message": message,
                }));
            }
        }
    }
    if concurrent_dep_drift {
        let message = format!(
            "{} dependencies changed concurrently during install; your edits were preserved. Run `lpm install` to reconcile `lpm.lock` and `node_modules`.",
            staged.pkg_json_path.display(),
        );
        if !json_output {
            output::warn(&message);
        }
        warnings.push(serde_json::json!({
            "code": "concurrent_manifest_edit",
            "path": staged.pkg_json_path.display().to_string(),
            "message": message,
        }));
    }
    let rollback_baseline = rollback_baseline_for_concurrent_edit(
        &current_content,
        &pre_merge_current_doc,
        &orig_doc,
        pre_fetch_written_doc,
        &staged.entries,
    )?;
    let (written_fingerprint, written_doc) = if merged_mutated {
        let updated =
            lpm_common::json_edit::format_json_like_original(&current_content, &current_doc)
                .map_err(|e| LpmError::PackageJson(e.to_string()))?;
        let fp = Some(crate::manifest_tx::FileFingerprint::from_bytes(
            updated.as_bytes(),
        ));
        crate::install_recovery::write_manifest_merging_concurrent_edit(
            &staged.pkg_json_path,
            &current_content,
            &rollback_baseline,
            Some(updated.as_bytes()),
            || on_rebase(rollback_baseline.as_bytes()),
        )?;
        (fp, Some(current_doc))
    } else {
        // User kept the exact finalized entries alongside their other edits:
        // update the recovery baseline in place without rewriting package.json.
        crate::install_recovery::write_manifest_merging_concurrent_edit(
            &staged.pkg_json_path,
            &current_content,
            &rollback_baseline,
            None,
            || on_rebase(rollback_baseline.as_bytes()),
        )?;
        (
            Some(crate::manifest_tx::FileFingerprint::from_bytes(
                current_content.as_bytes(),
            )),
            Some(current_doc),
        )
    };
    Ok(FinalizeManifestResult {
        doc_mutated: merged_mutated,
        concurrent_dep_drift,
        warnings,
        baseline_doc: None,
        written_doc,
        written_fingerprint,
    })
}

pub(super) fn catalog_range_matches_resolved(
    package: &str,
    catalog_range: &str,
    resolved: &lpm_semver::Version,
) -> Result<bool, LpmError> {
    let range = lpm_semver::VersionReq::parse(catalog_range).map_err(|e| {
        LpmError::InvalidVersionRange(format!(
            "catalogMode: invalid default catalog range for `{package}` (`{catalog_range}`): {e}"
        ))
    })?;
    Ok(range.matches(resolved))
}

pub(super) fn catalog_reference(catalog_name: &str) -> String {
    if catalog_name == "default" {
        "catalog:".to_string()
    } else {
        format!("catalog:{catalog_name}")
    }
}

pub(super) fn forced_catalog_flag(catalog_name: &str) -> String {
    if catalog_name == "default" {
        "--catalog".to_string()
    } else {
        format!("--catalog={catalog_name}")
    }
}

pub(super) fn catalog_mode_requested_spec(
    intent: &crate::save_spec::UserSaveIntent,
    resolved: &lpm_semver::Version,
) -> String {
    match intent {
        crate::save_spec::UserSaveIntent::Bare => resolved.to_string(),
        _ => intent_to_range_string(intent),
    }
}

pub(super) fn catalog_mode_mismatch_error(
    package: &str,
    requested_spec: &str,
    catalog_range: &str,
) -> LpmError {
    LpmError::Workspace(format!(
        "catalogMode strict rejected {package}@{requested_spec}: default catalog has catalog:{catalog_range}"
    ))
}

pub(super) fn forced_catalog_mismatch_error(
    catalog_name: &str,
    package: &str,
    requested_spec: &str,
    catalog_range: &str,
) -> LpmError {
    LpmError::Workspace(format!(
        "{} rejected {package}@{requested_spec}: catalog `{catalog_name}` has catalog:{catalog_range}",
        forced_catalog_flag(catalog_name)
    ))
}

pub(super) fn resolve_catalog_policy_manifest_spec(
    package: &str,
    specifier: &str,
    catalog_policy: &CatalogSavePolicy,
) -> Result<String, LpmError> {
    if !specifier.starts_with("catalog:") {
        return Ok(specifier.to_string());
    }

    let mut deps = HashMap::from([(package.to_string(), specifier.to_string())]);
    lpm_workspace::resolve_catalog_protocol(&mut deps, &catalog_policy.catalogs)
        .map_err(catalog_protocol_error_to_lpm)?;
    deps.remove(package).ok_or_else(|| {
        LpmError::Internal(format!(
            "catalogMode: failed to resolve catalog protocol for `{package}`"
        ))
    })
}

fn parse_manifest_spec(package: &str, spec: &str) -> Result<lpm_resolver::Specifier, LpmError> {
    let invalid = |error: lpm_resolver::SpecifierParseError| {
        LpmError::PackageJson(format!(
            "dep '{}' in package.json has invalid spec '{}': {}",
            lpm_common::sanitize_terminal_inline(package),
            lpm_common::sanitize_terminal_inline(&lpm_resolver::spec_without_url_secrets(spec)),
            error.reason(),
        ))
    };
    let normalized = lpm_resolver::normalize_jsr_dependency(package, spec).map_err(invalid)?;
    lpm_resolver::Specifier::parse(normalized.as_deref().unwrap_or(spec)).map_err(invalid)
}

fn manifest_spec_has_source(package: &str, spec: &str) -> Result<bool, LpmError> {
    Ok(!matches!(
        parse_manifest_spec(package, spec)?,
        lpm_resolver::Specifier::SemverRange(_)
    ))
}

fn catalog_save_targets_registry(
    package: &str,
    spec: &str,
    policy: &CatalogSavePolicy,
) -> Result<bool, LpmError> {
    if !manifest_spec_has_source(package, spec)? {
        return Ok(true);
    }
    if let Some(catalog) = policy.forced_catalog.as_deref() {
        return Err(LpmError::Workspace(format!(
            "{} cannot replace a source dependency: {}@{}",
            forced_catalog_flag(catalog),
            lpm_common::sanitize_terminal_inline(package),
            lpm_common::sanitize_terminal_inline(&lpm_resolver::spec_without_url_secrets(spec)),
        )));
    }
    // A range policy cannot replace a local, aliased, or remote source identity.
    Ok(false)
}

pub(super) async fn resolve_catalog_policy_candidate_version(
    client: &RegistryClient,
    route_table: &RouteTable,
    workspace: Option<&lpm_workspace::Workspace>,
    package: &str,
    requested_spec: &str,
    resolution_mode: lpm_resolver::ResolutionMode,
    before_cutoff_nanos: Option<i128>,
) -> Result<lpm_semver::Version, LpmError> {
    if let Some(version) = matching_workspace_version(workspace, package, requested_spec) {
        return Ok(version);
    }
    let prefer_lowest = resolution_mode == lpm_resolver::ResolutionMode::LowestDirect;
    let is_lpm = lpm_common::package_name::is_lpm_package(package);
    let before_policy = before_cutoff_nanos.map(|cutoff| {
        lpm_resolver::ResolverPolicy::default()
            .with_before_cutoff_nanos(Some(cutoff))
            .with_resolution_mode(resolution_mode)
    });
    let route = (!is_lpm).then(|| route_table.route_for_package(package));
    let mut metadata = if is_lpm {
        let pkg_name = lpm_common::PackageName::parse(package)?;
        client.get_package_metadata(&pkg_name).await?
    } else {
        let route = route.clone().expect("non-lpm package has route");
        let mut meta = client
            .get_npm_metadata_routed(package, route.clone())
            .await?;
        if let Some(policy) = before_policy.as_ref() {
            crate::release_age_selection::hydrate_release_times_if_needed(
                client,
                &mut meta,
                policy,
                crate::release_age_selection::ReleaseTimeMetadataSource::Routed(&route),
            )
            .await?;
        }
        meta
    };
    let resolve_spec = |meta: &lpm_registry::PackageMetadata| match before_policy.as_ref() {
        Some(policy) => crate::release_age_selection::resolve_version_spec_with_policy(
            meta,
            requested_spec,
            policy,
        ),
        None => meta.resolve_version_spec_with_preference(requested_spec, prefer_lowest),
    };
    let resolved = match resolve_spec(&metadata) {
        Ok(version) => version,
        Err(_) if client.prefer_offline() => {
            metadata = if is_lpm {
                let pkg_name = lpm_common::PackageName::parse(package)?;
                client
                    .revalidate_package_metadata_with_timings(&pkg_name)
                    .await?
                    .metadata
            } else {
                let route = route.expect("non-lpm package has route");
                let mut meta = client
                    .revalidate_npm_metadata_routed(package, route.clone())
                    .await?;
                if let Some(policy) = before_policy.as_ref() {
                    crate::release_age_selection::hydrate_release_times_if_needed(
                        client,
                        &mut meta,
                        policy,
                        crate::release_age_selection::ReleaseTimeMetadataSource::Routed(&route),
                    )
                    .await?;
                }
                meta
            };
            resolve_spec(&metadata)?
        }
        Err(error) => return Err(error),
    };

    lpm_semver::Version::parse(&resolved).map_err(|e| {
        LpmError::Registry(format!(
            "catalogMode: resolved version `{resolved}` for `{package}` did not parse as semver: {e}"
        ))
    })
}

pub(super) async fn preflight_catalog_policy_rejection(
    client: &RegistryClient,
    route_table: &RouteTable,
    staged: &StagedManifest,
    catalog_policy: &CatalogSavePolicy,
    resolution_mode: lpm_resolver::ResolutionMode,
    before_cutoff_nanos: Option<i128>,
) -> Result<(), LpmError> {
    let mut candidate_cache = HashMap::new();
    preflight_catalog_policy_rejection_cached(
        client,
        route_table,
        staged,
        catalog_policy,
        None,
        resolution_mode,
        before_cutoff_nanos,
        &mut candidate_cache,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn preflight_catalog_policy_rejection_cached(
    client: &RegistryClient,
    route_table: &RouteTable,
    staged: &StagedManifest,
    catalog_policy: &CatalogSavePolicy,
    preloaded_workspace: Option<&lpm_workspace::Workspace>,
    resolution_mode: lpm_resolver::ResolutionMode,
    before_cutoff_nanos: Option<i128>,
    candidate_cache: &mut HashMap<
        (String, String, lpm_resolver::ResolutionMode),
        lpm_semver::Version,
    >,
) -> Result<(), LpmError> {
    let forced_catalog = catalog_policy.forced_catalog.as_deref();
    let strict_mode = matches!(catalog_policy.mode, lpm_workspace::CatalogMode::Strict);
    if forced_catalog.is_none() && !strict_mode {
        return Ok(());
    }

    let doc_owned;
    let doc: &serde_json::Value = if let Some(deferred) = staged.deferred.as_ref() {
        &deferred.staged_doc
    } else {
        let content = read_manifest_text(&staged.pkg_json_path)?;
        doc_owned = serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))
            .map_err(|e| LpmError::PackageJson(e.to_string()))?;
        &doc_owned
    };
    let discovered_workspace = if preloaded_workspace.is_none() {
        crate::workspace_discovery_cache::discover_workspace(
            staged.pkg_json_path.parent().unwrap_or(Path::new(".")),
        )
        .map_err(|error| LpmError::Workspace(error.to_string()))?
    } else {
        None
    };
    let workspace = preloaded_workspace.or(discovered_workspace.as_deref());
    for entry in &staged.entries {
        let dep_key = entry.dep_key;
        let manifest_spec = doc
            .get(dep_key)
            .and_then(|deps| deps.get(&entry.name))
            .and_then(|value| value.as_str())
            .ok_or_else(|| {
                LpmError::Internal(format!(
                    "catalogMode: staged manifest is missing `{}` under {}",
                    entry.name, dep_key
                ))
            })?;

        let effective_spec =
            resolve_catalog_policy_manifest_spec(&entry.name, manifest_spec, catalog_policy)?;
        if !catalog_save_targets_registry(&entry.name, &effective_spec, catalog_policy)? {
            continue;
        }

        if let Some(catalog_name) = forced_catalog {
            let catalog_range = catalog_policy.catalog_entry(catalog_name, &entry.name)?;
            let cache_key = (entry.name.clone(), effective_spec.clone(), resolution_mode);
            let resolved = if let Some(cached) = candidate_cache.get(&cache_key) {
                cached.clone()
            } else {
                let version = resolve_catalog_policy_candidate_version(
                    client,
                    route_table,
                    workspace,
                    &entry.name,
                    &effective_spec,
                    resolution_mode,
                    before_cutoff_nanos,
                )
                .await?;
                candidate_cache.insert(cache_key, version.clone());
                version
            };
            if !catalog_range_matches_resolved(&entry.name, catalog_range, &resolved)? {
                let requested_spec = catalog_mode_requested_spec(&entry.intent, &resolved);
                return Err(forced_catalog_mismatch_error(
                    catalog_name,
                    &entry.name,
                    &requested_spec,
                    catalog_range,
                ));
            }
            continue;
        }

        let Some(catalog_range) = catalog_policy.optional_catalog_entry("default", &entry.name)
        else {
            return Err(LpmError::Workspace(format!(
                "catalogMode strict rejected {}: no default catalog entry exists for this package",
                entry.name
            )));
        };

        let cache_key = (entry.name.clone(), effective_spec.clone(), resolution_mode);
        let resolved = if let Some(cached) = candidate_cache.get(&cache_key) {
            cached.clone()
        } else {
            let version = resolve_catalog_policy_candidate_version(
                client,
                route_table,
                workspace,
                &entry.name,
                &effective_spec,
                resolution_mode,
                before_cutoff_nanos,
            )
            .await?;
            candidate_cache.insert(cache_key, version.clone());
            version
        };
        if !catalog_range_matches_resolved(&entry.name, catalog_range, &resolved)? {
            let requested_spec = catalog_mode_requested_spec(&entry.intent, &resolved);
            return Err(catalog_mode_mismatch_error(
                &entry.name,
                &requested_spec,
                catalog_range,
            ));
        }
    }

    Ok(())
}

/// Rewrite staged dist-tag literals to exact versions before the resolver runs.
///
/// The CLI `install pkg@beta` flow needs two different representations of the
/// same user input:
///
/// - the original dist-tag intent for finalize, so `package.json` can later be
///   saved as `^resolved` or exact-prerelease per save-policy rules
/// - an exact version in the staged manifest so the resolver never has to parse
///   a raw dist-tag like `beta`
///
/// `stage_packages_to_manifest` preserves the dist-tag literal and stores the
/// original [`UserSaveIntent::DistTag`] on each [`StagedEntry`]. This helper is
/// the second step: resolve those staged tags through the same routed metadata
/// path install already uses (`.npmrc` custom registries included), then patch
/// just the staged manifest entries to their concrete versions.
pub(super) async fn pin_staged_dist_tags_for_resolution(
    client: &RegistryClient,
    route_table: &RouteTable,
    staged: &mut StagedManifest,
) -> Result<(), LpmError> {
    let mut dist_tag_cache = HashMap::new();
    pin_staged_dist_tags_for_resolution_cached(client, route_table, staged, &mut dist_tag_cache)
        .await
}

async fn pin_staged_dist_tags_for_resolution_cached(
    client: &RegistryClient,
    route_table: &RouteTable,
    staged: &mut StagedManifest,
    dist_tag_cache: &mut HashMap<(String, String), String>,
) -> Result<(), LpmError> {
    let dist_tag_entries: Vec<(String, &'static str, String)> = staged
        .entries
        .iter()
        .filter_map(|entry| match &entry.intent {
            crate::save_spec::UserSaveIntent::DistTag(tag) => {
                Some((entry.name.clone(), entry.dep_key, tag.clone()))
            }
            _ => None,
        })
        .collect();

    if dist_tag_entries.is_empty() {
        return Ok(());
    }

    let mut disk_content: Option<String> = None;
    let mut disk_doc: Option<serde_json::Value> = None;
    if staged.deferred.is_none() {
        let content = read_manifest_text(&staged.pkg_json_path)?;
        let doc: serde_json::Value = serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))
            .map_err(|e| LpmError::PackageJson(e.to_string()))?;
        disk_content = Some(content);
        disk_doc = Some(doc);
    }

    let mut resolved_pairs: Vec<(String, &'static str, String)> =
        Vec::with_capacity(dist_tag_entries.len());
    for (name, dep_key, tag) in dist_tag_entries {
        let cache_key = (name.clone(), tag.clone());
        let resolved_version = if let Some(cached) = dist_tag_cache.get(&cache_key) {
            cached.clone()
        } else {
            let metadata = if lpm_common::package_name::is_lpm_package(&name) {
                let pkg_name = lpm_common::PackageName::parse(&name)?;
                client.get_package_metadata(&pkg_name).await?
            } else {
                let route = route_table.route_for_package(&name);
                client.get_npm_metadata_routed(&name, route).await?
            };
            let resolved = match metadata.resolve_version_spec(&tag) {
                Ok(version) => version,
                Err(_) if client.prefer_offline() => {
                    let refreshed = if lpm_common::package_name::is_lpm_package(&name) {
                        let pkg_name = lpm_common::PackageName::parse(&name)?;
                        client
                            .revalidate_package_metadata_with_timings(&pkg_name)
                            .await?
                            .metadata
                    } else {
                        let route = route_table.route_for_package(&name);
                        client.revalidate_npm_metadata_routed(&name, route).await?
                    };
                    refreshed.resolve_version_spec(&tag)?
                }
                Err(error) => return Err(error),
            };
            dist_tag_cache.insert(cache_key, resolved.clone());
            resolved
        };
        resolved_pairs.push((name, dep_key, resolved_version));
    }

    if let Some(deferred) = staged.deferred.as_mut() {
        for (name, dep_key, resolved_version) in resolved_pairs {
            deferred.staged_doc[dep_key][name] = serde_json::Value::String(resolved_version);
            deferred.doc_mutated = true;
        }
        return Ok(());
    }

    let content = disk_content.expect("disk content loaded when not deferred");
    let mut doc = disk_doc.expect("disk doc loaded when not deferred");
    for (name, dep_key, resolved_version) in resolved_pairs {
        doc[dep_key][name] = serde_json::Value::String(resolved_version);
    }

    let updated = lpm_common::json_edit::format_json_like_original(&content, &doc)
        .map_err(|e| LpmError::PackageJson(e.to_string()))?;
    crate::install_recovery::write_manifest(&staged.pkg_json_path, &content, updated)?;
    Ok(())
}

fn lpm_install_unavailable_error(
    metadata: &lpm_registry::PackageMetadata,
    scoped_name: &str,
) -> LpmError {
    if metadata.versions.is_empty() {
        return LpmError::NotFound(format!("no published versions for {scoped_name}"));
    }
    let newest = metadata
        .versions
        .values()
        .filter_map(|version| {
            lpm_semver::Version::parse(&version.version)
                .ok()
                .map(|parsed| (parsed, version))
        })
        .max_by(|(left, _), (right, _)| left.cmp(right))
        .map(|(_, version)| version);
    let detail = newest.and_then(|version| {
        let reason = match version.publication_status.as_deref()? {
            "pending_review" => {
                "is awaiting publication review. Wait for review to finish, then retry"
            }
            "manual_review" => {
                "requires manual review. Check the publication status on the package page"
            }
            "processing" => "is still being prepared for installation. Wait, then retry",
            _ => return None,
        };
        Some(format!(
            "{scoped_name}@{} {reason}. No latest version is available.",
            version.version
        ))
    });
    LpmError::PublicationUnavailable(detail.unwrap_or_else(|| {
        format!("{scoped_name} has published versions, but no latest version is available. Check the publication status on the package page.")
    }))
}

fn resolve_lpm_install_metadata_version(
    metadata: &lpm_registry::PackageMetadata,
    package_name: &lpm_common::PackageName,
    range: &str,
) -> Result<String, LpmError> {
    let scoped_name = package_name.scoped();
    let latest_version = metadata
        .latest_version_tag()
        .ok_or_else(|| lpm_install_unavailable_error(metadata, &scoped_name))?;
    let resolved_version = resolve_version_from_spec(range, metadata, latest_version)?;
    metadata.version(resolved_version).ok_or_else(|| {
        LpmError::NotFound(format!(
            "version {resolved_version} not found for {scoped_name}. Run `lpm info {scoped_name}` to see its published versions."
        ))
    })?;
    Ok(resolved_version.to_string())
}

pub(super) async fn resolve_lpm_install_preflight(
    client: &RegistryClient,
    package_name: &lpm_common::PackageName,
    range: &str,
    before_cutoff_nanos: Option<i128>,
) -> Result<(lpm_registry::PackageMetadata, String), LpmError> {
    let before_policy = before_cutoff_nanos.map(|cutoff| {
        lpm_resolver::ResolverPolicy::default().with_before_cutoff_nanos(Some(cutoff))
    });
    let scoped_name = package_name.scoped();
    let resolve_version = |metadata: &lpm_registry::PackageMetadata| match before_policy.as_ref() {
        Some(policy) => {
            metadata
                .latest_version_tag()
                .ok_or_else(|| lpm_install_unavailable_error(metadata, &scoped_name))?;
            let resolved_version = if range == "*" {
                crate::release_age_selection::latest_allowed_version_or_policy_error(
                    metadata, policy,
                )?
            } else {
                crate::release_age_selection::resolve_version_spec_with_policy(
                    metadata, range, policy,
                )?
            };
            metadata.version(&resolved_version).ok_or_else(|| {
                LpmError::NotFound(format!(
                    "version {resolved_version} not found for {scoped_name}. Run `lpm info {scoped_name}` to see its published versions."
                ))
            })?;
            Ok(resolved_version)
        }
        None => resolve_lpm_install_metadata_version(metadata, package_name, range),
    };
    let metadata = client.get_package_metadata(package_name).await?;
    match resolve_version(&metadata) {
        Ok(version) => Ok((metadata, version)),
        Err(error)
            if error.is_not_found()
                || matches!(
                    error,
                    LpmError::InvalidVersionRange(_) | LpmError::PublicationUnavailable(_)
                )
                || matches!(
                    &error,
                    LpmError::Registry(message) if message.contains("points to missing version")
                )
                || matches!(
                    &error,
                    LpmError::Resolution(ctx)
                        if ctx.kind == lpm_common::ResolutionFailureKind::NoMatchingVersion
                ) =>
        {
            let metadata = client
                .refetch_package_metadata_after_missing_version(package_name)
                .await?;
            let version = resolve_version(&metadata)?;
            Ok((metadata, version))
        }
        Err(error) => Err(error),
    }
}

fn intent_to_range_string(intent: &crate::save_spec::UserSaveIntent) -> String {
    use crate::save_spec::UserSaveIntent;
    match intent {
        UserSaveIntent::Bare | UserSaveIntent::Wildcard => "*".to_string(),
        UserSaveIntent::Exact(s)
        | UserSaveIntent::Range(s)
        | UserSaveIntent::DistTag(s)
        | UserSaveIntent::Workspace(s)
        | UserSaveIntent::Source(s) => s.clone(),
    }
}

/// Resolve the user-specified version range against a package's available versions.
///
/// When the user specifies a version (e.g., `@1.0.0` or `@^2.0.0`), find the best
/// matching version from metadata. When no version is specified (`*`), fall back to
/// `latest_ver`.
pub(super) fn resolve_version_from_spec<'a>(
    range_spec: &str,
    metadata: &'a lpm_registry::PackageMetadata,
    latest_ver: &'a str,
) -> Result<&'a str, LpmError> {
    if range_spec == "*" {
        return Ok(latest_ver);
    }

    if let Some(tagged_version) = metadata.dist_tags.get(range_spec) {
        return Ok(tagged_version.as_str());
    }

    let range = lpm_semver::VersionReq::parse(range_spec).map_err(|_| {
        LpmError::InvalidVersionRange(format!("invalid version range: {range_spec}"))
    })?;

    let mut parsed_versions: Vec<(lpm_semver::Version, &str)> = metadata
        .versions
        .keys()
        .filter_map(|v_str| {
            lpm_semver::Version::parse(v_str)
                .ok()
                .map(|v| (v, v_str.as_str()))
        })
        .collect();

    parsed_versions.sort_by(|a, b| a.0.cmp(&b.0));

    let best = parsed_versions.iter().rev().find(|(v, _)| range.matches(v));

    match best {
        Some((_, ver_str)) => Ok(ver_str),
        None => Err(LpmError::NotFound(format!(
            "no version matching {range_spec} found (available: {})",
            metadata
                .versions
                .keys()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

enum RoutedExplicitPackage {
    JavaScript(crate::save_spec::PreparedPackageSpec),
    Swift(Box<super::host::RoutedSwiftPackage>),
}

fn matching_workspace_version(
    workspace: Option<&lpm_workspace::Workspace>,
    name: &str,
    spec: &str,
) -> Option<lpm_semver::Version> {
    let workspace = workspace?;
    let package = workspace
        .members
        .iter()
        .find(|member| member.package.name.as_deref() == Some(name))
        .map(|member| &member.package)
        .or_else(|| {
            (workspace.root_package.name.as_deref() == Some(name))
                .then_some(&workspace.root_package)
        })?;
    let lpm_resolver::Specifier::SemverRange(range) = lpm_resolver::Specifier::parse(spec).ok()?
    else {
        return None;
    };
    let version = package.version.as_deref().unwrap_or("0.0.0");
    if lpm_resolver::NpmRange::parse(&range)
        .ok()?
        .satisfies(&lpm_resolver::NpmVersion::parse(version).ok()?)
    {
        lpm_semver::Version::parse(version).ok()
    } else {
        None
    }
}

fn preserved_source_targets(
    packages: &[crate::save_spec::PreparedPackageSpec],
    manifests: &[PathBuf],
    save_dev: bool,
    save_flags: crate::save_spec::SaveFlags,
) -> Result<Vec<std::collections::HashSet<String>>, LpmError> {
    use crate::save_spec::UserSaveIntent;
    let scoped_requests: Vec<(&str, &UserSaveIntent)> = packages
        .iter()
        .filter(|spec| {
            spec.name.starts_with("@lpm.dev/")
                && !matches!(
                    spec.intent,
                    UserSaveIntent::DistTag(_) | UserSaveIntent::Source(_)
                )
        })
        .map(|spec| (spec.name.as_str(), &spec.intent))
        .collect();
    let mut sources = Vec::with_capacity(manifests.len());
    for path in manifests {
        let mut names = std::collections::HashSet::new();
        if !scoped_requests.is_empty() {
            // Swift-only projects do not require a JavaScript manifest.
            let text = match read_manifest_text(path) {
                Ok(text) => Some(text),
                Err(error) if error.is_not_found() => None,
                Err(error) => return Err(error),
            };
            if let Some(text) = text {
                let package: lpm_workspace::PackageJson =
                    serde_json::from_str(lpm_common::strip_utf8_bom_str(&text))
                        .map_err(|error| LpmError::PackageJson(error.to_string()))?;
                let workspace = crate::workspace_discovery_cache::discover_workspace(
                    path.parent().unwrap_or(Path::new(".")),
                )
                .map_err(|error| LpmError::Workspace(error.to_string()))?;
                let policy = CatalogSavePolicy::from_package(
                    workspace.as_ref().map_or(&package, |ws| &ws.root_package),
                    None,
                );
                for (name, intent) in &scoped_requests {
                    let mut effective = intent_to_range_string(intent);
                    let existing_spec = if save_dev {
                        package
                            .dev_dependencies
                            .get(*name)
                            .or_else(|| package.dependencies.get(*name))
                            .or_else(|| package.optional_dependencies.get(*name))
                    } else {
                        package
                            .dependencies
                            .get(*name)
                            .or_else(|| package.dev_dependencies.get(*name))
                            .or_else(|| package.optional_dependencies.get(*name))
                    };
                    if matches!(intent, UserSaveIntent::Bare)
                        && let Some(spec) = existing_spec
                    {
                        effective = resolve_catalog_policy_manifest_spec(name, spec, &policy)?;
                        if manifest_spec_has_source(name, &effective)? {
                            names.insert((*name).to_string());
                            continue;
                        }
                        if save_flags.forces_rewrite() {
                            effective = STAGE_PLACEHOLDER.to_string();
                        }
                    }
                    if matching_workspace_version(workspace.as_deref(), name, &effective).is_some()
                    {
                        names.insert((*name).to_string());
                    }
                }
            }
        }
        sources.push(names);
    }
    Ok(sources)
}

fn validate_source_targets(
    packages: &[crate::save_spec::PreparedPackageSpec],
    manifests: &[PathBuf],
    save_dev: bool,
    save_flags: crate::save_spec::SaveFlags,
    expected: &[std::collections::HashSet<String>],
) -> Result<(), LpmError> {
    if preserved_source_targets(packages, manifests, save_dev, save_flags)? != expected {
        return Err(LpmError::DependencySource(
            "dependency sources changed while preparing the install; retry the command".into(),
        ));
    }
    Ok(())
}

async fn route_explicit_packages(
    client: &RegistryClient,
    packages: &[crate::save_spec::PreparedPackageSpec],
    save_flags: crate::save_spec::SaveFlags,
    source_targets: &[std::collections::HashSet<String>],
    before_cutoff_nanos: Option<i128>,
) -> Result<
    (
        Vec<crate::save_spec::PreparedPackageSpec>,
        Vec<super::host::RoutedSwiftPackage>,
    ),
    LpmError,
> {
    use futures::{StreamExt as _, TryStreamExt as _};

    let packages = crate::save_spec::normalize_prepared_package_specs(packages)?;
    let concurrency = packages.len().clamp(1, 8);
    let mut routed = futures::stream::iter(packages.into_iter().enumerate())
        .map(|(index, spec)| async move {
            let name = spec.name.clone();
            let intent = spec.intent.clone();
            let source_count = source_targets.iter().filter(|names| names.contains(&name)).count();
            if !name.starts_with("@lpm.dev/")
                || matches!(
                    intent,
                    crate::save_spec::UserSaveIntent::Workspace(_)
                        | crate::save_spec::UserSaveIntent::Source(_)
                )
                || (source_count > 0 && source_count == source_targets.len())
            {
                return Ok::<_, LpmError>((index, RoutedExplicitPackage::JavaScript(spec)));
            }
            let package_name = lpm_common::PackageName::parse(&name)?;
            let range = intent_to_range_string(&intent);
            let (metadata, resolved_version) =
                resolve_lpm_install_preflight(client, &package_name, &range, before_cutoff_nanos)
                    .await?;
            let version_metadata = metadata.version(&resolved_version).ok_or_else(|| {
                LpmError::NotFound(format!(
                    "version {resolved_version} not found for {name}. Run `lpm info {name}` to see its published versions.",
                    name = package_name.scoped()
                ))
            })?;
            if version_metadata.effective_ecosystem() != "swift" {
                return Ok((index, RoutedExplicitPackage::JavaScript(spec)));
            }
            if source_count > 0 {
                return Err(LpmError::Swift(format!(
                    "{} is a source dependency in some selected manifests and a Swift registry package in others; install those targets separately",
                    lpm_common::sanitize_terminal_inline(&name),
                )));
            }
            super::host::install_host().validate_swift_requirement(
                &intent,
                &resolved_version,
                save_flags,
                before_cutoff_nanos,
            )?;
            Ok((
                index,
                RoutedExplicitPackage::Swift(Box::new(super::host::RoutedSwiftPackage {
                    name: package_name,
                    version: resolved_version,
                    metadata: version_metadata.clone(),
                    intent,
                })),
            ))
        })
        .buffer_unordered(concurrency)
        .try_collect::<Vec<_>>()
        .await?;
    routed.sort_unstable_by_key(|(index, _)| *index);

    let mut javascript = Vec::with_capacity(routed.len());
    let mut swift = Vec::new();
    for (_, package) in routed {
        match package {
            RoutedExplicitPackage::JavaScript(spec) => javascript.push(spec),
            RoutedExplicitPackage::Swift(package) => swift.push(*package),
        }
    }
    Ok((javascript, swift))
}

const MINIMAL_PACKAGE_JSON: &str = "{\n  \"dependencies\": {}\n}\n";

fn map_swift_interrupted_error(
    error: LpmError,
    swift_phase_active: &std::sync::atomic::AtomicBool,
) -> LpmError {
    if swift_phase_active.load(std::sync::atomic::Ordering::Acquire)
        && matches!(&error, LpmError::Io(io_err) if io_err.kind() == std::io::ErrorKind::Interrupted)
    {
        return LpmError::Swift(
            "Swift install interrupted. Project manifests were restored.".into(),
        );
    }
    error
}

/// Pre-validates the JavaScript manifest destination before a mixed JS+Swift
/// install mutates Swift manifests.
fn validate_js_destination_for_add(pkg_json_path: &Path) -> Result<(), LpmError> {
    match std::fs::symlink_metadata(pkg_json_path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(LpmError::PackageJson(format!(
                    "{} exists but is not a regular file",
                    pkg_json_path.display()
                )));
            }
            let content = read_manifest_text(pkg_json_path)?;
            let parsed: serde_json::Value =
                serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))
                    .map_err(|e| LpmError::PackageJson(e.to_string()))?;
            if !parsed.is_object() {
                return Err(LpmError::PackageJson(format!(
                    "{} root must be a JSON object",
                    pkg_json_path.display()
                )));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(LpmError::Io(error)),
    }
}

#[derive(Clone, Copy, Default)]
pub struct AddInstallOptions {
    pub strict_integrity: bool,
    pub linker_override: Option<lpm_linker::LinkerMode>,
    pub no_security_summary: bool,
    pub auto_build: bool,
    pub resolution_mode_override: Option<lpm_resolver::ResolutionMode>,
    pub before_cutoff_nanos: Option<i128>,
}

/// Install specific packages: add them to package.json then run full install.
/// For Swift packages (ecosystem=swift), uses SE-0292 registry mode instead.
///
/// Handles specs like: `express`, `express@^4.0.0`, `@lpm.dev/neo.highlight@1.0.0`
///
/// this is the legacy path used when no `--filter`
/// or `-w` flag is set AND we're not inside a workspace member directory.
/// New filtered paths go through `run_install_filtered_add`, which preserves
/// the same ecosystem routing after resolving workspace targets.
///
/// `save_flags` carries the per-command save-spec overrides
/// (`--exact`, `--tilde`, `--save-prefix`). They flow through stage and
/// finalize so the manifest write reflects the user's explicit policy.
#[allow(clippy::too_many_arguments)]
pub fn run_add_packages<'fut>(
    client: &'fut RegistryClient,
    project_dir: &'fut Path,
    packages: &'fut [String],
    save_dev: bool,
    json_output: bool,
    yes: bool,
    allow_new: bool,
    force: bool,
    save_flags: crate::save_spec::SaveFlags,
    catalog_name_override: Option<&'fut str>,
    // forwarded CLI-side policy override. See
    // [`run_with_options`] for the resolution precedence and the
    // current consumer (triage-mode install summary line).
    script_policy_override: Option<crate::script_policy_config::ScriptPolicy>,
    // forwarded `--advisor` override. Opaque
    // pass-through to `run_with_options` — see that fn for the
    // precedence chain and validation contract.
    advisor_override: Option<String>,
    //: forwarded `--min-release-age=<dur>` override.
    // Opaque pass-through — see [`run_with_options`].
    min_release_age_override: Option<u64>,
    min_release_age_exclude: &'fut [String],
    // forwarded `--ignore-provenance-drift[-all]`
    // policy. Opaque pass-through — see [`run_with_options`].
    drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy,
    // forwarded composed Sigstore verifier policy. Opaque
    // pass-through — see [`run_with_options`].
    verify_policy: crate::provenance_fetch::VerifyPolicy,
    // forwarded strict peer-dependency override — see [`run_with_options`].
    strict_peer_dependencies_override: Option<bool>,
    no_engine_strict: bool,
    omit_policy: InstallOmitPolicy,
    // forwarded CLI sandbox-mode
    // overrides. Opaque pass-through — see [`run_with_options`].
    strict_sandbox: bool,
    no_sandbox: bool,
    // forwarded top-level `--verbose` flag — see [`run_with_options`].
    verbose: bool,
    // forwarded resolved audit-after-install boolean — see [`run_with_options`].
    audit_after_install: bool,
    timing: bool,
    lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference,
    install_options: AddInstallOptions,
) -> lpm_common::BoxFuture<'fut, Result<(), LpmError>> {
    Box::pin(super::cli_sources::with_cli_prefetched_sources(
        async move {
            let project_canon =
                std::fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
            let invocation_dir = std::env::current_dir()
                .ok()
                .filter(|cwd| {
                    let cwd_canon = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.clone());
                    cwd_canon.starts_with(&project_canon)
                })
                .unwrap_or_else(|| project_dir.to_path_buf());
            let super::cli_sources::ResolvedCliPackageSpecs {
                specs: prepared,
                firewall_bypasses,
            } = super::cli_sources::resolve_cli_package_specs(
                client,
                &invocation_dir,
                Some(project_dir),
                packages,
                super::cli_sources::ResolveCliSourceOptions {
                    policy_project_dir: project_dir,
                    json_output,
                    force,
                    strict_integrity: install_options.strict_integrity,
                },
            )
            .await?;
            let mut discovery_firewall_bypasses = Some(firewall_bypasses);
            let packages = crate::typosquat_guard::guard_prepared_package_specs(
                project_dir,
                &prepared,
                &[project_dir.to_path_buf()],
                yes,
                json_output,
            )?;

            // First pass: check if any LPM packages are Swift ecosystem
            // Route Swift packages to SE-0292 registry mode
            let manifests = [project_dir.join("package.json")];
            let source_targets =
                preserved_source_targets(&packages, &manifests, save_dev, save_flags)?;
            let effective_before_cutoff_nanos =
                crate::before_config::resolve_effective_before_cutoff_nanos(
                    install_options.before_cutoff_nanos,
                )?;
            let (js_packages, swift_packages) = route_explicit_packages(
                client,
                &packages,
                save_flags,
                &source_targets,
                effective_before_cutoff_nanos,
            )
            .await?;

            let swift_phase_active = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let mutation = async {
                validate_source_targets(
                    &packages,
                    &manifests,
                    save_dev,
                    save_flags,
                    &source_targets,
                )?;
                let pkg_json_path = project_dir.join("package.json");
                if !js_packages.is_empty() && !swift_packages.is_empty() {
                    validate_js_destination_for_add(&pkg_json_path)?;
                }
                let mut completion = InstallCompletion::confirmed();
                let mut swift_transaction = None;
                let swift_report = if swift_packages.is_empty() {
                    None
                } else {
                    swift_phase_active.store(true, std::sync::atomic::Ordering::Release);
                    let installed = super::host::install_host()
                        .install_swift_in_project(
                            project_dir,
                            &swift_packages,
                            super::host::SwiftBatchInstallOptions {
                                save_flags,
                                yes,
                                force,
                                json_output,
                                audit_after_install,
                                client,
                                before_cutoff_nanos: effective_before_cutoff_nanos,
                            },
                        )
                        .await?;
                    completion.merge(installed.completion);
                    swift_transaction = Some(installed.transaction);
                    Some(installed.report)
                };

                if js_packages.is_empty() {
                    if let Some(transaction) = swift_transaction.take() {
                        workspace_lockfile::commit_manifest_transaction(transaction);
                    }
                    if json_output
                        && completion.is_confirmed()
                        && let Some(report) = &swift_report
                    {
                        report_capture::emit_install_json(report);
                    }
                    return Ok(completion);
                }

                // ── stage → install → finalize, wrapped in a transaction
                // that covers the FULL install state surface. Invariant:
                // snapshot the manifest AND the lockfile so a failed install rolls
                // both back together, and invalidate `.lpm/install-hash` so the next
                // install re-resolves and reconciles `node_modules/` (which we don't
                // snapshot — too large). ──────────────────────────────────────────
                let lockfile_path = project_dir.join(lpm_lockfile::LOCKFILE_NAME);
                let lockfile_bin_path = lockfile_path.with_extension("lockb");
                let install_hash_path = project_dir.join(".lpm").join("install-hash");
                let pnpm_workspace_path = project_dir.join("pnpm-workspace.yaml");
                let created_minimal_manifest = !pkg_json_path.is_file();

                swift_phase_active.store(false, std::sync::atomic::Ordering::Release);

                let javascript_capture = json_output.then(report_capture::new_capture);
                let reconciles_skills = !super::dependency_skills_deferred();
                let javascript_install = super::defer_dependency_skills(async {
                    // 1. Snapshot the install state surface. When package.json does not yet
                    // exist (e.g., fresh folder or Swift-only project installing its first JS
                    // dependency), snapshot it as optional and gate rollback removal behind
                    // `manifest_written` so a concurrently created package.json is never deleted.
                    let mut required_refs: Vec<&Path> = Vec::new();
                    let mut optional_refs = vec![
                        lockfile_path.as_path(),
                        lockfile_bin_path.as_path(),
                        pnpm_workspace_path.as_path(),
                    ];
                    if created_minimal_manifest {
                        optional_refs.push(pkg_json_path.as_path());
                    } else {
                        required_refs.push(pkg_json_path.as_path());
                    }
                    let mut tx = crate::manifest_tx::ManifestTransaction::snapshot_install_state(
                        &required_refs,
                        &optional_refs,
                        &[&install_hash_path],
                    )?;
                    let disk_mutated = Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let manifest_written = Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let rebased_original: Arc<std::sync::Mutex<Option<Vec<u8>>>> =
                        Arc::new(std::sync::Mutex::new(None));
                    tx.arm_invalidation_flag(Arc::clone(&disk_mutated));
                    tx.defer_restore_until_written_with_rebase(
                        &pkg_json_path,
                        Arc::clone(&manifest_written),
                        Arc::clone(&rebased_original),
                    )?;
                    if created_minimal_manifest {
                        match crate::install_recovery::create_originally_absent_manifest(
                            &pkg_json_path,
                            MINIMAL_PACKAGE_JSON.as_bytes(),
                            || {
                                manifest_written.store(true, std::sync::atomic::Ordering::Release);
                                disk_mutated.store(true, std::sync::atomic::Ordering::Release);
                            },
                        ) {
                            Ok(()) => {}
                            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                                return Err(LpmError::PackageJson(format!(
                                    "{} was created concurrently while preparing the install; retry the command",
                                    pkg_json_path.display()
                                )));
                            }
                            Err(error) => return Err(LpmError::Io(error)),
                        }
                    }
                    maybe_test_panic("after-snapshot");

                    // 2. Stage the new entries in memory. Resolution validates
                    // that the requested packages exist before `package.json` is
                    // published once with its finalized specifiers.
                    let save_config =
                        crate::save_config::SaveConfigLoader::load_for_project(project_dir)?;
                    let catalog_policy =
                        catalog_save_policy_for_project(project_dir, catalog_name_override)?;
                    let effective_resolution_mode =
                        crate::resolution_mode_config::resolve_resolution_mode(
                            project_dir,
                            None,
                            None,
                            install_options.resolution_mode_override,
                            None,
                        )?;
                    let bare_placeholder = if effective_resolution_mode
                        == lpm_resolver::ResolutionMode::LowestDirect
                    {
                        STAGE_PLACEHOLDER_LOWEST_DIRECT
                    } else {
                        STAGE_PLACEHOLDER
                    };
                    let mut staged = stage_packages_in_memory_with_catalog_policy(
                        &pkg_json_path,
                        &js_packages,
                        save_dev,
                        save_flags,
                        &catalog_policy,
                        bare_placeholder,
                        omit_policy,
                    )?;
                    let route_table = load_install_route_table(project_dir, client)?;
                    pin_staged_dist_tags_for_resolution(client, &route_table, &mut staged).await?;
                    preflight_catalog_policy_rejection(
                        client,
                        &route_table,
                        &staged,
                        &catalog_policy,
                        effective_resolution_mode,
                        effective_before_cutoff_nanos,
                    )
                    .await?;
                    maybe_test_panic("after-stage");

                    let mut direct_versions: HashMap<String, lpm_semver::Version> = HashMap::new();
                    let finalized_in_pipeline = std::sync::atomic::AtomicBool::new(false);
                    let caller_context = InstallCallerContext::from(route_table)
                        .with_resolution_mode_override(install_options.resolution_mode_override)
                        .with_before_cutoff_nanos(effective_before_cutoff_nanos)
                        .with_manifest_finalizer(AddManifestFinalizer {
                            staged: &staged,
                            save_flags,
                            save_config,
                            catalog_policy: &catalog_policy,
                            cleanup_unused_catalogs: true,
                            finalized: &finalized_in_pipeline,
                            disk_mutated: Some(disk_mutated.as_ref()),
                            manifest_written: Some(manifest_written.as_ref()),
                            rebased_original: Some(rebased_original.as_ref()),
                            pre_fetch_written: None,
                        });
                    let lpm_root = lpm_common::LpmRoot::from_env()?;
                    let installed = run_with_options_with_discovery_bypasses(
                        client,
                        project_dir,
                        json_output,
                        false, // offline
                        FrozenLockfileMode::Never,
                        force,
                        allow_new,
                        install_options.strict_integrity,
                        no_engine_strict,
                        strict_peer_dependencies_override,
                        install_options.linker_override,
                        lpm_skills_preference,
                        install_options.no_security_summary,
                        install_options.auto_build,
                        None, // target_set: legacy single-project path
                        Some(&mut direct_versions),
                        Some(js_packages.len()),
                        script_policy_override,
                        advisor_override,
                        min_release_age_override,
                        min_release_age_exclude,
                        drift_ignore_policy,
                        verify_policy,
                        omit_policy,
                        strict_sandbox,
                        no_sandbox,
                        verbose,
                        audit_after_install,
                        timing,
                        &[],
                        true,
                        false,
                        Some(caller_context),
                        lpm_root,
                        discovery_firewall_bypasses.take(),
                    )
                    .await?;
                    maybe_test_panic("after-install");

                    if !finalized_in_pipeline.load(std::sync::atomic::Ordering::Acquire) {
                        let finalized =
                            finalize_packages_in_manifest_with_catalog_policy_changed_with_hook(
                                &staged,
                                &direct_versions,
                                save_flags,
                                save_config,
                                &catalog_policy,
                                json_output,
                                |bytes| {
                                    *rebased_original
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                        Some(bytes.to_vec());
                                },
                                || {
                                    manifest_written
                                        .store(true, std::sync::atomic::Ordering::Release);
                                    disk_mutated.store(true, std::sync::atomic::Ordering::Release);
                                },
                            )?;
                        maybe_test_panic("after-finalize");

                        let cleaned = cleanup_unused_catalogs_after_install_with_hook(
                            project_dir,
                            |written_path| {
                                if super::catalog::same_manifest_path(
                                    written_path,
                                    &staged.pkg_json_path,
                                ) {
                                    manifest_written
                                        .store(true, std::sync::atomic::Ordering::Release);
                                }
                                disk_mutated.store(true, std::sync::atomic::Ordering::Release);
                            },
                        )?;
                        for warning in finalized.warnings {
                            super::report_capture::push_structured_warning(warning);
                        }
                        if finalized.doc_mutated || cleaned {
                            disk_mutated.store(true, std::sync::atomic::Ordering::Release);
                        }
                        if finalized.concurrent_dep_drift {
                            let _ = std::fs::remove_file(&install_hash_path);
                        } else {
                            reconcile_finalized_add_install_state(project_dir)?;
                        }
                    } else {
                        maybe_test_panic("after-finalize");
                    }

                    // 6. The install finished — commit the transaction so the
                    // manifest edits persist.
                    tx.commit();
                    Ok::<_, LpmError>((
                        staged
                            .entries
                            .iter()
                            .map(|entry| entry.name.clone())
                            .collect::<Vec<_>>(),
                        installed,
                    ))
                });
                let javascript_result = if let Some(capture) = javascript_capture.as_ref() {
                    report_capture::scope(Arc::clone(capture), javascript_install).await
                } else {
                    javascript_install.await
                };
                let (requested, javascript_completion) = javascript_result?;
                completion.merge(javascript_completion);
                let dependency_skills = reconciles_skills.then(|| {
                    super::host::install_host().reconcile_dependency_skills(
                        project_dir,
                        lpm_skills_preference,
                        omit_policy,
                        false,
                    )
                });
                if !json_output && completion.is_confirmed() {
                    if let Some(reconciled) = &dependency_skills {
                        reconciled.print();
                    }
                    let requested: Vec<&str> = requested.iter().map(String::as_str).collect();
                    super::host::install_host().print_unlinked_skill_hints(
                        project_dir,
                        &requested,
                        lpm_skills_preference,
                    );
                }
                if completion.is_confirmed() && !json_output && created_minimal_manifest {
                    crate::install_ui::phase_untrusted(&format!(
                        "No package.json found in {}. Created a new one.",
                        project_dir.display(),
                    ));
                }
                if let Some(transaction) = swift_transaction.take() {
                    workspace_lockfile::commit_manifest_transaction(transaction);
                }

                if json_output && completion.is_confirmed() {
                    let mut javascript_report =
                        javascript_capture.as_ref().and_then(report_capture::take);
                    if let (Some(report), Some(reconciled)) =
                        (javascript_report.as_mut(), dependency_skills.as_ref())
                    {
                        reconciled.attach_to_json(report);
                    }
                    let report = match (swift_report, javascript_report) {
                        (Some(swift), Some(javascript)) => serde_json::json!({
                            "schema_version": crate::json_contract::INSTALL_JSON_SCHEMA_VERSION,
                            "success": true,
                            "swift": swift,
                            "javascript": javascript,
                        }),
                        (Some(swift), None) => swift,
                        (None, Some(javascript)) => javascript,
                        (None, None) => serde_json::json!({
                            "schema_version": crate::json_contract::INSTALL_JSON_SCHEMA_VERSION,
                            "success": true,
                        }),
                    };
                    report_capture::emit_install_json(&report);
                }
                Ok(completion)
            };

            crate::install_recovery::with_discard_manifest_conflicts(
                force,
                workspace_lockfile::scope_member_project_mutation(project_dir, mutation),
            )
            .await
            .map_err(|error| map_swift_interrupted_error(error, &swift_phase_active))?
            .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        },
    ))
}

/// workspace-aware install entry point.
///
/// Resolves CLI `--filter` / `-w` / cwd into a concrete set of
/// `package.json` files via [`crate::commands::install_targets`], mutates
/// each one with the requested package specs, then runs the install
/// pipeline ONCE at the resolved `install_root`.
///
/// Swift packages are applied only to selected members that own a direct
/// `Package.swift`; JavaScript packages retain the existing package.json path.
///
/// `save_flags` carries the per-command save-spec overrides
/// applied to every targeted member's manifest finalize step.
#[allow(clippy::too_many_arguments)]
pub fn run_install_filtered_add<'fut>(
    client: &'fut RegistryClient,
    cwd: &'fut Path,
    packages: &'fut [String],
    save_dev: bool,
    filters: &'fut [String],
    filter_prod: &'fut [String],
    changed_files_ignore_pattern: &'fut [String],
    test_pattern: &'fut [String],
    workspace_root_flag: bool,
    fail_if_no_match: bool,
    yes: bool,
    json_output: bool,
    allow_new: bool,
    force: bool,
    save_flags: crate::save_spec::SaveFlags,
    catalog_name_override: Option<&'fut str>,
    // forwarded CLI-side policy override.
    script_policy_override: Option<crate::script_policy_config::ScriptPolicy>,
    // forwarded `--advisor` override. Opaque
    // pass-through to `run_with_options` — see that fn for the
    // precedence chain and validation contract.
    advisor_override: Option<String>,
    //: forwarded `--min-release-age=<dur>` override.
    // Opaque pass-through — see [`run_with_options`].
    min_release_age_override: Option<u64>,
    min_release_age_exclude: &'fut [String],
    // forwarded `--ignore-provenance-drift[-all]`
    // policy. Opaque pass-through — see [`run_with_options`].
    drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy,
    // forwarded composed Sigstore verifier policy. Opaque
    // pass-through — see [`run_with_options`].
    verify_policy: crate::provenance_fetch::VerifyPolicy,
    // forwarded strict peer-dependency override — see [`run_with_options`].
    strict_peer_dependencies_override: Option<bool>,
    no_engine_strict: bool,
    omit_policy: InstallOmitPolicy,
    // forwarded CLI sandbox-mode
    // overrides. Opaque pass-through — see [`run_with_options`].
    strict_sandbox: bool,
    no_sandbox: bool,
    // forwarded top-level `--verbose` — see [`run_with_options`].
    verbose: bool,
    // forwarded resolved audit-after-install boolean — see [`run_with_options`].
    audit_after_install: bool,
    timing: bool,
    lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference,
    install_options: AddInstallOptions,
) -> lpm_common::BoxFuture<'fut, Result<(), LpmError>> {
    Box::pin(async move {
        // 1. Resolve CLI flags into a concrete target list.
        let targets = crate::commands::install_targets::resolve_install_targets(
            cwd,
            filters,
            filter_prod,
            changed_files_ignore_pattern,
            test_pattern,
            workspace_root_flag,
            true, // has_packages — install_filtered_add is only called with non-empty packages
        )?;

        let Some(workspace_root_for_config) = targets.workspace_root else {
            return run_add_packages(
                client,
                cwd,
                packages,
                save_dev,
                json_output,
                yes,
                allow_new,
                force,
                save_flags,
                catalog_name_override,
                script_policy_override,
                advisor_override,
                min_release_age_override,
                min_release_age_exclude,
                drift_ignore_policy,
                verify_policy,
                strict_peer_dependencies_override,
                no_engine_strict,
                omit_policy,
                strict_sandbox,
                no_sandbox,
                verbose,
                audit_after_install,
                timing,
                lpm_skills_preference,
                install_options,
            )
            .await;
        };

        // 2. Empty result handling (--fail-if-no-match mirrors ).
        //
        // When the filter set returns empty and any filter looks like a bare
        // name that would have matched under the old substring behavior, surface
        // the same substring-to-glob migration hint as `lpm run --filter` and
        // `lpm filter`. Otherwise those users get a generic "no packages matched"
        // with no recovery path.
        if targets.member_manifests.is_empty() {
            let hint =
                lpm_cli_config::workspace_filter_config::format_no_match_hint_for_sets_with_root(
                    filters,
                    filter_prod,
                    lpm_workspace::read_package_json(
                        &workspace_root_for_config.join("package.json"),
                    )
                    .ok()
                    .and_then(|pkg| pkg.name)
                    .as_deref(),
                );

            if fail_if_no_match {
                let base = "no workspace packages matched the filter (--fail-if-no-match)";
                return Err(LpmError::Workspace(match hint {
                    Some(h) => format!("{base}\n\n{h}"),
                    None => base.to_string(),
                }));
            }
            if json_output {
                let mut json = serde_json::json!({
                    "schema_version": crate::json_contract::INSTALL_JSON_SCHEMA_VERSION,
                    "success": true,
                    "matched_packages": 0,
                    "targets": [],
                    "warnings": ["No packages matched the filter; nothing to install."],
                });
                if let Some(h) = hint {
                    json["hint"] = serde_json::json!(h);
                }
                report_capture::emit_install_json(&json);
            } else {
                output::warn("No packages matched the filter; nothing to install.");
                if let Some(h) = hint {
                    eprintln!();
                    for line in h.lines() {
                        eprintln!("  {}", install_ui::dim(line));
                    }
                    eprintln!();
                }
            }
            return Ok(());
        }

        let member_install_roots: Vec<PathBuf> = targets
            .member_manifests
            .iter()
            .map(|m| crate::commands::install_targets::install_root_for(m).to_path_buf())
            .collect();
        super::cli_sources::with_cli_prefetched_sources(async move {
        let ws_canon = std::fs::canonicalize(&workspace_root_for_config)
            .unwrap_or_else(|_| workspace_root_for_config.clone());
        let invocation_dir = std::env::current_dir()
            .ok()
            .filter(|dir| {
                let dir_canon = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
                dir_canon.starts_with(&ws_canon)
            })
            .unwrap_or_else(|| cwd.to_path_buf());
        let super::cli_sources::ResolvedCliPackageSpecs {
            specs: prepared,
            firewall_bypasses,
        } = super::cli_sources::resolve_cli_package_specs(
            client,
            &invocation_dir,
            None,
            packages,
            super::cli_sources::ResolveCliSourceOptions {
                policy_project_dir: &workspace_root_for_config,
                json_output,
                force,
                strict_integrity: install_options.strict_integrity,
            },
        )
        .await?;
        let mut discovery_firewall_bypasses = Some(firewall_bypasses);
        let requested_packages = crate::typosquat_guard::guard_prepared_package_specs(
            &workspace_root_for_config,
            &prepared,
            &member_install_roots,
            yes,
            json_output,
        )?;
        let source_targets = preserved_source_targets(
            &requested_packages,
            &targets.member_manifests,
            save_dev,
            save_flags,
        )?;
        let effective_before_cutoff_nanos =
            crate::before_config::resolve_effective_before_cutoff_nanos(
                install_options.before_cutoff_nanos,
            )?;
        let (js_packages, swift_packages) = route_explicit_packages(
            client,
            &requested_packages,
            save_flags,
            &source_targets,
            effective_before_cutoff_nanos,
        )
        .await?;

        // 3. Multi-member confirmation prompt.
        //
        // ** ** — the original plan included an
        // interactive y/N prompt gated on `multi_member && is_tty && !json_output`
        // and a `confirm_multi_member_mutation` helper. The implementation
        // initially shipped preview-only (no prompt); that gap is closed here.
        //
        // Contract:
        // - JSON mode: print the target set in the existing JSON payload, no
        // prompt (agents get a single parseable result).
        // - Non-TTY stdin (CI, subprocess, redirected input): print preview, no
        // prompt, proceed (legacy behavior preserved for scripts).
        // - `--yes` / `-y`: print preview, no prompt, proceed (scripts + agents
        // that WANT the TTY branch but don't want to answer).
        // - Interactive TTY + not `--yes` + not JSON: print preview, ask
        // "Proceed? [y/N]", default is No. User decline returns an error that
        // halts BEFORE any `package.json` is touched.
        if targets.multi_member {
            confirm_multi_member_mutation(
                MemberMutation::Add,
                requested_packages.len(),
                &targets.member_manifests,
                yes,
                json_output,
            )?;
        }

        let requires_workspace_lockfile = !js_packages.is_empty();
        let swift_phase_active = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mutation = async {
            validate_source_targets(
                &requested_packages,
                &targets.member_manifests,
                save_dev,
                save_flags,
                &source_targets,
            )?;
            if !js_packages.is_empty() && !swift_packages.is_empty() {
                for manifest_path in &targets.member_manifests {
                    validate_js_destination_for_add(manifest_path)?;
                }
            }
            let mut completion = InstallCompletion::confirmed();
            let mut swift_transaction = None;
            let mut swift_reports = Vec::new();
            if !swift_packages.is_empty() {
                swift_phase_active.store(true, std::sync::atomic::Ordering::Release);
                let installed = super::host::install_host()
                    .install_swift_in_workspace_targets(
                        cwd,
                        &targets.member_manifests,
                        &swift_packages,
                        super::host::SwiftBatchInstallOptions {
                            save_flags,
                            yes,
                            force,
                            json_output,
                            audit_after_install,
                            client,
                            before_cutoff_nanos: effective_before_cutoff_nanos,
                        },
                    )
                    .await?;
                completion.merge(installed.completion);
                swift_transaction = Some(installed.transaction);
                swift_reports = installed.reports;
            }

            if js_packages.is_empty() {
                if let Some(transaction) = swift_transaction.take() {
                    workspace_lockfile::commit_manifest_transaction(transaction);
                }
                if json_output && completion.is_confirmed() {
                    let report = if swift_reports.len() == 1 {
                        swift_reports.remove(0)
                    } else {
                        let count: u64 = swift_reports
                            .iter()
                            .filter_map(|r| r.get("count").and_then(serde_json::Value::as_u64))
                            .sum();
                        serde_json::json!({
                            "schema_version": crate::json_contract::INSTALL_JSON_SCHEMA_VERSION,
                            "success": true,
                            "count": count,
                            "targets": swift_reports,
                        })
                    };
                    report_capture::emit_install_json(&report);
                }
                return Ok(completion);
            }
            swift_phase_active.store(false, std::sync::atomic::Ordering::Release);
            let packages = js_packages;

            // 4. Iterate per target. For each targeted manifest:
            // a. Mutate the manifest with the new package entries.
            // b. Run the install pipeline at the member directory so linking and
            // lifecycle behavior remain importer-local. Lockfile writes are staged
            // as importer projections and committed once at the workspace root.
            //
            // A single install pipeline at the workspace root would silently drop
            // member-targeted installs on workspaces with no root deps.
            //
            // For multi-target filtered installs (`--filter "ui-*"` matching N
            // members), the pipeline runs N times sequentially. JSON output mode
            // produces N JSON objects on stdout (JSON-Lines), one per member.
            let target_paths: Vec<String> = targets
                .member_manifests
                .iter()
                .map(|p| p.display().to_string())
                .collect();

            // ── snapshot the FULL install state surface for every
            // targeted member in a single transaction. Each member contributes its
            // manifest, legacy lockfile sidecars, and install hash. The root union
            // lockfile remains staged in memory until every target succeeds. A
            // failure halfway through a multi-member install rolls every touched
            // manifest back; earlier node_modules trees are left as-is, but their
            // install hashes are invalidated so the next install converges.

            // Compute per-member install roots and the four state paths.
            let lockfile_paths: Vec<PathBuf> = member_install_roots
                .iter()
                .map(|r| r.join(lpm_lockfile::LOCKFILE_NAME))
                .collect();
            let lockfile_bin_paths: Vec<PathBuf> = lockfile_paths
                .iter()
                .map(|p| p.with_extension("lockb"))
                .collect();
            let install_hash_paths: Vec<PathBuf> = member_install_roots
                .iter()
                .map(|r| r.join(".lpm").join("install-hash"))
                .collect();

            // Workspace-aware config resolution reads from the workspace root, and
            // catalog cleanup can mutate the root package even when only a member was
            // targeted.
            let root_package_json_path = workspace_root_for_config.join("package.json");
            let canonical_root_package_json_path = std::fs::canonicalize(&root_package_json_path)
                .unwrap_or_else(|_| root_package_json_path.clone());
            let pnpm_workspace_path = workspace_root_for_config.join("pnpm-workspace.yaml");

            // Build the (required, optional, invalidate) reference slices the
            // transaction expects. `required` = manifests; `optional` = lockfile
            // + lockfile.b for every member; `invalidate` = install-hash for
            // every member.
            let mut required_paths = targets.member_manifests.clone();
            let root_target_index = targets.member_manifests.iter().position(|path| {
                path == &root_package_json_path
                    || std::fs::canonicalize(path)
                        .is_ok_and(|canonical| canonical == canonical_root_package_json_path)
            });
            if root_target_index.is_none() {
                required_paths.push(root_package_json_path.clone());
            }
            let required_refs: Vec<&Path> = required_paths.iter().map(|p| p.as_path()).collect();
            let mut optional_refs: Vec<&Path> = Vec::with_capacity(lockfile_paths.len() * 2 + 1);
            for p in &lockfile_paths {
                optional_refs.push(p.as_path());
            }
            for p in &lockfile_bin_paths {
                optional_refs.push(p.as_path());
            }
            optional_refs.push(pnpm_workspace_path.as_path());
            let invalidate_refs: Vec<&Path> =
                install_hash_paths.iter().map(|p| p.as_path()).collect();

            // per-command save flags from the CLI flow into stage and
            // finalize so multi-member installs honor `--exact`/`--tilde`/etc.
            // for every targeted member identically.
            //
            // **Workspace-aware config resolution (Invariant:):** the
            // project-tier `lpm.toml` MUST be read from the WORKSPACE ROOT, not
            // from `cwd`. Save policy is a workspace-wide preference; per-member
            // overrides would create incoherent multi-member installs where the
            // same `--filter "ui-*"` produces different prefixes per member.
            //
            // Previously this read from `cwd` directly, which broke the moment a
            // user invoked `lpm install ms --filter app` from
            // `packages/app/` instead of from the workspace root: `cwd` was the
            // member dir, no `lpm.toml` lived there, and the loader silently
            // returned defaults. Now we walk up via `discover_workspace` and
            // pass the discovered root to the loader. Falls back to `cwd` only
            // when no workspace is discoverable (defensive — this path is only
            // reachable from a workspace context, but the fallback keeps the
            // loader call infallible if `discover_workspace` ever returns None
            // through some future code change).
            let shared_client = (targets.member_manifests.len() > 1)
                .then(|| client.clone_with_metadata_memory_cache());
            let active_client = shared_client.as_ref().unwrap_or(client);
            let save_config =
                crate::save_config::SaveConfigLoader::load_for_project(&workspace_root_for_config)?;
            let catalog_policy =
                catalog_save_policy_for_project(&workspace_root_for_config, catalog_name_override)?;
            let route_table = load_install_route_table(&workspace_root_for_config, active_client)?;
            let lpm_root = lpm_common::LpmRoot::from_env()?;

            // Wrap the workspace-install snapshot, target loop, and commit in an
            // exclusive per-workspace lock. Two concurrent
            // `lpm install --filter <member>` invocations on the same workspace
            // serialize through this lock so the multi-member ManifestTransaction
            // doesn't race with itself. Per-member locks would be more granular
            // but require sorted-acquisition to avoid deadlock between two
            // processes targeting overlapping member sets. The workspace-root lock
            // avoids that deadlock and uses the same `.install.lock` name as the
            // single-project path.
            let mut javascript_reports = Vec::new();
            let reconciles_skills = !super::dependency_skills_deferred();
            let js_result = super::defer_dependency_skills(async {
            let mut tx = crate::manifest_tx::ManifestTransaction::snapshot_install_state(
                &required_refs,
                &optional_refs,
                &invalidate_refs,
            )?;
            let disk_mutated = Arc::new(std::sync::atomic::AtomicBool::new(false));
            tx.arm_invalidation_flag(Arc::clone(&disk_mutated));
            let manifest_written_flags: Vec<Arc<std::sync::atomic::AtomicBool>> =
                (0..targets.member_manifests.len())
                    .map(|_| Arc::new(std::sync::atomic::AtomicBool::new(false)))
                    .collect();
            let member_rebased_originals: Vec<Arc<std::sync::Mutex<Option<Vec<u8>>>>> =
                (0..targets.member_manifests.len())
                    .map(|_| Arc::new(std::sync::Mutex::new(None)))
                    .collect();
            for ((manifest_path, written_flag), rebased_slot) in targets
                .member_manifests
                .iter()
                .zip(manifest_written_flags.iter())
                .zip(member_rebased_originals.iter())
            {
                tx.defer_restore_until_written_with_rebase(
                    manifest_path,
                    Arc::clone(written_flag),
                    Arc::clone(rebased_slot),
                )?;
            }
            let separate_root_written_flag = if root_target_index.is_none() {
                let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
                tx.defer_restore_until_written(&root_package_json_path, Arc::clone(&flag))?;
                Some(flag)
            } else {
                None
            };
            let mut javascript_completion = InstallCompletion::confirmed();

            let mut staged_manifests: Vec<StagedManifest> =
                Vec::with_capacity(targets.member_manifests.len());
            let mut dist_tag_cache: HashMap<(String, String), String> = HashMap::new();
            let mut catalog_candidate_cache: HashMap<
                (String, String, lpm_resolver::ResolutionMode),
                lpm_semver::Version,
            > = HashMap::new();
            let needs_catalog_preflight = catalog_policy.forced_catalog.is_some()
                || matches!(catalog_policy.mode, lpm_workspace::CatalogMode::Strict);
            let preflight_workspace = if needs_catalog_preflight {
                crate::workspace_discovery_cache::discover_workspace(&workspace_root_for_config)
                    .map_err(|error| LpmError::Workspace(error.to_string()))?
            } else {
                None
            };
            let resolution_mode_base =
                crate::resolution_mode_config::WorkspaceResolutionModeBase::load(
                    &workspace_root_for_config,
                    preflight_workspace
                        .as_deref()
                        .map(|ws| &ws.root_package),
                    install_options.resolution_mode_override,
                    None,
                )?;
            let mut last_err: Option<LpmError> = None;
            for manifest_path in &targets.member_manifests {
                let member_dir = manifest_path.parent().unwrap_or(&workspace_root_for_config);
                let effective_resolution_mode =
                    match resolution_mode_base.resolve_for_member(member_dir, None) {
                        Ok(mode) => mode,
                        Err(e) => {
                            last_err = Some(e);
                            break;
                        }
                    };
                let bare_placeholder =
                    if effective_resolution_mode == lpm_resolver::ResolutionMode::LowestDirect {
                        STAGE_PLACEHOLDER_LOWEST_DIRECT
                    } else {
                        STAGE_PLACEHOLDER
                    };
                let member_packages = match super::cli_sources::rebase_prepared_specs_for_member(
                    &packages,
                    &invocation_dir,
                    member_dir,
                ) {
                    Ok(rebased) => rebased,
                    Err(e) => {
                        last_err = Some(e);
                        break;
                    }
                };
                let mut staged = match stage_packages_in_memory_with_catalog_policy(
                    manifest_path,
                    &member_packages,
                    save_dev,
                    save_flags,
                    &catalog_policy,
                    bare_placeholder,
                    omit_policy,
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        last_err = Some(e);
                        break;
                    }
                };

                if let Err(e) = pin_staged_dist_tags_for_resolution_cached(
                    active_client,
                    &route_table,
                    &mut staged,
                    &mut dist_tag_cache,
                )
                .await
                {
                    last_err = Some(e);
                    break;
                }

                if let Err(e) = preflight_catalog_policy_rejection_cached(
                    active_client,
                    &route_table,
                    &staged,
                    &catalog_policy,
                    preflight_workspace.as_deref(),
                    effective_resolution_mode,
                    effective_before_cutoff_nanos,
                    &mut catalog_candidate_cache,
                )
                .await
                {
                    last_err = Some(e);
                    break;
                }

                staged_manifests.push(staged);
            }

            if let Some(e) = last_err {
                return Err(e);
            }

            let finalized_flags: Vec<Arc<std::sync::atomic::AtomicBool>> = (0..staged_manifests
                .len())
                .map(|_| Arc::new(std::sync::atomic::AtomicBool::new(false)))
                .collect();
            let all_distinct_roots = {
                let mut seen = std::collections::HashSet::with_capacity(member_install_roots.len());
                member_install_roots
                    .iter()
                    .all(|root| seen.insert(root.as_path()))
            };
            let concurrency = if staged_manifests.len() > 1 && all_distinct_roots {
                std::thread::available_parallelism()
                    .map_or(1, std::num::NonZeroUsize::get)
                    .clamp(1, 4)
                    .min(staged_manifests.len())
            } else {
                1
            };

            let mut member_direct_versions: Vec<HashMap<String, lpm_semver::Version>> =
                vec![HashMap::new(); staged_manifests.len()];
            // Members share most packages, so they share the command's live
            // firewall verdicts instead of each asking about them.
            let firewall_live_verdicts =
                Arc::new(super::firewall::WorkspaceFirewallVerdictCache::default());
            // The members' installs, side by side or one by one, leave the
            // members they reach to the command, which installs them once
            // every member's install finished.
            let member_installs = super::workspace::MemberInstallScope::enter();
            // Each target installs as itself, from its finished manifest, so
            // another target that links it never installs it first.
            for root in &member_install_roots {
                super::workspace::note_installed_project(root);
            }
            if concurrency > 1 {
                let materialization = Arc::new(
                    super::workspace_materialization::WorkspaceMaterializationCoordinator::default(
                    ),
                );
                let resolution = Arc::new(
                    super::workspace_resolution::WorkspaceResolutionCoordinator::new_at_unix(
                        staged_manifests.len(),
                        concurrency,
                        super::workspace_resolution::current_unix_timestamp(),
                    ),
                );
                let staged_arcs: Vec<Arc<StagedManifest>> =
                    staged_manifests.iter().cloned().map(Arc::new).collect();
                let target_paths_arc = Arc::new(target_paths.clone());
                let catalog_policy_arc = Arc::new(catalog_policy.clone());
                let min_release_age_exclude_arc = Arc::new(min_release_age_exclude.to_vec());
                let packages_len = packages.len();

                let shared_managed_policy =
                    crate::security_approval::current_or_new_managed_policy_cache();
                let shared_node_versions =
                    crate::engine_check::capture_shared_node_versions().unwrap_or_default();
                let mut in_flight = super::workspace_resolution::ImporterTasks::new();
                let mut outcomes = Vec::with_capacity(staged_manifests.len());
                let mut next_idx = 0usize;
                let mut first_err: Option<LpmError> = None;

                loop {
                    while first_err.is_none()
                        && next_idx < staged_arcs.len()
                        && in_flight.len() < concurrency
                    {
                        let idx = next_idx;
                        next_idx += 1;
                        let member_client = active_client.clone_with_config();
                        let staged = Arc::clone(&staged_arcs[idx]);
                        let install_root = member_install_roots[idx].clone();
                        let lockfile_scope =
                            match super::workspace_lockfile::capture_spawned_member_scope(
                                &install_root,
                            ) {
                                Ok(scope) => scope,
                                Err(err) => {
                                    first_err = Some(err);
                                    in_flight.abort_all();
                                    break;
                                }
                            };
                        let recovery_scope = crate::install_recovery::capture_spawned_scope();
                        let trust_snapshot_scope = crate::trust_snapshot::capture_spawned_scope();
                        let managed_policy_shared = Arc::clone(&shared_managed_policy);
                        let node_versions_shared = Arc::clone(&shared_node_versions);
                        let finalized = Arc::clone(&finalized_flags[idx]);
                        let disk_mutated_shared = Arc::clone(&disk_mutated);
                        let manifest_written_shared = Arc::clone(&manifest_written_flags[idx]);
                        let member_rebased_shared = Arc::clone(&member_rebased_originals[idx]);
                        let target_paths_shared = Arc::clone(&target_paths_arc);
                        let route_table_cloned = route_table.clone();
                        let catalog_policy_shared = Arc::clone(&catalog_policy_arc);
                        let lpm_root_cloned = lpm_root.clone();
                        let advisor_cloned = advisor_override.clone();
                        let min_release_age_exclude_shared =
                            Arc::clone(&min_release_age_exclude_arc);
                        let drift_cloned = drift_ignore_policy.clone();
                        let verify_cloned = verify_policy.clone();
                        let materialization_shared = Arc::clone(&materialization);
                        let resolution_shared = Arc::clone(&resolution);
                        let firewall_live_verdicts_shared = Arc::clone(&firewall_live_verdicts);
                        let prefetched_sources_shared =
                            super::cli_sources::current_cli_prefetched_sources();

                        in_flight.spawn(idx, Some((Arc::clone(&resolution), idx)), async move {
                            let mut direct_versions: HashMap<String, lpm_semver::Version> =
                                HashMap::new();
                            let capture = json_output.then(report_capture::new_capture);
                            let caller_context = InstallCallerContext::from(route_table_cloned)
                                .with_resolution_mode_override(
                                    install_options.resolution_mode_override,
                                )
                                .with_before_cutoff_nanos(effective_before_cutoff_nanos)
                                .with_manifest_finalizer(AddManifestFinalizer {
                                    staged: staged.as_ref(),
                                    save_flags,
                                    save_config,
                                    catalog_policy: catalog_policy_shared.as_ref(),
                                    cleanup_unused_catalogs: false,
                                    finalized: finalized.as_ref(),
                                    disk_mutated: Some(disk_mutated_shared.as_ref()),
                                    manifest_written: Some(manifest_written_shared.as_ref()),
                                    rebased_original: Some(member_rebased_shared.as_ref()),
                                    pre_fetch_written: None,
                                });
                            let install = run_with_options_with_lpm_root(
                                &member_client,
                                &install_root,
                                json_output,
                                false, // offline
                                FrozenLockfileMode::Never,
                                force,
                                allow_new,
                                install_options.strict_integrity,
                                no_engine_strict,
                                strict_peer_dependencies_override,
                                install_options.linker_override,
                                lpm_skills_preference,
                                install_options.no_security_summary,
                                install_options.auto_build,
                                Some(target_paths_shared.as_slice()),
                                Some(&mut direct_versions),
                                Some(packages_len),
                                script_policy_override,
                                advisor_cloned,
                                min_release_age_override,
                                min_release_age_exclude_shared.as_slice(),
                                drift_cloned,
                                verify_cloned,
                                omit_policy,
                                strict_sandbox,
                                no_sandbox,
                                verbose,
                                audit_after_install,
                                timing,
                                &[],
                                true,
                                false,
                                Some(caller_context),
                                lpm_root_cloned,
                            );
                            let scoped = crate::install_recovery::with_spawned_scope(
                                recovery_scope,
                                crate::trust_snapshot::with_spawned_scope(
                                    trust_snapshot_scope,
                                    crate::security_approval::scope_managed_policy_cache(
                                        managed_policy_shared,
                                        crate::engine_check::scope_shared_node_versions(
                                            node_versions_shared,
                                            super::workspace_lockfile::with_spawned_member_scope(
                                                lockfile_scope,
                                                super::defer_dependency_skills(
                                                    super::workspace_materialization::scope(
                                                        materialization_shared,
                                                        super::workspace_resolution::scope(
                                                            resolution_shared,
                                                            idx,
                                                            {
                                                                let install = Box::pin(
                                                                    super::cli_sources::scope_cli_prefetched_sources(
                                                                        prefetched_sources_shared,
                                                                        super::lockfile_libc::within_command_report(
                                                                            super::firewall::scope_command_live_verdicts(
                                                                                firewall_live_verdicts_shared,
                                                                                install,
                                                                            ),
                                                                        ),
                                                                    ),
                                                                );
                                                                async {
                                                                    if let Some(capture) =
                                                                        capture.as_ref()
                                                                    {
                                                                        report_capture::scope(
                                                                            Arc::clone(capture),
                                                                            install,
                                                                        )
                                                                        .await
                                                                    } else {
                                                                        install.await
                                                                    }
                                                                }
                                                            },
                                                        ),
                                                    ),
                                                ),
                                            ),
                                        ),
                                    ),
                                ),
                            );
                            let member_completion = scoped.await?;
                            let report = capture.as_ref().and_then(report_capture::take);
                            Ok((report, direct_versions, member_completion))
                        });
                    }

                    let Some((idx, joined)) = in_flight.join_next().await else {
                        break;
                    };
                    match joined {
                        Ok((report, direct_versions, member_completion)) => {
                            javascript_completion.merge(member_completion);
                            outcomes.push((idx, report, direct_versions));
                        }
                        Err(error) => {
                            if first_err.is_none() {
                                in_flight.abort_all();
                            }
                            resolution.keep_failure(&mut first_err, idx, error);
                        }
                    }
                }

                if first_err.is_some() {
                    materialization.cancel_and_drain_links().await;
                }
                lpm_extractor::drain_decode_buffer_pool();
                super::workspace_resolution::trim_allocator_now();
                {
                    let coordinator = Arc::clone(&materialization);
                    let flush_res = tokio::task::spawn_blocking(move || {
                        let res = coordinator.flush_shared_project_store_indexes();
                        coordinator.flush_shared_warm_link_indexes();
                        res
                    })
                    .await
                    .map_err(|e| {
                        LpmError::Internal(format!("workspace store index flush failed: {e}"))
                    })
                    .and_then(|res| res);
                    if let Err(error) = flush_res
                        && first_err.is_none()
                    {
                        first_err = Some(error);
                    }
                }
                if first_err.is_none() {
                    let discovered_workspace = match preflight_workspace.as_ref() {
                        Some(ws) => Ok(Some(Arc::clone(ws))),
                        None => crate::workspace_discovery_cache::discover_workspace(
                            &workspace_root_for_config,
                        )
                        .map_err(|error| LpmError::Workspace(error.to_string())),
                    };
                    match discovered_workspace {
                        Ok(Some(workspace)) => {
                            let ws_root = workspace.root.clone();
                            let importer_dirs: Vec<PathBuf> = workspace
                                .members
                                .iter()
                                .map(|member| member.path.clone())
                                .collect();
                            let root_strict_hoist =
                                crate::linker_config::resolve_effective_strict_hoist_for_project(
                                    &ws_root,
                                );
                            let coordinator = Arc::clone(&materialization);
                            let reconcile_res = tokio::task::spawn_blocking(move || {
                                coordinator.apply_deferred_shared_optional_prunes(
                                    &ws_root,
                                    &importer_dirs,
                                    None,
                                )?;
                                lpm_linker::v2::reconcile_shared_workspace_virtual_store(
                                    &ws_root,
                                    &importer_dirs,
                                    root_strict_hoist,
                                )
                            })
                            .await
                            .map_err(|e| {
                                LpmError::Internal(format!(
                                    "workspace virtual store reconcile failed: {e}"
                                ))
                            })
                            .and_then(|res| res);
                            if let Err(error) = reconcile_res {
                                first_err = Some(error);
                            }
                        }
                        Ok(None) => {}
                        Err(error) => {
                            first_err = Some(error);
                        }
                    }
                }

                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(250),
                    active_client.flush_pending_cache_writes(),
                )
                .await;
                active_client.clear_metadata_memory_cache();

                if let Some(error) = first_err {
                    if let Some(bypasses) = discovery_firewall_bypasses.take() {
                        bypasses.settle_for_error(&error);
                    }
                    return Err(error);
                }

                if let Some(bypasses) = discovery_firewall_bypasses.take() {
                    bypasses.settle_after_install_succeeded();
                }

                outcomes.sort_unstable_by_key(|(idx, _, _)| *idx);
                for (idx, report, direct_versions) in outcomes {
                    if let Some(report) = report {
                        javascript_reports.push(report);
                    }
                    member_direct_versions[idx] = direct_versions;
                }
            } else {
                for (idx, staged) in staged_manifests.iter().enumerate() {
                    let install_root = &member_install_roots[idx];
                    let mut direct_versions: HashMap<String, lpm_semver::Version> = HashMap::new();
                    let capture = json_output.then(report_capture::new_capture);
                    let caller_context = InstallCallerContext::from(route_table.clone())
                        .with_resolution_mode_override(install_options.resolution_mode_override)
                        .with_before_cutoff_nanos(effective_before_cutoff_nanos)
                        .with_manifest_finalizer(AddManifestFinalizer {
                            staged,
                            save_flags,
                            save_config,
                            catalog_policy: &catalog_policy,
                            cleanup_unused_catalogs: false,
                            finalized: finalized_flags[idx].as_ref(),
                            disk_mutated: Some(disk_mutated.as_ref()),
                            manifest_written: Some(manifest_written_flags[idx].as_ref()),
                            rebased_original: Some(member_rebased_originals[idx].as_ref()),
                            pre_fetch_written: None,
                        });
                    let single_member_bypasses = (staged_manifests.len() == 1)
                        .then(|| discovery_firewall_bypasses.take())
                        .flatten();
                    let install = run_with_options_with_discovery_bypasses(
                        active_client,
                        install_root,
                        json_output,
                        false, // offline
                        FrozenLockfileMode::Never,
                        force,
                        allow_new,
                        install_options.strict_integrity,
                        no_engine_strict,
                        strict_peer_dependencies_override,
                        install_options.linker_override,
                        lpm_skills_preference,
                        install_options.no_security_summary,
                        install_options.auto_build,
                        Some(&target_paths),
                        Some(&mut direct_versions),
                        Some(packages.len()),
                        script_policy_override,
                        advisor_override.clone(),
                        min_release_age_override,
                        min_release_age_exclude,
                        drift_ignore_policy.clone(),
                        verify_policy.clone(),
                        omit_policy,
                        strict_sandbox,
                        no_sandbox,
                        verbose,
                        audit_after_install,
                        timing,
                        &[],
                        true,
                        false,
                        Some(caller_context),
                        lpm_root.clone(),
                        single_member_bypasses,
                    );
                    let install = super::firewall::scope_command_live_verdicts(
                        Arc::clone(&firewall_live_verdicts),
                        install,
                    );
                    let result = if let Some(capture) = capture.as_ref() {
                        report_capture::scope(Arc::clone(capture), install).await
                    } else {
                        install.await
                    };

                    match result {
                        Ok(member_completion) => javascript_completion.merge(member_completion),
                        Err(e) => {
                            last_err = Some(e);
                            break;
                        }
                    }
                    if let Some(report) = capture.as_ref().and_then(report_capture::take) {
                        javascript_reports.push(report);
                    }
                    member_direct_versions[idx] = direct_versions;
                }

                if let Some(e) = last_err {
                    if let Some(bypasses) = discovery_firewall_bypasses.take() {
                        bypasses.settle_for_error(&e);
                    }
                    return Err(e);
                }
                if let Some(bypasses) = discovery_firewall_bypasses.take() {
                    bypasses.settle_after_install_succeeded();
                }
            }
            let mut finalized_after_pipeline = vec![false; staged_manifests.len()];
            let mut concurrent_dep_drift_members = vec![false; staged_manifests.len()];
            for (idx, staged) in staged_manifests.iter().enumerate() {
                if !finalized_flags[idx].load(std::sync::atomic::Ordering::Acquire) {
                    let finalized =
                        finalize_packages_in_manifest_with_catalog_policy_changed_with_hook(
                            staged,
                            &member_direct_versions[idx],
                            save_flags,
                            save_config,
                            &catalog_policy,
                            json_output,
                            |bytes| {
                                *member_rebased_originals[idx]
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                    Some(bytes.to_vec());
                            },
                            || {
                                manifest_written_flags[idx]
                                    .store(true, std::sync::atomic::Ordering::Release);
                                disk_mutated.store(true, std::sync::atomic::Ordering::Release);
                            },
                        )?;
                    for warning in finalized.warnings {
                        super::report_capture::push_structured_warning(warning);
                    }
                    finalized_after_pipeline[idx] = finalized.doc_mutated;
                    concurrent_dep_drift_members[idx] = finalized.concurrent_dep_drift;
                }
            }

            if member_installs.is_outermost() {
                let options = super::member_closure::MemberClosureOptions {
                    json_output,
                    offline: false,
                    frozen_lockfile: FrozenLockfileMode::Never,
                    force,
                    allow_new,
                    strict_integrity: install_options.strict_integrity,
                    no_engine_strict,
                    strict_peer_dependencies_override,
                    linker_override: install_options.linker_override,
                    lpm_skills_preference,
                    no_security_summary: install_options.no_security_summary,
                    auto_build: install_options.auto_build,
                    script_policy_override,
                    advisor_override: advisor_override.clone(),
                    min_release_age_override,
                    min_release_age_exclude,
                    drift_ignore_policy: drift_ignore_policy.clone(),
                    verify_policy: verify_policy.clone(),
                    omit_policy,
                    strict_sandbox,
                    no_sandbox,
                    verbose,
                    audit_after_install,
                    skip_root_lifecycle: false,
                    resolution_mode_override: install_options.resolution_mode_override,
                    before_cutoff_nanos: effective_before_cutoff_nanos,
                };
                for (idx, staged) in staged_manifests.iter().enumerate() {
                    if finalized_after_pipeline[idx]
                        && let Some(target_dir) = staged.pkg_json_path.parent()
                    {
                        super::member_closure::install_workspace_dependency_members(
                            active_client,
                            target_dir,
                            options.clone(),
                        )
                        .await?;
                    }
                }
                super::member_closure::install_graph_linked_members(
                    active_client,
                    &workspace_root_for_config,
                    &options.recursive_options(),
                )
                .await?;
            }
            drop(member_installs);

            let root_written_flag = root_target_index
                .map(|idx| &manifest_written_flags[idx])
                .or(separate_root_written_flag.as_ref());
            let catalogs_cleaned = cleanup_unused_catalogs_after_install_with_hook(
                &workspace_root_for_config,
                |written_path| {
                    let matches_root = written_path == root_package_json_path
                        || std::fs::canonicalize(written_path)
                            .is_ok_and(|canonical| canonical == canonical_root_package_json_path);
                    if matches_root && let Some(flag) = root_written_flag {
                        flag.store(true, std::sync::atomic::Ordering::Release);
                    }
                    disk_mutated.store(true, std::sync::atomic::Ordering::Release);
                },
            )?;
            if catalogs_cleaned {
                disk_mutated.store(true, std::sync::atomic::Ordering::Release);
            }
            for (idx, install_root) in member_install_roots.iter().enumerate() {
                if concurrent_dep_drift_members[idx] {
                    let _ = std::fs::remove_file(install_root.join(".lpm").join("install-hash"));
                } else if catalogs_cleaned
                    || !finalized_flags[idx].load(std::sync::atomic::Ordering::Acquire)
                {
                    reconcile_finalized_add_install_state(install_root)?;
                }
            }

            // Every member's install finished — persist every staged +
            // finalized manifest.
            workspace_lockfile::commit_manifest_transaction(tx);
            Ok(javascript_completion)
        })
        .await;
            completion.merge(js_result?);
            if let Some(transaction) = swift_transaction.take() {
                workspace_lockfile::commit_manifest_transaction(transaction);
            }
            let dependency_skills = reconciles_skills.then(|| {
                super::host::install_host().reconcile_dependency_skills(
                    &workspace_root_for_config,
                    lpm_skills_preference,
                    omit_policy,
                    false,
                )
            });
            if completion.is_confirmed() {
                if json_output {
                    let mut report = serde_json::json!({
                        "schema_version": crate::json_contract::INSTALL_JSON_SCHEMA_VERSION,
                        "success": true,
                        "swift": swift_reports,
                        "javascript": javascript_reports,
                    });
                    if let Some(reconciled) = &dependency_skills {
                        reconciled.attach_to_json(&mut report);
                    }
                    report_capture::emit_install_json(&report);
                } else if let Some(reconciled) = &dependency_skills {
                    reconciled.print();
                }
            }
            Ok(completion)
        };
        let completion = if requires_workspace_lockfile {
            super::scope_lockfile_libc_verification(
                client,
                json_output,
                crate::install_recovery::with_discard_manifest_conflicts(
                    force,
                    workspace_lockfile::scope_workspace_mutation_with_json(
                        &workspace_root_for_config,
                        &member_install_roots,
                        json_output,
                        mutation,
                    ),
                ),
            )
            .await
            .map_err(|error| map_swift_interrupted_error(error, &swift_phase_active))?
        } else {
            super::scope_lockfile_libc_verification(
                client,
                json_output,
                crate::install_recovery::with_discard_manifest_conflicts(
                    force,
                    workspace_lockfile::scope_workspace_mutation_if_present_with_json(
                        &workspace_root_for_config,
                        &member_install_roots,
                        json_output,
                        mutation,
                    ),
                ),
            )
            .await
            .map_err(|error| map_swift_interrupted_error(error, &swift_phase_active))?
        };
        completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        })
        .await
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn refresh_finalized_manifest_lockfile_state(
    client: &lpm_registry::RegistryClient,
    route_table: &lpm_registry::RouteTable,
    project_dir: &Path,
    package_json_path: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
    catalogs_cleaned: bool,
    auto_install_peers: bool,
    packages_for_lockfile: &[InstallPackage],
    applied_overrides: &[lpm_resolver::OverrideHit],
    override_catalog_resolutions: &mut Vec<lpm_workspace::CatalogProtocolResolution>,
    current_importer_snapshot: &mut lpm_lockfile::ImporterSnapshot,
    catalog_resolutions: &mut Vec<lpm_workspace::CatalogProtocolResolution>,
    dependency_catalog_resolution_count: &mut usize,
    override_set: &mut OverrideSet,
) -> Result<(), LpmError> {
    let package_json = lpm_common::read_text_file_capped(
        package_json_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .map_err(|e| {
        LpmError::PackageJson(format!(
            "failed to read finalized {}: {e}",
            package_json_path.display(),
        ))
    })?;
    let mut package: lpm_workspace::PackageJson =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&package_json)).map_err(|e| {
            LpmError::PackageJson(format!(
                "failed to parse finalized {}: {e}",
                package_json_path.display(),
            ))
        })?;

    let rediscovered_workspace = if catalogs_cleaned {
        crate::workspace_discovery_cache::discover_workspace(project_dir).map_err(|e| {
            LpmError::Workspace(format!(
                "failed to rediscover workspace after finalizing package.json: {e}"
            ))
        })?
    } else {
        None
    };
    let effective_workspace = if catalogs_cleaned {
        rediscovered_workspace.as_deref()
    } else {
        workspace
    };
    if effective_workspace.is_none() {
        lpm_workspace::merge_standalone_pnpm_workspace_package_extensions(
            project_dir,
            &mut package,
        )
        .map_err(|e| LpmError::Workspace(format!("failed to read pnpm-workspace.yaml: {e}")))?;
    }
    let catalogs: std::borrow::Cow<'_, HashMap<String, HashMap<String, String>>> =
        match effective_workspace {
            Some(ws)
                if !catalogs_cleaned && ws.root == project_dir && !package.catalogs.is_empty() =>
            {
                let mut merged = ws.root_package.catalogs.clone();
                for (catalog_name, entries) in &package.catalogs {
                    merged
                        .entry(catalog_name.clone())
                        .or_default()
                        .extend(entries.iter().map(|(k, v)| (k.clone(), v.clone())));
                }
                std::borrow::Cow::Owned(merged)
            }
            Some(ws) => std::borrow::Cow::Borrowed(&ws.root_package.catalogs),
            None => std::borrow::Cow::Borrowed(&package.catalogs),
        };

    let mut finalized_deps = manifest_install_deps(&package);
    let finalized_dep_catalogs =
        lpm_workspace::resolve_catalog_protocol(&mut finalized_deps, catalogs.as_ref())
            .map_err(catalog_protocol_error_to_lpm)?;

    let root_resolutions = lockfile::root_resolutions_for_lockfile(packages_for_lockfile);
    for resolution in &finalized_dep_catalogs {
        let version = finalized_dependency_version(
            &resolution.package_name,
            root_resolutions.get(&resolution.package_name),
            effective_workspace,
        )?;
        let resolved_version = lpm_semver::Version::parse(version).map_err(|e| {
            LpmError::Internal(format!(
                "catalog snapshot: resolved version `{}` for `{}` did not parse as semver: {e}",
                version, resolution.package_name
            ))
        })?;
        let version_range =
            match parse_manifest_spec(&resolution.package_name, &resolution.specifier)? {
                lpm_resolver::Specifier::SemverRange(range) => Some(range),
                lpm_resolver::Specifier::NpmAlias { range, .. } => {
                    lpm_semver::VersionReq::parse(&range).ok().map(|_| range)
                }
                _ => None,
            };
        if let Some(range) = version_range
            && !catalog_range_matches_resolved(&resolution.package_name, &range, &resolved_version)?
        {
            return Err(LpmError::Workspace(format!(
                "catalog snapshot: resolved {}@{} does not satisfy finalized catalog range {}",
                resolution.package_name, version, resolution.specifier
            )));
        }
    }

    let (mut finalized_importer, finalized_overrides, finalized_override_catalogs) =
        finalized_importer_snapshot(
            project_dir,
            &package,
            effective_workspace,
            catalogs.as_ref(),
            auto_install_peers,
            current_importer_snapshot.resolution_mode.as_deref(),
        )?;
    if finalized_overrides.fingerprint() != override_set.fingerprint() {
        validate_installed_packages_against_finalized_overrides(
            client,
            route_table,
            &finalized_deps,
            packages_for_lockfile,
            applied_overrides,
            override_set,
            &finalized_overrides,
        )
        .await?;
        *override_set = finalized_overrides;
    }
    *override_catalog_resolutions = finalized_override_catalogs;
    finalized_importer.workspace_root_peer_providers_fingerprint = current_importer_snapshot
        .workspace_root_peer_providers_fingerprint
        .take();
    *current_importer_snapshot = finalized_importer;

    let mut updated_catalogs =
        Vec::with_capacity(finalized_dep_catalogs.len() + override_catalog_resolutions.len());
    updated_catalogs.extend(finalized_dep_catalogs);
    *dependency_catalog_resolution_count = updated_catalogs.len();
    updated_catalogs.extend_from_slice(override_catalog_resolutions);
    *catalog_resolutions = updated_catalogs;
    Ok(())
}

/// The version a finalized catalog dependency installed: its root
/// resolution, or the version of the workspace member the install linked
/// under its name, which no resolution reports.
fn finalized_dependency_version<'a>(
    name: &str,
    root: Option<&'a lpm_lockfile::LockedRootResolution>,
    workspace: Option<&'a lpm_workspace::Workspace>,
) -> Result<&'a str, LpmError> {
    if let Some(root) = root {
        return Ok(&root.version);
    }
    // Linked as the install links it: the root counts when it has a name,
    // and a package without a version is `0.0.0`.
    workspace
        .and_then(|workspace| {
            super::workspace::linkable_workspace_packages(workspace)
                .find(|(package, _)| package.name.as_deref() == Some(name))
        })
        .map(|(package, _)| package.version.as_deref().unwrap_or("0.0.0"))
        .ok_or_else(|| {
            LpmError::Internal(format!(
                "catalog snapshot: finalized dependency `{name}` has no exact root resolution"
            ))
        })
}

pub(super) fn reconcile_finalized_add_install_state(project_dir: &Path) -> Result<(), LpmError> {
    let package_json_path = project_dir.join("package.json");
    let package_json = lpm_common::read_text_file_capped(
        &package_json_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .map_err(|e| {
        LpmError::PackageJson(format!(
            "failed to read finalized {}: {e}",
            package_json_path.display(),
        ))
    })?;
    let mut package: lpm_workspace::PackageJson =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&package_json)).map_err(|e| {
            LpmError::PackageJson(format!(
                "failed to parse finalized {}: {e}",
                package_json_path.display(),
            ))
        })?;

    let mut lockfile = workspace_lockfile::read_project(project_dir).map_err(|e| {
        LpmError::Lockfile(format!(
            "failed to read lpm.lock after finalizing {}: {e}",
            project_dir.display(),
        ))
    })?;
    let auto_install_peers = lockfile
        .importers
        .get(".")
        .and_then(|importer| importer.auto_install_peers)
        .unwrap_or(true);
    let workspace =
        crate::workspace_discovery_cache::discover_workspace(project_dir).map_err(|e| {
            LpmError::Workspace(format!(
                "failed to rediscover workspace after finalizing package.json: {e}"
            ))
        })?;
    if workspace.is_none() {
        lpm_workspace::merge_standalone_pnpm_workspace_package_extensions(
            project_dir,
            &mut package,
        )
        .map_err(|e| LpmError::Workspace(format!("failed to read pnpm-workspace.yaml: {e}")))?;
    }
    let catalogs = workspace.as_ref().map_or(&package.catalogs, |workspace| {
        &workspace.root_package.catalogs
    });
    let catalogs_changed = reconcile_finalized_dependency_catalog_snapshots(
        &package,
        catalogs,
        workspace.as_deref(),
        &mut lockfile,
    )?;
    let resolution_mode = lockfile
        .importers
        .get(".")
        .and_then(|importer| importer.resolution_mode.as_deref());
    let (importer, _, _) = finalized_importer_snapshot(
        project_dir,
        &package,
        workspace.as_deref(),
        catalogs,
        auto_install_peers,
        resolution_mode,
    )?;

    if !catalogs_changed && lockfile.importers.get(".") == Some(&importer) {
        return Ok(());
    }

    lockfile.importers.insert(".".to_string(), importer);
    workspace_lockfile::write(project_dir, lockfile).map_err(|e| {
        LpmError::Lockfile(format!(
            "failed to reconcile lpm.lock with finalized {}: {e}",
            project_dir.display(),
        ))
    })?;
    super::state::refresh_post_install_hash_after_manifest_finalize(project_dir)
}

fn reconcile_finalized_dependency_catalog_snapshots(
    package: &lpm_workspace::PackageJson,
    catalogs: &HashMap<String, HashMap<String, String>>,
    workspace: Option<&lpm_workspace::Workspace>,
    lockfile: &mut lpm_lockfile::Lockfile,
) -> Result<bool, LpmError> {
    let mut dependencies = manifest_install_deps(package);
    let resolutions = lpm_workspace::resolve_catalog_protocol(&mut dependencies, catalogs)
        .map_err(catalog_protocol_error_to_lpm)?;
    let mut changed = false;

    for resolution in resolutions {
        let version = finalized_dependency_version(
            &resolution.package_name,
            lockfile.root_resolutions.get(&resolution.package_name),
            workspace,
        )?
        .to_owned();
        let resolved_version = lpm_semver::Version::parse(&version).map_err(|e| {
            LpmError::Internal(format!(
                "catalog snapshot: resolved version `{}` for `{}` did not parse as semver: {e}",
                version, resolution.package_name
            ))
        })?;
        let version_range =
            match parse_manifest_spec(&resolution.package_name, &resolution.specifier)? {
                lpm_resolver::Specifier::SemverRange(range) => Some(range),
                lpm_resolver::Specifier::NpmAlias { range, .. } => {
                    // A tag was already resolved by the successful install.
                    lpm_semver::VersionReq::parse(&range).ok().map(|_| range)
                }
                _ => None,
            };
        if let Some(range) = version_range
            && !catalog_range_matches_resolved(&resolution.package_name, &range, &resolved_version)?
        {
            return Err(LpmError::Workspace(format!(
                "catalog snapshot: resolved {}@{} does not satisfy finalized catalog range {}",
                resolution.package_name, version, resolution.specifier
            )));
        }

        let snapshot = lpm_lockfile::CatalogSnapshotEntry {
            specifier: resolution.specifier,
            version,
            reference: resolution.reference,
        };
        let catalog = lockfile
            .catalogs
            .entry(resolution.catalog_name)
            .or_default();
        if catalog.get(&resolution.package_name) != Some(&snapshot) {
            catalog.insert(resolution.package_name, snapshot);
            changed = true;
        }
    }

    Ok(changed)
}

fn override_target_satisfies(
    target: &lpm_resolver::OverrideTarget,
    pkg_name: &str,
    version: &lpm_resolver::NpmVersion,
    is_workspace_source: bool,
) -> bool {
    match target {
        lpm_resolver::OverrideTarget::PinnedVersion { version: pin, .. } => version == pin,
        lpm_resolver::OverrideTarget::WorkspaceVersion { version: pin, .. }
        | lpm_resolver::OverrideTarget::LocalVersion { version: pin, .. } => {
            is_workspace_source && version == pin
        }
        lpm_resolver::OverrideTarget::Range { range, .. } => range.satisfies(version),
        lpm_resolver::OverrideTarget::Remove => false,
        lpm_resolver::OverrideTarget::Alias {
            package, target, ..
        } => {
            pkg_name == package
                && override_target_satisfies(target, pkg_name, version, is_workspace_source)
        }
    }
}

async fn validate_installed_packages_against_finalized_overrides(
    client: &lpm_registry::RegistryClient,
    route_table: &lpm_registry::RouteTable,
    finalized_root_deps: &HashMap<String, String>,
    packages: &[InstallPackage],
    applied_overrides: &[lpm_resolver::OverrideHit],
    previous: &OverrideSet,
    finalized: &OverrideSet,
) -> Result<(), LpmError> {
    let previous_targets: HashMap<(lpm_resolver::OverrideSource, &str), &str> = previous
        .entries()
        .map(|entry| ((entry.source, entry.raw_key.as_str()), entry.target.raw()))
        .collect();
    type ParentEdge<'a> = (&'a str, Option<lpm_resolver::NpmVersion>, bool, &'a str);
    let mut parents_by_instance: HashMap<lpm_common::PackageInstanceId, Vec<ParentEdge<'_>>> =
        HashMap::new();
    let mut parents_by_name_ver: HashMap<(&str, &str), Vec<ParentEdge<'_>>> = HashMap::new();
    let mut needs_name_ver_index = false;
    for pkg in packages {
        if finalized.may_match_package(&pkg.name) && pkg.instance_id.is_none() {
            needs_name_ver_index = true;
            break;
        }
    }
    for candidate_parent in packages {
        let parent_ver = lpm_resolver::NpmVersion::parse(&candidate_parent.version).ok();
        let parent_is_source_backed = matches!(
            candidate_parent.source_kind(),
            Ok(lpm_lockfile::Source::Directory { .. }
                | lpm_lockfile::Source::Link { .. }
                | lpm_lockfile::Source::Git { .. }
                | lpm_lockfile::Source::Tarball { .. })
        );
        for (local, &target_id) in candidate_parent
            .dependency_targets
            .iter()
            .chain(candidate_parent.peer_targets.iter())
        {
            parents_by_instance.entry(target_id).or_default().push((
                candidate_parent.name.as_str(),
                parent_ver.clone(),
                parent_is_source_backed,
                local.as_str(),
            ));
        }
        if needs_name_ver_index {
            for (local, ver) in &candidate_parent.dependencies {
                let target_name = candidate_parent
                    .aliases
                    .get(local)
                    .map_or(local.as_str(), String::as_str);
                parents_by_name_ver
                    .entry((target_name, ver.as_str()))
                    .or_default()
                    .push((
                        candidate_parent.name.as_str(),
                        parent_ver.clone(),
                        parent_is_source_backed,
                        local.as_str(),
                    ));
            }
        }
    }
    for parents in parents_by_instance.values_mut() {
        parents.sort();
        parents.dedup();
    }
    for parents in parents_by_name_ver.values_mut() {
        parents.sort();
        parents.dedup();
    }

    let root_declares_name = |name: &str| finalized_root_deps.contains_key(name);
    let root_slot_range =
        |local_name: &str, canonical_pkg: &str| -> Option<lpm_resolver::NpmRange> {
            let resolved_raw = finalized_root_deps.get(local_name)?;
            if let Some(alias) = lpm_resolver::ranges::parse_npm_alias(resolved_raw) {
                if alias.target != canonical_pkg {
                    return None;
                }
                lpm_resolver::NpmRange::parse(&alias.range).ok()
            } else if local_name == canonical_pkg {
                lpm_resolver::NpmRange::parse(resolved_raw).ok()
            } else {
                None
            }
        };

    let mut metadata_cache: HashMap<String, Option<Vec<lpm_resolver::NpmVersion>>> = HashMap::new();

    for pkg in packages {
        if !finalized.may_match_package(&pkg.name) {
            continue;
        }
        let Ok(installed_ver) = lpm_resolver::NpmVersion::parse(&pkg.version) else {
            continue;
        };

        type ValidationEdge<'a> = (
            Option<&'a str>,
            Option<lpm_resolver::NpmVersion>,
            bool,
            Option<&'a str>,
        );
        let mut edges: Vec<ValidationEdge<'_>> = Vec::new();
        if let Some(id) = pkg.instance_id {
            if let Some(parents) = parents_by_instance.get(&id) {
                for (name, ver, is_source_backed, local) in parents {
                    edges.push((Some(*name), ver.clone(), *is_source_backed, Some(*local)));
                }
            }
        } else if let Some(parents) =
            parents_by_name_ver.get(&(pkg.name.as_str(), pkg.version.as_str()))
        {
            for (name, ver, is_source_backed, local) in parents {
                edges.push((Some(*name), ver.clone(), *is_source_backed, Some(*local)));
            }
        }
        let mut added_root_edge = false;
        if pkg.is_direct {
            if let Some(names) = &pkg.root_link_names {
                for name in names {
                    if root_declares_name(name) {
                        edges.push((None, None, false, Some(name.as_str())));
                        added_root_edge = true;
                    }
                }
            } else if root_declares_name(&pkg.name) {
                edges.push((None, None, false, Some(pkg.name.as_str())));
                added_root_edge = true;
            }
        }
        if !added_root_edge && edges.is_empty() {
            edges.push((None, None, false, None));
        }

        let is_registry_pkg =
            matches!(pkg.source_kind(), Ok(lpm_lockfile::Source::Registry { .. }));

        for (parent_name, parent_ver, parent_is_source_backed, edge_local_name) in edges {
            let parent_ver_norm = parent_ver.as_ref().map(ToString::to_string);
            let slot_range_filter = if parent_name.is_none() {
                edge_local_name.and_then(|local| root_slot_range(local, &pkg.name))
            } else {
                None
            };
            let mut natural_candidates: Vec<lpm_resolver::NpmVersion> = applied_overrides
                .iter()
                .filter(|hit| {
                    hit.package == pkg.name
                        && hit.to_version == pkg.version
                        && hit.via_parent.as_deref() == parent_name
                        && (hit.via_parent_versions.is_empty()
                            || parent_ver_norm.as_deref().is_some_and(|norm| {
                                hit.via_parent_versions.iter().any(|v| v == norm)
                            }))
                })
                .filter_map(|hit| hit.from_version.as_deref())
                .filter_map(|v| lpm_resolver::NpmVersion::parse(v).ok())
                .filter(|ver| {
                    slot_range_filter
                        .as_ref()
                        .is_none_or(|range| range.satisfies(ver))
                })
                .collect();
            let shares_declared_direct_root = parent_is_source_backed
                && pkg.is_direct
                && edge_local_name.is_some_and(|local| {
                    root_declares_name(local)
                        && pkg
                            .root_link_names
                            .as_ref()
                            .map_or(pkg.name == local, |names| {
                                names.iter().any(|name| name == local)
                            })
                });
            if natural_candidates.is_empty() && shares_declared_direct_root {
                let shared_slot_range =
                    edge_local_name.and_then(|local| root_slot_range(local, &pkg.name));
                natural_candidates.extend(
                    applied_overrides
                        .iter()
                        .filter(|hit| {
                            hit.package == pkg.name
                                && hit.to_version == pkg.version
                                && hit.via_parent.is_none()
                        })
                        .filter_map(|hit| hit.from_version.as_deref())
                        .filter_map(|v| lpm_resolver::NpmVersion::parse(v).ok())
                        .filter(|ver| {
                            shared_slot_range
                                .as_ref()
                                .is_none_or(|range| range.satisfies(ver))
                        }),
                );
            }
            if natural_candidates.is_empty() {
                natural_candidates.push(installed_ver.clone());
            } else {
                natural_candidates.sort();
                natural_candidates.dedup();
            }

            for natural_ver in natural_candidates {
                let Some(winning) = finalized.find_match_with_parent_version(
                    &pkg.name,
                    Some(&natural_ver),
                    parent_name,
                    parent_ver.as_ref(),
                ) else {
                    continue;
                };
                if previous_targets.get(&(winning.source, winning.raw_key.as_str()))
                    == Some(&winning.target.raw())
                {
                    continue;
                }
                let is_workspace_source = matches!(
                    pkg.source_kind(),
                    Ok(lpm_lockfile::Source::Directory { .. } | lpm_lockfile::Source::Link { .. })
                );
                if override_target_satisfies(
                    &winning.target,
                    &pkg.name,
                    &installed_ver,
                    is_workspace_source,
                ) {
                    continue;
                }
                // When no published version satisfies the finalized target and the
                // installed package is already at its natural version, a fresh install
                // would fall back to the same version with a warning.
                let query_pkg_name = winning
                    .target
                    .as_alias()
                    .map_or(pkg.name.as_str(), |(alias_pkg, _)| alias_pkg);
                if installed_ver == natural_ver
                    && !winning.target.is_remove()
                    && !winning.target.is_workspace_or_local_version()
                    && is_registry_pkg
                    && !lpm_common::package_name::is_lpm_package(query_pkg_name)
                {
                    if !metadata_cache.contains_key(query_pkg_name) {
                        let versions = client
                            .get_npm_metadata_routed(
                                query_pkg_name,
                                route_table.route_for_package(query_pkg_name),
                            )
                            .await
                            .ok()
                            .map(|meta| {
                                meta.versions
                                    .keys()
                                    .filter_map(|v| lpm_resolver::NpmVersion::parse(v).ok())
                                    .collect::<Vec<_>>()
                            });
                        metadata_cache.insert(query_pkg_name.to_string(), versions);
                    }
                    if let Some(Some(available)) = metadata_cache.get(query_pkg_name)
                        && !available.iter().any(|v| {
                            override_target_satisfies(&winning.target, query_pkg_name, v, false)
                        })
                    {
                        continue;
                    }
                }

                return Err(LpmError::PackageJson(format!(
                    "finalized override `{}` (`{}`) does not match installed `{}@{}`; run `lpm install` to re-resolve",
                    winning.raw_key,
                    winning.target.raw(),
                    pkg.name,
                    pkg.version,
                )));
            }
        }
    }
    Ok(())
}

fn finalized_importer_snapshot(
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
    workspace: Option<&lpm_workspace::Workspace>,
    catalogs: &HashMap<String, HashMap<String, String>>,
    auto_install_peers: bool,
    resolution_mode: Option<&str>,
) -> Result<
    (
        lpm_lockfile::ImporterSnapshot,
        OverrideSet,
        Vec<lpm_workspace::CatalogProtocolResolution>,
    ),
    LpmError,
> {
    let workspace_root_for_overrides: Option<std::borrow::Cow<'_, lpm_workspace::PackageJson>> =
        workspace.map(|ws| {
            if ws.root == project_dir {
                let mut root_pkg = ws.root_package.clone();
                root_pkg.dependencies = package.dependencies.clone();
                root_pkg.dev_dependencies = package.dev_dependencies.clone();
                root_pkg.optional_dependencies = package.optional_dependencies.clone();
                root_pkg.peer_dependencies = package.peer_dependencies.clone();
                root_pkg.catalogs = catalogs.clone();
                std::borrow::Cow::Owned(root_pkg)
            } else {
                std::borrow::Cow::Borrowed(&ws.root_package)
            }
        });
    let mut catalog_resolutions = Vec::new();
    let overrides = prepare_override_resolution_state_with_warnings(
        OverrideResolutionInput {
            package,
            workspace_root: workspace_root_for_overrides.as_deref(),
            workspace,
            project_dir: Some(project_dir),
            catalog_resolutions: &mut catalog_resolutions,
        },
        false,
    )?;
    let (current_patches, _) = validation::effective_patches_for_package(
        project_dir,
        package,
        workspace_root_for_overrides.as_deref(),
        workspace.map(|ws| ws.root.as_path()),
    );
    let patch_fingerprint =
        (!current_patches.is_empty()).then(|| patch_state::compute_fingerprint(&current_patches));

    let allow_unused_patches =
        validation::resolve_allow_unused_patches(package, workspace_root_for_overrides.as_deref());
    let mut snapshot = validation::importer_snapshot_for_current_manifest(
        package,
        &overrides.lpm_overrides,
        overrides.overrides.as_ref(),
        overrides.resolutions.as_ref(),
        overrides.pnpm_overrides.as_ref(),
        catalogs,
        patch_fingerprint.as_deref(),
        allow_unused_patches,
        overrides.package_extensions.fingerprint(),
        resolution_mode,
        auto_install_peers,
    );
    let global_config = lpm_cli_config::GlobalConfig::load();
    let dedupe_peers = super::setup::resolve_dedupe_peer_dependents(
        project_dir,
        Some(package),
        workspace_root_for_overrides.as_deref(),
        &global_config,
    );
    snapshot.dedupe_peer_dependents = (!dedupe_peers).then_some(false);
    Ok((snapshot, overrides.override_set, catalog_resolutions))
}
