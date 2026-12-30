use super::prelude::*;
use super::types::{PendingOverride, PubGrubSolution};

/// The versions of a package that declare a required dependency with
/// something other than a registry range, such as `github:owner/repo`, which
/// this resolver can't follow. Each maps to the reason PubGrub reports.
pub(crate) fn unusable_versions_of(
    package: &CanonicalKey,
    info: &CachedPackageInfo,
    overrides: &OverrideSet,
) -> HashMap<NpmVersion, String> {
    let mut unusable = HashMap::new();
    let parent_name = (!overrides.is_empty()).then(|| package.to_string());
    for version in info.versions.iter() {
        let Some(dependencies) = crate::effective_deps::effective_dependencies(info, version)
        else {
            continue;
        };
        for dependency in dependencies {
            if dependency.bundled
                || dependency.optional
                || crate::ranges::is_workspace_specifier(dependency.range)
            {
                continue;
            }
            if let Err(error) = NpmRange::parse_registry_spec(dependency.range) {
                if !info.workspace_versions.contains(version)
                    && let Some(parent_name) = parent_name.as_deref()
                    && crate::specifier::exotic_subdep_kind(dependency.range).is_some()
                {
                    let child_name = dependency.alias.unwrap_or(dependency.name);
                    if let Some(entry) =
                        overrides.find_match_optional(child_name, None, Some(parent_name))
                        && NpmRange::parse_registry_spec(entry.target.raw()).is_ok()
                    {
                        continue;
                    }
                }
                let shown_range = crate::spec_without_url_secrets(dependency.range);
                unusable.insert(
                    version.clone(),
                    format!(
                        "because {}@{} is not a registry range: {error}",
                        dependency.name, shown_range
                    ),
                );
                break;
            }
        }
    }
    unusable
}

impl LpmDependencyProvider {
    fn record_skipped_dependency(&self, skipped: SkippedDependency) {
        self.skipped_dependencies.lock().insert(
            (
                skipped.parent.clone(),
                skipped.parent_version.clone(),
                skipped.child.clone(),
                skipped.local_name.clone(),
            ),
            skipped,
        );
    }

    pub(super) fn has_local_override_selection(
        &self,
        package: &ResolverPackage,
        version: &NpmVersion,
    ) -> bool {
        let guard = self.local_override_selections.lock();
        !guard.is_empty()
            && guard
                .values()
                .any(|(child, forced)| child == package && forced == version)
    }

    /// Pick a policy-allowed version within the supplied constraint.
    pub(super) fn pick_natural_version(
        &self,
        package: &ResolverPackage,
        range: &Ranges<NpmVersion>,
    ) -> Option<NpmVersion> {
        let key = CanonicalKey::from(package);
        let info = self.cache.get(&key)?;
        let info = info.value();

        if let Some(singleton) = range.as_singleton()
            && self.has_local_override_selection(package, singleton)
        {
            return Some(singleton.clone());
        }

        let direct_pin = self
            .policy
            .direct_pin_for_edge(None, &key)
            .filter(|version| range.contains(version) && !info.is_version_refused(version));
        let preferred_locked = self.policy.preferred_versions_for(&key);
        if self.policy.enforces_locked_versions() && info.workspace_versions.is_empty() {
            if let Some(pin) = direct_pin {
                if !info.contains_version(pin) && self.policy.is_locked_version_enforced(&key, pin)
                {
                    return None;
                }
            } else if let Some(preferred) = preferred_locked {
                for version in preferred {
                    if !range.contains(version) || info.is_version_refused(version) {
                        continue;
                    }
                    if info.contains_version(version) {
                        if version_allowed_by_policy(&key, info, version, &self.policy) {
                            break;
                        }
                        continue;
                    }
                    if self.policy.is_locked_version_enforced(&key, version) {
                        return None;
                    }
                }
            }
        }
        let is_exact_singleton = range.as_singleton().is_some();
        let prefer_non_deprecated = info.has_deprecated_versions() && !is_exact_singleton;
        let allowed_for = |v: &NpmVersion, relax_age: bool| {
            if relax_age {
                super::policy::version_allowed_by_policy_non_strict_fallback(
                    &key,
                    info,
                    v,
                    &self.policy,
                )
            } else {
                version_allowed_by_policy(&key, info, v, &self.policy)
            }
        };
        let pick_preferred = |relax_age: bool| -> Option<NpmVersion> {
            if let Some(pin) = direct_pin
                && info.contains_version(pin)
                && allowed_for(pin, relax_age)
            {
                return Some(pin.clone());
            }
            let preferred = preferred_locked?;
            for version in preferred {
                if !info.contains_version(version) {
                    continue;
                }
                if !range.contains(version) {
                    continue;
                }
                if !allowed_for(version, relax_age) {
                    continue;
                }
                return Some(version.clone());
            }
            None
        };
        let pick_pass = |allow_deprecated: bool, relax_age: bool| -> Option<NpmVersion> {
            if let Some(latest) = info.latest_version.as_ref()
                && info.contains_version(latest)
                && !preferred_locked.is_some_and(|list| list.contains(latest))
                && (allow_deprecated || !info.is_version_deprecated(latest))
                && range.contains(latest)
                && allowed_for(latest, relax_age)
            {
                return Some(latest.clone());
            }

            // Versions are sorted newest-first; first match wins.
            for version in info.versions.iter() {
                if info.latest_version.as_ref() == Some(version)
                    || preferred_locked.is_some_and(|list| list.contains(version))
                {
                    continue;
                }
                if !allow_deprecated && info.is_version_deprecated(version) {
                    continue;
                }
                if !range.contains(version) {
                    continue;
                }
                if !allowed_for(version, relax_age) {
                    continue;
                }

                return Some(version.clone());
            }
            None
        };

        let age_passes: &[bool] = if self.policy.release_age_strict() {
            &[false]
        } else {
            &[false, true]
        };
        for &relax_age in age_passes {
            if let Some(version) = pick_preferred(relax_age) {
                return Some(version);
            }
            if prefer_non_deprecated {
                if let Some(version) = pick_pass(false, relax_age) {
                    return Some(version);
                }
                if let Some(version) = pick_pass(true, relax_age) {
                    return Some(version);
                }
            } else if let Some(version) = pick_pass(true, relax_age) {
                return Some(version);
            }
        }
        None
    }

    /// Apply an [`OverrideTarget`] to produce a final forced version.
    ///
    /// The override replaces the consumer's declared range. Resolver security
    /// policy still applies to the selected version.
    pub(super) fn apply_override_target(
        &self,
        package: &ResolverPackage,
        target: &OverrideTarget,
    ) -> Result<NpmVersion, OverrideTargetRejection> {
        let key = CanonicalKey::from(package);
        let Some(info) = self.cache.get(&key) else {
            return Err(OverrideTargetRejection::NotPublished);
        };
        let info = info.value();
        select_override_target(&key, info, target, &self.policy)
    }

    pub(super) fn effective_dependency_range(
        &self,
        parent: &ResolverPackage,
        parent_version: &NpmVersion,
        local_name: &str,
        child: &ResolverPackage,
        original: Ranges<NpmVersion>,
    ) -> Ranges<NpmVersion> {
        if self.overrides.is_empty() {
            return original;
        }
        let edge_key = (
            parent.clone(),
            parent_version.clone(),
            local_name.to_string(),
        );
        self.override_edges.lock().remove(&edge_key);
        self.local_override_selections.lock().remove(&edge_key);
        let canonical = child.canonical_name();
        let natural = self.pick_natural_version(child, &original);
        let parent_name = (!parent.is_root()).then(|| parent.canonical_name());
        let parent_ver = (!parent.is_root()).then_some(parent_version);
        let Some(entry) = self.overrides.find_match_with_parent_version(
            &canonical,
            natural.as_ref(),
            parent_name.as_deref(),
            parent_ver,
        ) else {
            return original;
        };
        match self.apply_override_target(child, &entry.target) {
            Ok(forced) => {
                if entry.target.is_local_version() {
                    self.local_override_selections
                        .lock()
                        .insert(edge_key.clone(), (child.clone(), forced.clone()));
                }
                if let Some(hit) = OverrideHit::changed_selection(
                    entry,
                    canonical,
                    natural.as_ref(),
                    &forced,
                    parent_name.as_deref(),
                ) {
                    let hit = hit.with_parent_version(parent_ver);
                    self.override_edges.lock().insert(
                        edge_key,
                        PendingOverride {
                            child: child.clone(),
                            hit,
                        },
                    );
                }
                Ranges::singleton(forced)
            }
            Err(rejection) => {
                tracing::warn!(
                    "override {} could not select target {} for {}: {}",
                    entry.raw_key,
                    entry.target.raw(),
                    canonical,
                    rejection,
                );
                original
            }
        }
    }

    pub(crate) fn selected_local_override_packages(
        &self,
        solution: &PubGrubSolution,
    ) -> HashSet<(ResolverPackage, NpmVersion)> {
        self.local_override_selections
            .lock()
            .iter()
            .filter(|((parent, parent_version, _), (child, forced))| {
                solution.get(parent) == Some(parent_version) && solution.get(child) == Some(forced)
            })
            .map(|(_, (child, forced))| (child.clone(), forced.clone()))
            .collect()
    }

    pub(super) fn selected_override_hits(&self, solution: &PubGrubSolution) -> Vec<OverrideHit> {
        for ((parent, parent_version, _), pending) in self.override_edges.lock().iter() {
            if solution.get(parent) == Some(parent_version)
                && solution
                    .get(&pending.child)
                    .is_some_and(|version| version.to_string() == pending.hit.to_version)
            {
                self.overrides.record_hit(pending.hit.clone());
            }
        }
        self.overrides.take_hits()
    }
}

/// Should the resolver's follow-up batch calls use the deep variant
/// (worker recursively resolves transitives) rather than the shallow
/// variant (just the named packages)?
///
/// Default ON. `LPM_DEEP_FOLLOWUP=0` (or any value starting with `0`)
/// flips it off. Any other value — including empty — keeps it on, so
/// `LPM_DEEP_FOLLOWUP=1`, `=true`, `=yes`, unset all behave the same.
///
/// Measured win on cold installs:
/// - 58-dep fixture: −24.4 s resolve_ms (−39 %)
/// - 280-pkg fixture: −3.5 s resolve_ms (−28 %)
///
/// The escape hatch is for bisecting future regressions, not
/// operational use.
pub(super) fn deep_followup_enabled() -> bool {
    match std::env::var("LPM_DEEP_FOLLOWUP") {
        Ok(v) => !v.starts_with('0'),
        Err(_) => true,
    }
}

/// Priority for the resolver. Higher = resolved first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolverPriority {
    conflict_count: u32,
    inverse_version_count: u32,
}

impl Ord for ResolverPriority {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.conflict_count
            .cmp(&other.conflict_count)
            .then(self.inverse_version_count.cmp(&other.inverse_version_count))
    }
}

impl PartialOrd for ResolverPriority {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl DependencyProvider for LpmDependencyProvider {
    type P = ResolverPackage;
    type V = NpmVersion;
    type VS = Ranges<NpmVersion>;
    type Priority = ResolverPriority;
    type M = String;
    type Err = ProviderError;

    fn prioritize(
        &self,
        package: &Self::P,
        _range: &Self::VS,
        stats: &PackageResolutionStatistics,
    ) -> Self::Priority {
        let conflict_count = stats.conflict_count();
        let key = CanonicalKey::from(package);
        let version_count = self.cache.get(&key).map_or(100, |c| c.versions.len()) as u32;

        ResolverPriority {
            conflict_count,
            inverse_version_count: u32::MAX - version_count,
        }
    }

    fn choose_version(
        &self,
        package: &Self::P,
        range: &Self::VS,
    ) -> Result<Option<Self::V>, Self::Err> {
        if package.is_root() {
            return Ok(Some(NpmVersion::new(0, 0, 0)));
        }

        let _span = tracing::debug_span!("choose_version", pkg = %package).entered();
        let _prof = crate::profile::choose_version::start();
        self.ensure_cached(package)?;

        // Overrides are applied to each original edge before PubGrub combines
        // constraints. Reapplying them here would match selectors against targets.
        Ok(self.pick_natural_version(package, range))
    }

    fn get_dependencies(
        &self,
        package: &Self::P,
        version: &Self::V,
    ) -> Result<Dependencies<Self::P, Self::VS, Self::M>, Self::Err> {
        let _span =
            tracing::debug_span!("get_dependencies", pkg = %package, ver = %version).entered();
        let _prof = crate::profile::get_dependencies::start();
        if package.is_root() {
            // Batch-prefetch root deps missing from BOTH in-memory and disk cache.
            // The initial batch_metadata_deep in install.rs covers most deps, so
            // this only fires when there are genuine cache misses (e.g., initial
            // batch failed or was incomplete).
            //
            // The prefetch list uses TARGET names for aliased root deps;
            // keeping the alias syntax would cause a failed metadata
            // fetch for a bogus name. When a walker is attached
            // (`fetch_wait_timeout > 0`), it IS the metadata producer —
            // firing the deep batch follow-up from inside
            // `get_dependencies` races ahead of the walker and pays the
            // full Worker RPC latency for manifests the walker is about
            // to insert anyway. On a cold-cache express install this
            // inflated `pubgrub_ms` from 7 ms to 21 s. Keep the
            // follow-up only when there is no walker attached
            // (`fetch_wait_timeout == ZERO`) so they retain their fast-
            // path behavior.
            if self.fetch_wait_timeout.is_zero() {
                let uncached: Vec<String> = self
                    .root_dependencies
                    .dependencies
                    .iter()
                    .map(|(local, range)| {
                        crate::ranges::parse_npm_alias(range)
                            .map_or_else(|| local.clone(), |a| a.target)
                    })
                    .filter(|target| {
                        let key = CanonicalKey::from_dep_name(target);
                        !self.cache.contains_key(&key) && !self.client.is_metadata_fresh(target)
                    })
                    .collect();

                if uncached.len() > 1 && !*self.batch_disabled.lock() {
                    // Root-level follow-up (only fires when the pre-resolve
                    // batch was absent or incomplete) also uses the deep
                    // variant so the first pubgrub walk starts with a
                    // pre-populated transitive cache instead of serially
                    // fetching dep-of-deps inside the tree walk. Same
                    // `LPM_DEEP_FOLLOWUP` escape hatch as the per-package
                    // path below.
                    let deep_followup = deep_followup_enabled();
                    let fetch = async {
                        if deep_followup {
                            self.client.batch_metadata_deep(&uncached).await
                        } else {
                            self.client.batch_metadata(&uncached).await
                        }
                    };
                    match self.rt.block_on(fetch) {
                        Ok(batch) => {
                            tracing::debug!(
                                "root batch prefetch (deep={}): {} uncached → {} fetched",
                                deep_followup,
                                uncached.len(),
                                batch.len()
                            );
                        }
                        Err(e) => {
                            tracing::debug!(
                                "root batch prefetch failed, disabling batching for this run: {e}"
                            );
                            *self.batch_disabled.lock() = true;
                        }
                    }
                }
            }

            let mut constraints = pubgrub::Map::default();
            for (dep_name, dep_range_str) in &self.root_dependencies.dependencies {
                let edge_is_optional = self.root_dependencies.is_optional(dep_name);
                if edge_is_optional && !self.include_optional_dependencies {
                    continue;
                }
                // Root-level alias rewrite: if the consumer's package.json
                // declares `"local": "npm:target@range"`, the resolver
                // must key the PubGrub constraint on `target` (the real
                // registry identity) while the install pipeline remembers
                // `local → target` for the linker to build
                // `node_modules/<local>/`. The alias is recorded in
                // `self.root_aliases`, accumulated as we walk each root dep.
                let (target_name, range_str) = match crate::ranges::parse_npm_alias(dep_range_str) {
                    Some(alias) => {
                        self.root_aliases
                            .lock()
                            .insert(dep_name.clone(), alias.target.clone());
                        (alias.target, alias.range)
                    }
                    None => (dep_name.clone(), dep_range_str.clone()),
                };

                // **Defense-in-depth.** `workspace:<rest>` must
                // be rewritten upstream by `lpm-workspace` before
                // reaching the resolver. If it slips through (future
                // refactor drops the upstream layer, hand-edited
                // manifest, malformed cache), `NpmRange::parse` would
                // fail with an opaque semver error. Surface the actual
                // diagnosis to the maintainer. Mirrors the greedy arm's
                // root-seed guard at `greedy::seed_root_edges`.
                if crate::ranges::is_workspace_specifier(&range_str) {
                    return Err(ProviderError::InvalidRange(format!(
                        "root dep {dep_name}: range '{}' uses the \
                         `workspace:` protocol, which must be resolved by \
                         `lpm-workspace` before reaching the resolver. This is \
                         an internal bug — please file an issue at \
                         https://github.com/lpm-dev/rust-client/issues",
                        crate::spec_without_url_secrets(&range_str)
                    )));
                }

                let npm_range = NpmRange::parse_registry_spec(&range_str)
                    .map_err(ProviderError::InvalidRange)?;
                let pkg = ResolverPackage::from_root_dependency(dep_name, &target_name);
                if let Err(error) = self.ensure_cached_for_range(&pkg, &npm_range) {
                    if edge_is_optional {
                        tracing::debug!(
                            "optional root dep {dep_name} fetch failed; skipping: {error}"
                        );
                        continue;
                    }
                    return Err(error);
                }
                let available = self.available_versions(&pkg);

                let range = if available.is_empty() {
                    npm_range.to_pubgrub_ranges_heuristic()
                } else {
                    self.to_pubgrub_ranges_cached(&pkg, &npm_range, &available)
                };

                let range =
                    self.effective_dependency_range(package, version, dep_name, &pkg, range);
                if edge_is_optional && !self.range_has_selectable_version(&pkg, &range, &available)
                {
                    tracing::debug!(
                        "optional root dep {dep_name}@{range_str} has no matching version; skipping"
                    );
                    continue;
                }

                constraints.insert(pkg, range);
            }
            return Ok(Dependencies::Available(listed(constraints)));
        }

        self.ensure_cached(package)?;

        let key = CanonicalKey::from(package);
        if let Some(reason) = self
            .unusable_versions
            .get(&key)
            .and_then(|versions| versions.get(version))
        {
            return Ok(Dependencies::Unavailable(reason.clone()));
        }
        let (selected_from_workspace, ver_deps) = {
            let info = match self.cache.get(&key) {
                Some(info) => info,
                None => {
                    return Ok(Dependencies::Unavailable(format!(
                        "no metadata for {package}"
                    )));
                }
            };
            let is_local_override = self.has_local_override_selection(package, version);
            let effective_info = if is_local_override {
                info.local_override_info().unwrap_or(&info)
            } else {
                &info
            };
            let selected_from_workspace =
                is_local_override || effective_info.workspace_versions.contains(version);
            let dependencies =
                match crate::effective_deps::effective_dependencies(effective_info, version) {
                    Some(dependencies) => dependencies,
                    None => return Ok(Dependencies::Available(DependencyConstraints::default())),
                };
            let mut deps = Vec::with_capacity(dependencies.len());
            let mut bundled_count = 0usize;
            for dependency in dependencies {
                if dependency.bundled {
                    bundled_count += 1;
                    continue;
                }
                if dependency.optional && !self.include_optional_dependencies {
                    continue;
                }
                deps.push(super::manifest_core::ManifestDependency {
                    name: dependency.name.to_owned(),
                    range: dependency.range.to_owned(),
                    alias: dependency.alias.map(str::to_owned),
                    optional: dependency.optional,
                    bundled: false,
                });
            }
            if bundled_count > 0 {
                tracing::debug!(
                    "skipping {bundled_count} bundled dep(s) of {package}@{version} \
                         — provided by parent's tarball"
                );
            }
            (selected_from_workspace, deps)
        };

        // Scope key for a child of a split parent must include the parent's
        // OWN split context, not just its canonical name. Otherwise,
        // grandchildren of two already-split parents (e.g. `ajv[<root>]@8`
        // and `ajv[eslint]@6`, both children of different node_modules
        // branches) collapse back into a single pubgrub identity when they
        // each declare a dep on, say, `json-schema-traverse`. Using the
        // parent's full Display form propagates the split downward:
        // grandchildren get `[ajv[<root>]]` vs `[ajv[eslint]]` and resolve
        // independently, preserving the nested node_modules shape.
        let mut constraints = pubgrub::Map::default();

        // Batch-prefetch deps missing from BOTH in-memory and disk cache.
        // Checks disk freshness via stat() (microseconds) to avoid redundant HTTP
        // requests for packages the initial batch_metadata_deep already cached.
        // Only fires when 2+ deps are genuine network misses.
        //
        // The follow-up batch is issued with `deep=true` so the worker
        // recurses from each uncached name and returns its transitives in
        // the same RPC — every parent in the walk that hits the follow-up
        // path pre-populates the disk cache for its descendants, collapsing
        // what would otherwise be N serial round-trips into 1. Gated by
        // `LPM_DEEP_FOLLOWUP` (default on). Setting `=0` reverts to shallow
        // `batch_metadata` for bisection.
        //
        // When a walker is attached (`fetch_wait_timeout > 0`), it IS the
        // metadata producer and the wait-loop in `ensure_cached` handles
        // per-name misses cheaply via the `walker_done` shortcut. Firing
        // this batch from inside `get_dependencies` races ahead of the walker
        // and pays the full Worker RPC latency for manifests the walker is
        // about to insert. On a cold-cache 60-dep install this inflated
        // `pubgrub_ms` from 7 ms to 21 s. Skip wholesale when a walker is
        // attached.
        let deep_followup = deep_followup_enabled();
        if self.fetch_wait_timeout.is_zero() {
            let uncached: Vec<String> = ver_deps
                .iter()
                .map(|dependency| dependency.alias.as_ref().unwrap_or(&dependency.name))
                .filter(|target_name| {
                    let k = CanonicalKey::from_dep_name(target_name);
                    !self.cache.contains_key(&k) && !self.client.is_metadata_fresh(target_name)
                })
                .cloned()
                .collect();

            if uncached.len() > 1 && !*self.batch_disabled.lock() {
                let fetch = async {
                    if deep_followup {
                        self.client.batch_metadata_deep(&uncached).await
                    } else {
                        self.client.batch_metadata(&uncached).await
                    }
                };
                match self.rt.block_on(fetch) {
                    Ok(batch) => {
                        tracing::debug!(
                            "dep batch prefetch for {package} (deep={}): {} uncached → {} fetched",
                            deep_followup,
                            uncached.len(),
                            batch.len()
                        );
                    }
                    Err(e) => {
                        // Non-fatal: loop below falls back to individual ensure_cached() calls
                        tracing::debug!(
                            "dep batch prefetch failed, disabling batching for this run: {e}"
                        );
                        *self.batch_disabled.lock() = true;
                    }
                }
            }
        }

        for dependency in &ver_deps {
            let dep_name = &dependency.name;
            let dep_range_str = &dependency.range;
            // **Defense-in-depth.** Detect a leaked
            // `workspace:` specifier BEFORE the alias rewrite +
            // ensure_cached path runs — otherwise we'd try to fetch
            // a registry package named after the workspace local
            // identity (e.g., `internal`), waste a network round-trip,
            // and surface an opaque 404 instead of the actual cause.
            // Mirrors `greedy::enqueue_child_deps`. Registry-published
            // packages should never declare `workspace:` deps (npm
            // rejects at publish time); landing one in the constraint
            // loop signals a malformed cache or upstream bypass.
            if crate::ranges::is_workspace_specifier(dep_range_str) {
                tracing::warn!(
                    "ignoring transitive `workspace:` dep '{}' from {}@{} → {} \
                     (workspace: must be resolved upstream by lpm-workspace; \
                     a registry-published package should not declare it)",
                    dep_range_str,
                    package,
                    version,
                    dep_name,
                );
                continue;
            }

            // Resolve alias edges under the TARGET identity. For non-aliased
            // deps the local name == target name, so `target_name` is simply
            // `dep_name`. For aliases declared as `"local": "npm:target@range"`
            // (e.g., Radix UI's `strip-ansi-cjs → npm:strip-ansi@^6.0.1`),
            // we key the ResolverPackage on `target_name` so PubGrub dedup +
            // metadata fetch target the real registry identity. `dep_name` (the
            // local) is still used everywhere that records "how did the parent
            // refer to this dep" (split set, is_optional flag), and in
            // `format_solution` it becomes the edge key on
            // `ResolvedPackage.dependencies`.
            let target_name = dependency.alias.as_deref().unwrap_or(dep_name);
            let pkg = ResolverPackage::from_transitive_dependency(
                package,
                version,
                dep_name,
                target_name,
                self.split_packages.contains(target_name),
            );

            let edge_is_optional = dependency.optional;

            // Dependency fetch failures are recorded against this exact
            // parent version and provisionally omitted. PubGrub can query
            // versions it later discards, so effective optionality is checked
            // only after the selected graph is known.
            //
            // An optional `@lpm.dev` dep that hits an auth/entitlement error
            // must surface as a user-visible warning, not a silent debug skip.
            // Without this distinction, gated-dep omission is
            // indistinguishable from the legitimate "fsevents on linux"
            // platform-skip pattern.
            //
            // Other failure shapes (network blips, npm registry 5xx,
            // platform-incompatible) keep the silent debug behavior —
            // they're expected and noisy.
            let mut rescued_override = None;
            let npm_range = match NpmRange::parse_registry_spec(dep_range_str) {
                Ok(r) => r,
                Err(e) => {
                    let parent_name = package.canonical_name();
                    let child_name = pkg.canonical_name();
                    let exotic_kind = (!selected_from_workspace)
                        .then(|| crate::specifier::exotic_subdep_kind(dep_range_str))
                        .flatten();
                    if exotic_kind.is_some()
                        && let Some(entry) = self
                            .overrides
                            .find_match_optional(&child_name, None, Some(&parent_name))
                            .cloned()
                        && let Ok(override_range) =
                            NpmRange::parse_registry_spec(entry.target.raw())
                    {
                        rescued_override = Some(entry);
                        override_range
                    } else if !edge_is_optional
                        && let Some(exotic_kind) =
                            exotic_kind.filter(|_| self.policy.block_exotic_subdeps())
                    {
                        let detail = format!(
                            "exotic {exotic_kind} subdependency blocked by \
                             block-exotic-subdeps; override it to a registry version via \
                             lpm.overrides"
                        );
                        self.record_skipped_dependency(SkippedDependency::new(
                            package,
                            version,
                            &pkg,
                            dep_name,
                            dep_range_str,
                            edge_is_optional,
                            SkippedDependencyReason::ExoticSubdepBlocked { detail },
                        ));
                        continue;
                    } else {
                        let shown_range = crate::spec_without_url_secrets(dep_range_str);
                        let detail = format!("invalid range for {pkg}@{shown_range}: {e}");
                        tracing::debug!("provisionally skipping dep {dep_name}@{shown_range}: {e}");
                        self.record_skipped_dependency(SkippedDependency::new(
                            package,
                            version,
                            &pkg,
                            dep_name,
                            dep_range_str,
                            edge_is_optional,
                            SkippedDependencyReason::InvalidRange { detail },
                        ));
                        continue;
                    }
                }
            };

            match self.ensure_cached_for_range(&pkg, &npm_range) {
                Ok(()) => {}
                Err(e) => {
                    let warn_auth = pkg.is_lpm() && e.is_auth_failure();
                    let detail = format!(
                        "failed to resolve {pkg}@{}: {e}",
                        crate::spec_without_url_secrets(dep_range_str)
                    );
                    tracing::debug!("provisionally skipping dep {dep_name}: {e}");
                    let failure = match e {
                        ProviderError::Fetch { failure, .. } => Some(failure),
                        _ => None,
                    };
                    self.record_skipped_dependency(SkippedDependency::new(
                        package,
                        version,
                        &pkg,
                        dep_name,
                        dep_range_str,
                        edge_is_optional,
                        SkippedDependencyReason::Fetch {
                            detail,
                            warn_auth,
                            failure,
                        },
                    ));
                    continue;
                }
            }
            let available = self.available_versions(&pkg);

            // Ranges without a matching candidate follow the same deferred
            // validation path. Platform metadata on satisfying candidates is
            // preserved for install-time filtering.
            let range = if available.is_empty() {
                npm_range.to_pubgrub_ranges_heuristic()
            } else {
                self.to_pubgrub_ranges_cached(&pkg, &npm_range, &available)
            };

            let range = if let Some(entry) = rescued_override {
                let edge_key = (package.clone(), version.clone(), dep_name.clone());
                self.override_edges.lock().remove(&edge_key);
                self.local_override_selections.lock().remove(&edge_key);
                let canonical = pkg.canonical_name();
                let parent_name = (!package.is_root()).then(|| package.canonical_name());
                match self.apply_override_target(&pkg, &entry.target) {
                    Ok(forced) => {
                        if entry.target.is_local_version() {
                            self.local_override_selections
                                .lock()
                                .insert(edge_key.clone(), (pkg.clone(), forced.clone()));
                        }
                        if let Some(hit) = OverrideHit::changed_selection(
                            &entry,
                            canonical,
                            None,
                            &forced,
                            parent_name.as_deref(),
                        ) {
                            let hit =
                                hit.with_parent_version((!package.is_root()).then_some(version));
                            self.override_edges.lock().insert(
                                edge_key,
                                PendingOverride {
                                    child: pkg.clone(),
                                    hit,
                                },
                            );
                        }
                        Ranges::singleton(forced)
                    }
                    Err(rejection) => {
                        let shown_target = crate::spec_without_url_secrets(entry.target.raw());
                        let is_policy_block = matches!(
                            rejection,
                            OverrideTargetRejection::ReleaseAge { .. }
                                | OverrideTargetRejection::MissingReleaseTime
                                | OverrideTargetRejection::NewerThanKeptDocument
                                | OverrideTargetRejection::TrustPolicy(_)
                                | OverrideTargetRejection::FirewallBlocked(_)
                        );
                        tracing::warn!(
                            "override {} could not select target {} for {}: {}",
                            entry.raw_key,
                            shown_target,
                            canonical,
                            rejection,
                        );
                        let detail = format!(
                            "override {} for {pkg} could not select target {shown_target}: {rejection}",
                            entry.raw_key
                        );
                        let reason = if is_policy_block {
                            SkippedDependencyReason::ExoticSubdepBlocked { detail }
                        } else {
                            SkippedDependencyReason::NoMatchingVersion { detail }
                        };
                        self.record_skipped_dependency(SkippedDependency::new(
                            package,
                            version,
                            &pkg,
                            dep_name,
                            shown_target.as_ref(),
                            edge_is_optional,
                            reason,
                        ));
                        continue;
                    }
                }
            } else {
                self.effective_dependency_range(package, version, dep_name, &pkg, range)
            };
            if !self.range_has_selectable_version(&pkg, &range, &available) {
                let host = Platform::current();
                let shown_range = crate::spec_without_url_secrets(dep_range_str);
                let detail = format!(
                    "no available version of {pkg} satisfies {shown_range} \
                     (available={}, os={}, cpu={}, libc={})",
                    available.len(),
                    host.os,
                    host.cpu,
                    host.libc.unwrap_or("none"),
                );
                tracing::debug!("provisionally skipping dep {dep_name}: {detail}");
                self.record_skipped_dependency(SkippedDependency::new(
                    package,
                    version,
                    &pkg,
                    dep_name,
                    shown_range.as_ref(),
                    edge_is_optional,
                    SkippedDependencyReason::NoMatchingVersion { detail },
                ));
                continue;
            }
            self.skipped_dependencies.lock().remove(&(
                package.clone(),
                version.to_string(),
                pkg.clone(),
                dep_name.clone(),
            ));
            constraints.insert(pkg, range);
        }

        // Peer dependencies are NOT propagated as constraints during resolution.
        // Instead, they are checked post-resolution against the actual resolved tree.
        // This avoids the over-constraint problem where union-across-all-versions
        // peer deps could force incompatible requirements (e.g., styled-components@5
        // peers react@^16 but styled-components@6 peers react@^18 — union would
        // force react@^18, breaking projects using v5).
        //
        // See check_unmet_peers() for the post-resolution check.

        Ok(Dependencies::Available(listed(constraints)))
    }
}

/// The map keeps one range per package, the last one inserted. PubGrub breaks
/// priority ties by the order it first meets packages, so a different order
/// can change the versions a resolution picks.
fn listed(
    constraints: pubgrub::Map<ResolverPackage, Ranges<NpmVersion>>,
) -> DependencyConstraints<ResolverPackage, Ranges<NpmVersion>> {
    constraints.into_iter().collect()
}
