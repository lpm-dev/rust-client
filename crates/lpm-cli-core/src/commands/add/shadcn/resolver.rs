//! Recursive `registryDependencies` graph resolver for shadcn items.
//!
//! Enforces cycle detection, recursion depth cap (16), total item cap (100),
//! total delivered file/byte caps, cross-origin credential isolation,
//! bounded-concurrency sibling fetching, and deterministic post-order
//! topological ordering (dependencies before dependents) with `requiredBy`
//! tracking for shared items.

use super::fetch::{
    ShadcnHttpClient, UrlOrigin, expand_registry_url_template, fetch_registries_directory,
    fetch_registry_item, official_item_url, redact_url_for_storage, registries_index_url,
    validate_item_segment, validate_registry_header_name, validate_top_level_url,
    validate_url_syntax,
};
use super::schema::{RegistriesDirectory, RegistryItem};
use super::trust::RegistryEnvTrust;
use crate::commands::add::slots::{ComponentsJson, ComponentsRegistryEntry};
use futures::stream::{self, StreamExt as _};
use lpm_common::LpmError;
use reqwest::Url;
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const MAX_RECURSION_DEPTH: usize = 16;
pub const MAX_RESOLVED_ITEMS: usize = 100;
pub const MAX_TOTAL_DELIVERED_FILES: usize = 500;
pub const MAX_TOTAL_DELIVERED_BYTES: usize = 20 * 1024 * 1024;
pub const MAX_TOTAL_RAW_RESPONSE_BYTES: usize = 25 * 1024 * 1024;
const MAX_CONCURRENT_ITEM_FETCHES: usize = 8;

/// A requested top-level shadcn registry target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShadcnTarget {
    /// Direct `https://...` (or local dev `http://localhost` / `http://127.0.0.1`) URL.
    Url {
        raw_url: String,
        redacted_url: String,
    },
    /// Official `@shadcn` item (`shadcn:button` or `--shadcn button`).
    Official { item: String },
    /// Namespaced item (`@magicui/marquee` from `components.json`, or `shadcn:@magicui/marquee`).
    Namespaced {
        namespace: String,
        item: String,
        allow_public_index: bool,
    },
}

impl ShadcnTarget {
    pub fn canonical_key(&self) -> String {
        match self {
            Self::Url { redacted_url, .. } => redacted_url.clone(),
            Self::Official { item } => format!("@shadcn/{item}"),
            Self::Namespaced {
                namespace, item, ..
            } => format!("{namespace}/{item}"),
        }
    }

    /// Unique key for CLI deduplication so two URL targets differing only in
    /// query parameters (such as `/api?name=a` and `/api?name=b`) are not
    /// collapsed before resolution.
    pub fn cli_dedup_key(&self) -> String {
        match self {
            Self::Url { raw_url, .. } => raw_url.clone(),
            _ => self.canonical_key(),
        }
    }

    pub fn display(&self) -> String {
        self.canonical_key()
    }
}

/// One resolved shadcn registry item in the install graph.
#[derive(Debug, Clone)]
pub struct ResolvedShadcnItem {
    /// Canonical key used in `lpm-sources.json` and `lpm remove`
    /// (e.g. `@shadcn/button`, `@magicui/marquee`, or redacted URL).
    pub key: String,
    /// Canonical query-stripped and secret-free URL from which the item was fetched.
    pub redacted_url: String,
    /// Deterministic `sha256-...` digest of the normalized item JSON.
    pub item_digest: String,
    pub item: RegistryItem,
    /// Whether this item was explicitly requested on the CLI (false if pulled in
    /// solely as a transitive `registryDependency`).
    pub direct: bool,
    /// Canonical keys of items that depend on this item via `registryDependencies`.
    pub required_by: BTreeSet<String>,
    /// Canonical keys of direct `registryDependencies` resolved for this item
    /// (used to prune obsolete `requiredBy` edges when a parent updates).
    pub resolved_dependencies: BTreeSet<String>,
}

/// Resolved, deduplicated, topologically ordered shadcn delivery graph.
#[derive(Debug, Clone)]
pub struct ResolvedShadcnGraph {
    /// Dependencies appear before dependents.
    pub items: Vec<ResolvedShadcnItem>,
}

#[derive(Clone)]
struct RequestPlan {
    /// Unique fetch identity (full URL including query for URL targets,
    /// `namespace/item` for named targets). Used for cycle detection & dedup.
    fetch_key: String,
    /// Percent-decoded `#fragment` assertions requested for this URL, validated
    /// against `item.name` (stripped from `fetch_key` so `/r/button.json` and
    /// `/r/button.json#button` deduplicate to a single fetch).
    requested_fragments: BTreeSet<String>,
    /// Base persisted key (`namespace/item` or redacted URL).
    base_key: String,
    /// Secret-free URL safe for diagnostics, JSON output, and `lpm-sources.json`.
    display_url: String,
    url: Url,
    headers: BTreeMap<String, String>,
    allow_any_loopback_http: bool,
    loopback_origin: Option<UrlOrigin>,
}

struct PrefetchedItem {
    item: RegistryItem,
    item_digest: String,
    final_display_url: String,
    final_origin: Option<UrlOrigin>,
}

struct GraphResolver<'a> {
    http: ShadcnHttpClient,
    components_json: Option<&'a ComponentsJson>,
    official_style_override: Option<&'a str>,
    trust: &'a mut RegistryEnvTrust,
    public_directory: Option<(RegistriesDirectory, Option<UrlOrigin>)>,
    direct_requested_fetch_keys: std::collections::HashSet<String>,
    direct_requested_fragments: HashMap<String, BTreeSet<String>>,
    visiting: Vec<String>,
    resolved_indices: HashMap<String, usize>,
    prefetched: HashMap<String, PrefetchedItem>,
    items: Vec<ResolvedShadcnItem>,
    fetch_keys_by_item: Vec<String>,
    requested_fragments_by_item: Vec<BTreeSet<String>>,
    total_files: usize,
    total_bytes: usize,
    total_raw_bytes: usize,
}

fn url_fetch_key_without_fragment(url: &Url) -> String {
    let mut clean = url.clone();
    clean.set_fragment(None);
    clean.to_string()
}

/// Resolved HTTP request plan for checking a tracked shadcn source item in
/// `lpm outdated --sources`, reusing the same origin, header, param, and
/// loopback guards as `lpm add`.
#[derive(Debug, Clone)]
pub struct TrackedShadcnFetchPlan {
    pub url: Url,
    pub display_url: String,
    pub headers: BTreeMap<String, String>,
    pub loopback_origin: Option<UrlOrigin>,
    pub allow_any_loopback_http: bool,
}

/// Validates a direct URL recorded in committed `lpm-sources.json` (must be
/// HTTPS and never grants loopback HTTP bypass).
pub fn validate_tracked_direct_url(name: &str, recorded_url: &str) -> Result<Url, LpmError> {
    let parsed = Url::parse(recorded_url).map_err(|_| {
        LpmError::SourcePackage(format!(
            "tracked shadcn source '{}' has an invalid URL",
            lpm_common::sanitize_terminal_inline(name)
        ))
    })?;
    validate_url_syntax(&parsed, None, false)?;
    Ok(parsed)
}

/// Plans an authenticated, SSRF-safe fetch for a tracked shadcn source record
/// from `lpm-sources.json` using `components.json` for namespaced registries.
pub async fn plan_tracked_shadcn_fetch(
    http: &ShadcnHttpClient,
    public_directory: &mut Option<(RegistriesDirectory, Option<UrlOrigin>)>,
    name: &str,
    recorded_url: &str,
    components_json: Option<&ComponentsJson>,
    trust: &mut RegistryEnvTrust,
) -> Result<TrackedShadcnFetchPlan, LpmError> {
    let mut resolver = GraphResolver {
        http: http.clone(),
        components_json,
        official_style_override: None,
        trust,
        public_directory: public_directory.take(),
        direct_requested_fetch_keys: std::collections::HashSet::new(),
        direct_requested_fragments: HashMap::new(),
        visiting: Vec::new(),
        resolved_indices: HashMap::new(),
        prefetched: HashMap::new(),
        items: Vec::new(),
        fetch_keys_by_item: Vec::new(),
        requested_fragments_by_item: Vec::new(),
        total_files: 0,
        total_bytes: 0,
        total_raw_bytes: 0,
    };

    let plan_result = if let Some((ns, item)) = split_namespaced_dep(name) {
        resolver.plan_namespaced(ns, item, true, None, true).await
    } else {
        // Direct URL records come from committed `lpm-sources.json`; never
        // grant loopback HTTP or attach `components.json` headers to them.
        validate_tracked_direct_url(name, recorded_url).map(|parsed| {
            let display_url = redact_url_for_storage(&parsed);
            RequestPlan {
                fetch_key: display_url.clone(),
                requested_fragments: BTreeSet::new(),
                base_key: display_url.clone(),
                display_url,
                url: parsed,
                headers: BTreeMap::new(),
                allow_any_loopback_http: false,
                loopback_origin: None,
            }
        })
    };
    *public_directory = resolver.public_directory;
    let plan = plan_result?;

    Ok(TrackedShadcnFetchPlan {
        url: plan.url,
        display_url: plan.display_url,
        headers: plan.headers,
        loopback_origin: plan.loopback_origin,
        allow_any_loopback_http: plan.allow_any_loopback_http,
    })
}

/// Resolves one or more top-level shadcn targets and all transitive
/// `registryDependencies` into a topologically ordered graph.
#[cfg(test)]
pub async fn resolve_shadcn_graph(
    targets: &[ShadcnTarget],
    components_json: Option<&ComponentsJson>,
    trust: &mut RegistryEnvTrust,
) -> Result<ResolvedShadcnGraph, LpmError> {
    resolve_shadcn_graph_with_style(targets, components_json, None, trust).await
}

/// Resolves one or more top-level shadcn targets and all transitive
/// `registryDependencies` into a topologically ordered graph, using
/// `official_style_override` when resolving official `@shadcn` items.
pub async fn resolve_shadcn_graph_with_style(
    targets: &[ShadcnTarget],
    components_json: Option<&ComponentsJson>,
    official_style_override: Option<&str>,
    trust: &mut RegistryEnvTrust,
) -> Result<ResolvedShadcnGraph, LpmError> {
    let http = ShadcnHttpClient::new()?;
    let mut resolver = GraphResolver {
        http,
        components_json,
        official_style_override,
        trust,
        public_directory: None,
        direct_requested_fetch_keys: std::collections::HashSet::new(),
        direct_requested_fragments: HashMap::new(),
        visiting: Vec::new(),
        resolved_indices: HashMap::new(),
        prefetched: HashMap::new(),
        items: Vec::new(),
        fetch_keys_by_item: Vec::new(),
        requested_fragments_by_item: Vec::new(),
        total_files: 0,
        total_bytes: 0,
        total_raw_bytes: 0,
    };

    let mut top_plans = Vec::with_capacity(targets.len());
    for target in targets {
        let allow_public_index = matches!(
            target,
            ShadcnTarget::Official { .. }
                | ShadcnTarget::Namespaced {
                    allow_public_index: true,
                    ..
                }
        );
        let plan = resolver.plan_top_level(target).await?;
        resolver
            .direct_requested_fetch_keys
            .insert(plan.fetch_key.clone());
        if !plan.requested_fragments.is_empty() {
            resolver
                .direct_requested_fragments
                .entry(plan.fetch_key.clone())
                .or_default()
                .extend(plan.requested_fragments.iter().cloned());
        }
        top_plans.push((plan, allow_public_index));
    }

    // Prefetch multiple top-level targets concurrently.
    let plans_to_fetch: Vec<RequestPlan> = top_plans.iter().map(|(p, _)| p.clone()).collect();
    resolver.prefetch_batch(&plans_to_fetch).await?;

    for (plan, allow_public_index) in top_plans {
        resolver
            .visit(plan, None, true, 0, allow_public_index)
            .await?;
    }

    resolver.finalize_persisted_keys()?;

    Ok(ResolvedShadcnGraph {
        items: resolver.items,
    })
}

impl<'a> GraphResolver<'a> {
    /// Finalizes persisted item keys and ALWAYS translates every `required_by`
    /// and `resolved_dependencies` entry from raw `fetch_key` (which may hold
    /// URL query parameters / secrets) to its redacted persisted `item.key`.
    ///
    /// For URL targets with a query string whose path stem does not already
    /// match `item.name` (such as `/api?name=card`, `/api.json?name=card`, or
    /// `/download?version=1`), appends `#<item.name>` deterministically so
    /// separate runs adding distinct query-selected items never collide on
    /// `<base>`, while `button.json?token=xyz` (stem `button` == `item.name`)
    /// keeps the same key as queryless `button.json`.
    fn finalize_persisted_keys(&mut self) -> Result<(), LpmError> {
        let secret_entries = self.trust.resolved_secret_entries_for_scrubbing();
        let secrets = self.trust.resolved_secrets_for_scrubbing();
        // Step 1: validate secret echoes, query selectors, and fragments, then
        // assign stable deterministic base keys for query/fragment URLs.
        for (idx, item) in self.items.iter_mut().enumerate() {
            let item_name = item.item.name.trim();
            let requested_namespaced_item = item
                .key
                .starts_with('@')
                .then(|| item.key.split_once('/').map(|(_, name)| name))
                .flatten();
            let matches_user_requested_name =
                item.direct && requested_namespaced_item == Some(item_name);
            if !item_name.is_empty()
                && !secret_entries.is_empty()
                && !matches_user_requested_name
                && let Some(var_name) =
                    super::trust::find_echoed_secret_var(item_name, &secret_entries)
            {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn registry item name echoed resolved environment variable '${{{var_name}}}' and was rejected"
                )));
            }
            if !item.direct && !secret_entries.is_empty() {
                let fetch_key = &self.fetch_keys_by_item[idx];
                if let Some(var_name) =
                    super::trust::find_echoed_secret_var(&item.key, &secret_entries)
                        .or_else(|| {
                            super::trust::find_echoed_secret_var(
                                &item.redacted_url,
                                &secret_entries,
                            )
                        })
                        .or_else(|| {
                            super::trust::find_echoed_secret_var(fetch_key, &secret_entries)
                        })
                        .or_else(|| {
                            Url::parse(&item.redacted_url).ok().and_then(|u| {
                                super::fetch::find_echoed_host_secret_var(&u, &secret_entries)
                            })
                        })
                        .or_else(|| {
                            Url::parse(fetch_key).ok().and_then(|u| {
                                super::fetch::find_echoed_host_secret_var(&u, &secret_entries)
                            })
                        })
                {
                    return Err(LpmError::SourcePackage(format!(
                        "shadcn transitive registry dependency echoed resolved environment variable '${{{var_name}}}' and was rejected"
                    )));
                }
            }
            let is_url_key = item.key.starts_with("https://") || item.key.starts_with("http://");
            if !is_url_key {
                continue;
            }
            let fetch_key = &self.fetch_keys_by_item[idx];
            let requested_fragments = &self.requested_fragments_by_item[idx];
            if let Ok(parsed) = Url::parse(fetch_key) {
                let stem = parsed
                    .path_segments()
                    .and_then(|mut segs| segs.next_back())
                    .map_or("", |s| s.strip_suffix(".json").unwrap_or(s));
                let mut has_explicit_selector = false;
                if parsed.query().is_some() {
                    for (k, v) in parsed.query_pairs() {
                        if (k == "name" || k == "item") && !v.is_empty() {
                            has_explicit_selector = true;
                            for frag in requested_fragments {
                                if frag != v.as_ref() {
                                    let scrubbed_base =
                                        super::trust::scrub_secrets(&item.key, &secrets);
                                    return Err(LpmError::SourcePackage(format!(
                                        "shadcn item URL '{}' has conflicting fragment and '{k}=' query selector",
                                        lpm_common::sanitize_terminal_inline(&scrubbed_base),
                                    )));
                                }
                            }
                            if v.as_ref() != item_name {
                                let scrubbed_base =
                                    super::trust::scrub_secrets(&item.key, &secrets);
                                let scrubbed_val =
                                    super::trust::scrub_secrets(v.as_ref(), &secrets);
                                let scrubbed_name =
                                    super::trust::scrub_secrets(item_name, &secrets);
                                return Err(LpmError::SourcePackage(format!(
                                    "shadcn item URL '{}' requested '{}' via '{k}=' query parameter, but the registry returned item '{}'",
                                    lpm_common::sanitize_terminal_inline(&scrubbed_base),
                                    lpm_common::sanitize_terminal_inline(&scrubbed_val),
                                    lpm_common::sanitize_terminal_inline(&scrubbed_name),
                                )));
                            }
                        }
                    }
                }
                for frag in requested_fragments {
                    if !item_name.is_empty() && frag != item_name {
                        let scrubbed_base = super::trust::scrub_secrets(&item.key, &secrets);
                        let scrubbed_frag = super::trust::scrub_secrets(frag, &secrets);
                        let scrubbed_name = super::trust::scrub_secrets(item_name, &secrets);
                        return Err(LpmError::SourcePackage(format!(
                            "shadcn item URL '{}' requested '#{}' fragment, but the registry returned item '{}'",
                            lpm_common::sanitize_terminal_inline(&scrubbed_base),
                            lpm_common::sanitize_terminal_inline(&scrubbed_frag),
                            lpm_common::sanitize_terminal_inline(&scrubbed_name),
                        )));
                    }
                }
                // Persist `#<item_name>` only when an explicit `name=`/`item=`
                // selector is present, or when a query/fragment URL's path stem
                // differs from `item_name`. Queryless/fragment URLs whose stem
                // matches `item_name` (e.g. `/r/button.json#button`) stay on the
                // bare key so they never fork identity from `/r/button.json`.
                if !item_name.is_empty()
                    && !item_name.contains('#')
                    && !item_name.contains('?')
                    && (has_explicit_selector
                        || ((parsed.query().is_some() || !requested_fragments.is_empty())
                            && !stem.eq_ignore_ascii_case(item_name)))
                {
                    item.key = format!("{}#{item_name}", item.key);
                }
            }
        }

        // Step 2: reject ambiguous batches where two distinct fetch URLs collapse
        // onto the same persisted key (so persisted identities never depend on
        // batch composition or invent unremovable ephemeral `#q-...` suffixes).
        let mut counts: HashMap<String, usize> = HashMap::new();
        for item in &self.items {
            *counts.entry(item.key.clone()).or_insert(0) += 1;
        }
        let mut rename_by_fetch_key: HashMap<String, String> =
            HashMap::with_capacity(self.items.len());
        for (idx, item) in self.items.iter().enumerate() {
            let fetch_key = &self.fetch_keys_by_item[idx];
            if counts.get(&item.key).copied().unwrap_or(0) > 1 {
                let scrubbed_key = super::trust::scrub_secrets(&item.key, &secrets);
                return Err(LpmError::SourcePackage(format!(
                    "multiple shadcn targets in one command resolve to the same tracked key '{}'; install one variant at a time or use distinct item names",
                    lpm_common::sanitize_terminal_inline(&scrubbed_key)
                )));
            }
            rename_by_fetch_key.insert(fetch_key.clone(), item.key.clone());
        }

        // Step 2b: deterministically merge items in the same batch that share
        // the exact same `(redacted_url, item_digest)` (e.g. any combination of
        // `@ns/item`, bare URL, and `#fragment` URL) into the earliest
        // topological index (`indices[0]`) so post-order is always preserved and
        // every member's fetch key maps to the single final canonical key.
        let mut groups_by_url_digest: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
        for (idx, item) in self.items.iter().enumerate() {
            if item.redacted_url.contains("${") {
                continue;
            }
            groups_by_url_digest
                .entry((item.redacted_url.clone(), item.item_digest.clone()))
                .or_default()
                .push(idx);
        }
        let mut dropped_indices: BTreeSet<usize> = BTreeSet::new();
        for indices in groups_by_url_digest.values() {
            if indices.len() < 2 {
                continue;
            }
            // Never silently collapse two distinct `@ns/item` aliases into one.
            let mut distinct_ns_keys: BTreeSet<&str> = BTreeSet::new();
            for &i in indices {
                if self.items[i].key.starts_with('@') {
                    distinct_ns_keys.insert(self.items[i].key.as_str());
                }
            }
            if distinct_ns_keys.len() > 1 {
                continue;
            }
            let keep_idx = indices[0];
            let chosen_key = indices
                .iter()
                .map(|&i| &self.items[i])
                .min_by(|a, b| {
                    fn rank(it: &ResolvedShadcnItem) -> (u8, u8, u8, &str) {
                        (
                            u8::from(!it.direct),
                            u8::from(!it.key.starts_with('@')),
                            u8::from(it.key.contains('#')),
                            it.key.as_str(),
                        )
                    }
                    rank(a).cmp(&rank(b))
                })
                .expect("group has at least two items")
                .key
                .clone();
            self.items[keep_idx].key = chosen_key.clone();
            let keep_fetch_key = self.fetch_keys_by_item[keep_idx].clone();
            rename_by_fetch_key.insert(keep_fetch_key, chosen_key.clone());
            for &dup_idx in &indices[1..] {
                dropped_indices.insert(dup_idx);
                let dup_fetch_key = self.fetch_keys_by_item[dup_idx].clone();
                rename_by_fetch_key.insert(dup_fetch_key, chosen_key.clone());
                let dup_direct = self.items[dup_idx].direct;
                let dup_req = self.items[dup_idx].required_by.clone();
                let dup_deps = self.items[dup_idx].resolved_dependencies.clone();
                self.items[keep_idx].direct |= dup_direct;
                self.items[keep_idx].required_by.extend(dup_req);
                self.items[keep_idx].resolved_dependencies.extend(dup_deps);
            }
        }
        if !dropped_indices.is_empty() {
            let mut kept_items = Vec::with_capacity(self.items.len() - dropped_indices.len());
            let mut kept_fetch_keys = Vec::with_capacity(self.items.len() - dropped_indices.len());
            for (idx, (item, fk)) in self
                .items
                .drain(..)
                .zip(self.fetch_keys_by_item.drain(..))
                .enumerate()
            {
                if !dropped_indices.contains(&idx) {
                    kept_items.push(item);
                    kept_fetch_keys.push(fk);
                }
            }
            self.items = kept_items;
            self.fetch_keys_by_item = kept_fetch_keys;
        }

        // Step 3: ALWAYS remap `item.key`, `required_by`, and `resolved_dependencies`
        // from raw `fetch_key` to redacted persisted keys — NEVER early-return.
        for (idx, item) in self.items.iter_mut().enumerate() {
            let fetch_key = &self.fetch_keys_by_item[idx];
            if let Some(new_key) = rename_by_fetch_key.get(fetch_key) {
                item.key = new_key.clone();
            }
            item.required_by = item
                .required_by
                .iter()
                .map(|parent_fetch_key| {
                    rename_by_fetch_key
                        .get(parent_fetch_key)
                        .cloned()
                        .unwrap_or_else(|| {
                            let redacted = lpm_http::redact_urls_in_text(parent_fetch_key);
                            super::trust::scrub_secrets(&redacted, &secrets)
                        })
                })
                .filter(|parent| parent != &item.key)
                .collect();
            item.resolved_dependencies = item
                .resolved_dependencies
                .iter()
                .map(|dep_fetch_key| {
                    rename_by_fetch_key
                        .get(dep_fetch_key)
                        .cloned()
                        .unwrap_or_else(|| {
                            let redacted = lpm_http::redact_urls_in_text(dep_fetch_key);
                            super::trust::scrub_secrets(&redacted, &secrets)
                        })
                })
                .filter(|dep| dep != &item.key)
                .collect();
        }
        Ok(())
    }

    fn record_fetched_budget(
        &mut self,
        item: &RegistryItem,
        raw_bytes: usize,
    ) -> Result<(), LpmError> {
        record_fetched_budget_counters(
            &mut self.total_files,
            &mut self.total_bytes,
            &mut self.total_raw_bytes,
            item,
            raw_bytes,
        )
    }

    async fn prefetch_batch(&mut self, plans: &[RequestPlan]) -> Result<(), LpmError> {
        let mut unique_plans = Vec::new();
        let mut seen = BTreeSet::new();
        for plan in plans {
            if !self.resolved_indices.contains_key(&plan.fetch_key)
                && !self.prefetched.contains_key(&plan.fetch_key)
                && !self.visiting.contains(&plan.fetch_key)
                && seen.insert(plan.fetch_key.clone())
            {
                unique_plans.push(plan.clone());
            }
        }
        if unique_plans.is_empty() {
            return Ok(());
        }
        // Account for already-prefetched siblings across outer DFS frames so
        // nested fan-outs can never exceed `MAX_RESOLVED_ITEMS`.
        if self.items.len() + self.visiting.len() + self.prefetched.len() + unique_plans.len()
            > MAX_RESOLVED_ITEMS
        {
            return Err(LpmError::SourcePackage(format!(
                "shadcn registry resolution exceeded maximum item limit ({MAX_RESOLVED_ITEMS})"
            )));
        }

        let http = &self.http;
        let secrets = self.trust.resolved_secrets_for_scrubbing();
        let mut fetched_stream = stream::iter(unique_plans.into_iter().map(|plan| {
            let secrets = secrets.clone();
            async move {
                let res = fetch_registry_item(
                    http,
                    &plan.url,
                    &plan.display_url,
                    &plan.headers,
                    plan.loopback_origin.as_ref(),
                    plan.allow_any_loopback_http,
                    &secrets,
                )
                .await;
                (plan.fetch_key, res)
            }
        }))
        .buffer_unordered(MAX_CONCURRENT_ITEM_FETCHES);

        while let Some((fetch_key, result)) = fetched_stream.next().await {
            let (item, item_digest, final_display_url, final_origin, raw_bytes) = result?;
            // Enforce total file, file-byte, and raw response byte limits
            // immediately as responses arrive so dropping the stream aborts
            // remaining in-flight fetches.
            record_fetched_budget_counters(
                &mut self.total_files,
                &mut self.total_bytes,
                &mut self.total_raw_bytes,
                &item,
                raw_bytes,
            )?;
            self.prefetched.insert(
                fetch_key,
                PrefetchedItem {
                    item,
                    item_digest,
                    final_display_url,
                    final_origin,
                },
            );
        }
        Ok(())
    }

    async fn plan_top_level(&mut self, target: &ShadcnTarget) -> Result<RequestPlan, LpmError> {
        match target {
            ShadcnTarget::Url { raw_url, .. } => {
                let url = validate_top_level_url(raw_url)?;
                let mut requested_fragments = BTreeSet::new();
                if let Some(frag) = super::fetch::decoded_non_empty_fragment(&url) {
                    requested_fragments.insert(frag.into_owned());
                }
                let redacted = redact_url_for_storage(&url);
                let origin = UrlOrigin::from_url(&url).filter(UrlOrigin::is_loopback_http);
                Ok(RequestPlan {
                    fetch_key: url_fetch_key_without_fragment(&url),
                    requested_fragments,
                    base_key: redacted.clone(),
                    display_url: redacted,
                    url,
                    headers: BTreeMap::new(),
                    allow_any_loopback_http: true,
                    loopback_origin: origin,
                })
            }
            ShadcnTarget::Official { item } => self.plan_official(item),
            ShadcnTarget::Namespaced {
                namespace,
                item,
                allow_public_index,
            } => {
                self.plan_namespaced(namespace, item, *allow_public_index, None, true)
                    .await
            }
        }
    }

    fn plan_official(&mut self, item: &str) -> Result<RequestPlan, LpmError> {
        // Built-in `@shadcn` resolution never honors a repo's `components.json`
        // override for `@shadcn`, preventing a checked-in config from hijacking
        // official `shadcn:<item>` or bare `registryDependencies`.
        let style = self
            .official_style_override
            .or_else(|| self.components_json.and_then(|cfg| cfg.style.as_deref()));
        let url = official_item_url(style, item)?;
        let display_url = redact_url_for_storage(&url);
        let origin = UrlOrigin::from_url(&url).filter(UrlOrigin::is_loopback_http);
        let key = format!("@shadcn/{item}");
        Ok(RequestPlan {
            fetch_key: key.clone(),
            requested_fragments: BTreeSet::new(),
            base_key: key,
            display_url,
            url,
            headers: BTreeMap::new(),
            allow_any_loopback_http: origin.is_some(),
            loopback_origin: origin,
        })
    }

    async fn plan_namespaced(
        &mut self,
        namespace: &str,
        item: &str,
        allow_public_index: bool,
        parent_loopback_origin: Option<&UrlOrigin>,
        allow_top_level_loopback: bool,
    ) -> Result<RequestPlan, LpmError> {
        validate_namespace(namespace)?;
        validate_item_segment(item, "item name")?;

        if namespace == "@shadcn" {
            if self
                .components_json
                .is_some_and(|cfg| cfg.registries.contains_key("@shadcn"))
            {
                return Err(LpmError::SourcePackage(
                    "components.json cannot override the built-in '@shadcn' registry namespace"
                        .to_string(),
                ));
            }
            return self.plan_official(item);
        }

        if let Some(entry) = self
            .components_json
            .and_then(|cfg| cfg.registries.get(namespace))
        {
            return self.plan_from_components_entry(
                namespace,
                item,
                entry,
                parent_loopback_origin,
                allow_top_level_loopback,
            );
        }

        if !allow_public_index {
            return Err(LpmError::SourcePackage(format!(
                "shadcn registry namespace '{}' is not declared in components.json; add it under \"registries\" in components.json or pass `--shadcn` to look it up in the public registry directory",
                lpm_common::sanitize_terminal_inline(namespace)
            )));
        }

        if self.public_directory.is_none() {
            let index_url = registries_index_url()?;
            let index_loopback =
                UrlOrigin::from_url(&index_url).filter(UrlOrigin::is_loopback_http);
            let dir = fetch_registries_directory(&self.http, &index_url).await?;
            self.public_directory = Some((dir, index_loopback));
        }
        let (dir, index_loopback) = self.public_directory.as_ref().expect("populated above");
        let template = dir.lookup(namespace).ok_or_else(|| {
            LpmError::SourcePackage(format!(
                "shadcn registry namespace '{}' was not found in the public registry directory",
                lpm_common::sanitize_terminal_inline(namespace)
            ))
        })?;
        let style = self.components_json.and_then(|cfg| cfg.style.as_deref());
        // Public `registries.json` entries may ONLY use loopback HTTP when
        // served from that exact same loopback test index origin.
        let url = expand_registry_url_template(
            template,
            item,
            style,
            &BTreeMap::new(),
            index_loopback.as_ref(),
            false,
        )?;
        let display_url = redact_url_for_storage(&url);
        let origin = UrlOrigin::from_url(&url).filter(UrlOrigin::is_loopback_http);
        let key = format!("{namespace}/{item}");
        Ok(RequestPlan {
            fetch_key: key.clone(),
            requested_fragments: BTreeSet::new(),
            base_key: key,
            display_url,
            url,
            headers: BTreeMap::new(),
            allow_any_loopback_http: false,
            loopback_origin: origin,
        })
    }

    fn plan_from_components_entry(
        &mut self,
        namespace: &str,
        item: &str,
        entry: &ComponentsRegistryEntry,
        parent_loopback_origin: Option<&UrlOrigin>,
        allow_top_level_loopback: bool,
    ) -> Result<RequestPlan, LpmError> {
        let (raw_template, raw_params, raw_headers) = match entry {
            ComponentsRegistryEntry::Url(url) => (url.as_str(), None, None),
            ComponentsRegistryEntry::Config(cfg) => {
                (cfg.url.as_str(), Some(&cfg.params), Some(&cfg.headers))
            }
        };

        // 1. Validate custom header names BEFORE checking or prompting env trust.
        if let Some(raw_headers) = raw_headers {
            for k in raw_headers.keys() {
                validate_registry_header_name(k)?;
            }
        }

        // 2. Reject `${...}` in scheme/userinfo/host/port so secrets cannot alter origin.
        if let Some((_, after_scheme)) = raw_template.split_once("://") {
            let authority = after_scheme
                .split(['/', '?', '#'])
                .next()
                .unwrap_or(after_scheme);
            if authority.contains("${") {
                return Err(LpmError::SourcePackage(format!(
                    "registry '{}' URL template cannot use environment variables in the host or port",
                    lpm_common::sanitize_terminal_inline(namespace)
                )));
            }
        }

        // 3. Validate URL template syntax, scheme, and SSRF rules BEFORE checking/prompting trust.
        let style = self.components_json.and_then(|cfg| cfg.style.as_deref());
        let precheck_template = scrub_env_placeholders_for_precheck(raw_template);
        let precheck_url = expand_registry_url_template(
            &precheck_template,
            item,
            style,
            &BTreeMap::new(),
            parent_loopback_origin,
            allow_top_level_loopback,
        )?;
        let origin = UrlOrigin::from_url(&precheck_url).ok_or_else(|| {
            LpmError::SourcePackage(format!(
                "registry '{}' URL template in components.json has an invalid origin",
                lpm_common::sanitize_terminal_inline(namespace)
            ))
        })?;

        // Build a permanently secret-free display URL from the un-interpolated
        // template (with query/fragment/userinfo stripped) so `${ENV_VAR}` in
        // a URL path segment never leaks into logs, errors, JSON, or state.
        let display_url = build_secret_free_display_url(raw_template, item, style);

        // 4. Expand `{style}` / `{name}` BEFORE `${ENV_VAR}` interpolation so
        // secret values containing `{name}` or `{style}` are never mangled, and
        // scrub any URL parse error defensively.
        let encoded_name = urlencoding::encode(item);
        let effective_style = style
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(super::fetch::DEFAULT_OFFICIAL_STYLE);
        validate_item_segment(effective_style, "components.json style")?;
        let encoded_style = urlencoding::encode(effective_style);
        let with_style = raw_template.replace("{style}", &encoded_style);
        let template_with_item = if with_style.contains("{name}") {
            with_style.replace("{name}", &encoded_name)
        } else if let Some((before_query, query)) = with_style.split_once('?') {
            format!(
                "{}/{encoded_name}.json?{query}",
                before_query.trim_end_matches('/')
            )
        } else {
            format!("{}/{encoded_name}.json", with_style.trim_end_matches('/'))
        };

        let interpolated_url_raw =
            if let Some((path_part, query_part)) = template_with_item.split_once('?') {
                let interpolated_path = interpolate_url_path_preserving_structure(
                    self.trust, namespace, &origin, path_part,
                )?;
                let interpolated_query =
                    self.trust
                        .interpolate(namespace, &origin, "registry URL query", query_part)?;
                format!("{interpolated_path}?{interpolated_query}")
            } else {
                interpolate_url_path_preserving_structure(
                    self.trust,
                    namespace,
                    &origin,
                    &template_with_item,
                )?
            };

        let mut params = BTreeMap::new();
        if let Some(raw_params) = raw_params {
            for (k, v) in raw_params {
                let resolved = self.trust.interpolate(
                    namespace,
                    &origin,
                    &format!("query parameter '{k}'"),
                    v,
                )?;
                params.insert(k.clone(), resolved);
            }
        }

        let mut headers = BTreeMap::new();
        if let Some(raw_headers) = raw_headers {
            for (k, v) in raw_headers {
                let resolved =
                    self.trust
                        .interpolate(namespace, &origin, &format!("'{k}' header"), v)?;
                headers.insert(k.clone(), resolved);
            }
        }

        let mut url = Url::parse(&interpolated_url_raw).map_err(|_| {
            LpmError::SourcePackage(format!(
                "registry '{}' URL interpolation produced an invalid URL for '{display_url}'",
                lpm_common::sanitize_terminal_inline(namespace)
            ))
        })?;
        validate_url_syntax(&url, parent_loopback_origin, allow_top_level_loopback).map_err(
            |err| super::trust::scrub_lpm_error(err, &self.trust.resolved_secrets_for_scrubbing()),
        )?;
        if !params.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in &params {
                pairs.append_pair(k, v);
            }
        }
        // Verify interpolation did not alter scheme, host, or port.
        if UrlOrigin::from_url(&url).as_ref() != Some(&origin) {
            return Err(LpmError::SourcePackage(format!(
                "registry '{}' URL interpolation changed the target origin, which is not permitted",
                lpm_common::sanitize_terminal_inline(namespace)
            )));
        }

        let loopback_origin = origin.is_loopback_http().then_some(origin);
        let key = format!("{namespace}/{item}");
        Ok(RequestPlan {
            fetch_key: key.clone(),
            requested_fragments: BTreeSet::new(),
            base_key: key,
            display_url,
            url,
            headers,
            allow_any_loopback_http: loopback_origin.is_some() && allow_top_level_loopback,
            loopback_origin,
        })
    }

    async fn plan_dependency(
        &mut self,
        raw_dep: &str,
        parent_loopback_origin: Option<&UrlOrigin>,
        allow_public_index: bool,
    ) -> Result<RequestPlan, LpmError> {
        let trimmed = raw_dep.trim();
        if trimmed.is_empty() {
            return Err(LpmError::SourcePackage(
                "shadcn registryDependencies contains an empty entry".to_string(),
            ));
        }
        let secret_entries = self.trust.resolved_secret_entries_for_scrubbing();
        let secrets = self.trust.resolved_secrets_for_scrubbing();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("https://") || lower.starts_with("http://") {
            let parsed = Url::parse(trimmed).map_err(|_| {
                let redacted = lpm_http::redact_urls_in_text(trimmed);
                let scrubbed = super::trust::scrub_secrets(&redacted, &secrets);
                LpmError::SourcePackage(format!(
                    "invalid URL in shadcn registryDependencies: '{}'",
                    lpm_common::sanitize_terminal_inline(&scrubbed)
                ))
            })?;
            let dep_fetch_key = url_fetch_key_without_fragment(&parsed);
            let decoded_frag =
                super::fetch::decoded_non_empty_fragment(&parsed).map(std::borrow::Cow::into_owned);
            let directly_requested_exact =
                self.direct_requested_fetch_keys.contains(&dep_fetch_key)
                    && decoded_frag.as_ref().is_none_or(|frag| {
                        self.direct_requested_fragments
                            .get(&dep_fetch_key)
                            .is_some_and(|frags| frags.contains(frag))
                    });
            // Check echoed secrets (including case-insensitive lowercased hostnames
            // after WHATWG `Url::parse`) BEFORE `validate_url_syntax` so disallowed
            // schemes/hosts cannot leak lowercased secrets in validation errors.
            if !secret_entries.is_empty()
                && !directly_requested_exact
                && let Some(var_name) =
                    super::trust::find_echoed_secret_var(trimmed, &secret_entries)
                        .or_else(|| {
                            super::trust::find_echoed_secret_var(parsed.as_str(), &secret_entries)
                        })
                        .or_else(|| {
                            super::fetch::find_echoed_host_secret_var(&parsed, &secret_entries)
                        })
            {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn transitive registryDependency URL echoed resolved environment variable '${{{var_name}}}' and was rejected"
                )));
            }
            // Transitive HTTP dependencies are rejected unless they match the
            // exact same loopback dev origin as the parent.
            validate_url_syntax(&parsed, parent_loopback_origin, false)
                .map_err(|err| super::fetch::scrub_lpm_error_for_url(err, &parsed, &secrets))?;
            let mut requested_fragments = BTreeSet::new();
            if let Some(frag) = decoded_frag {
                requested_fragments.insert(frag);
            }
            let redacted = super::fetch::scrub_url_for_display(&parsed, &secrets);
            return Ok(RequestPlan {
                fetch_key: dep_fetch_key,
                requested_fragments,
                base_key: redacted.clone(),
                display_url: redacted,
                url: parsed.clone(),
                headers: BTreeMap::new(),
                allow_any_loopback_http: false,
                // Only preserve loopback-HTTP inheritance across contiguous
                // loopback hops; an `https://` dependency must never re-enter
                // the caller's local loopback dev server.
                loopback_origin: UrlOrigin::from_url(&parsed).filter(UrlOrigin::is_loopback_http),
            });
        }

        if let Some((namespace, item)) = split_namespaced_dep(trimmed) {
            let candidate_key = format!("{namespace}/{item}");
            if !secret_entries.is_empty()
                && !self.direct_requested_fetch_keys.contains(&candidate_key)
                && let Some(var_name) =
                    super::trust::find_echoed_secret_var(namespace, &secret_entries)
                        .or_else(|| super::trust::find_echoed_secret_var(item, &secret_entries))
            {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn transitive registryDependency echoed resolved environment variable '${{{var_name}}}' and was rejected"
                )));
            }
            return self
                .plan_namespaced(
                    namespace,
                    item,
                    allow_public_index,
                    parent_loopback_origin,
                    false,
                )
                .await
                .map_err(|err| {
                    super::trust::scrub_lpm_error(err, &self.trust.resolved_secrets_for_scrubbing())
                });
        }

        let official_key = format!("@shadcn/{trimmed}");
        if !secret_entries.is_empty()
            && !self.direct_requested_fetch_keys.contains(&official_key)
            && let Some(var_name) = super::trust::find_echoed_secret_var(trimmed, &secret_entries)
        {
            return Err(LpmError::SourcePackage(format!(
                "shadcn transitive registryDependency echoed resolved environment variable '${{{var_name}}}' and was rejected"
            )));
        }
        validate_item_segment(trimmed, "registryDependency")
            .map_err(|err| super::trust::scrub_lpm_error(err, &secrets))?;
        self.plan_official(trimmed)
    }

    fn visit<'b>(
        &'b mut self,
        plan: RequestPlan,
        parent_fetch_key: Option<String>,
        direct: bool,
        depth: usize,
        allow_public_index: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), LpmError>> + 'b>> {
        Box::pin(async move {
            if depth > MAX_RECURSION_DEPTH {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn registryDependencies exceeded maximum recursion depth ({MAX_RECURSION_DEPTH}) at '{}'",
                    lpm_common::sanitize_terminal_inline(&plan.base_key)
                )));
            }

            if let Some(cycle_start) = self.visiting.iter().position(|k| k == &plan.fetch_key) {
                let secrets = self.trust.resolved_secrets_for_scrubbing();
                let mut chain: Vec<String> = self.visiting[cycle_start..]
                    .iter()
                    .map(|k| {
                        let redacted = lpm_http::redact_urls_in_text(k);
                        super::trust::scrub_secrets(&redacted, &secrets)
                    })
                    .collect();
                chain.push(super::trust::scrub_secrets(&plan.base_key, &secrets));
                return Err(LpmError::SourcePackage(format!(
                    "circular shadcn registry dependency detected: {}",
                    lpm_common::sanitize_terminal_inline(&chain.join(" -> "))
                )));
            }

            if let Some(&existing_idx) = self.resolved_indices.get(&plan.fetch_key) {
                let existing = &mut self.items[existing_idx];
                if direct {
                    if let Err(err) = existing.item.validate_init_policy(true) {
                        let secrets = self.trust.resolved_secrets_for_scrubbing();
                        return Err(LpmError::SourcePackage(super::trust::scrub_secrets(
                            &err.to_string(),
                            &secrets,
                        )));
                    }
                    existing.direct = true;
                }
                if let Some(parent) = parent_fetch_key {
                    existing.required_by.insert(parent);
                }
                self.requested_fragments_by_item[existing_idx].extend(plan.requested_fragments);
                return Ok(());
            }

            if self.items.len() + self.visiting.len() + self.prefetched.len() >= MAX_RESOLVED_ITEMS
                && !self.prefetched.contains_key(&plan.fetch_key)
            {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn registry resolution exceeded maximum item limit ({MAX_RESOLVED_ITEMS})"
                )));
            }

            let fetched = if let Some(prefetched) = self.prefetched.remove(&plan.fetch_key) {
                prefetched
            } else {
                let scrub_secrets = self.trust.resolved_secrets_for_scrubbing();
                let (item, item_digest, final_display_url, final_origin, raw_bytes) =
                    fetch_registry_item(
                        &self.http,
                        &plan.url,
                        &plan.display_url,
                        &plan.headers,
                        plan.loopback_origin.as_ref(),
                        plan.allow_any_loopback_http,
                        &scrub_secrets,
                    )
                    .await?;
                self.record_fetched_budget(&item, raw_bytes)?;
                PrefetchedItem {
                    item,
                    item_digest,
                    final_display_url,
                    final_origin,
                }
            };

            if let Err(err) = fetched.item.validate_init_policy(direct) {
                let secrets = self.trust.resolved_secrets_for_scrubbing();
                return Err(LpmError::SourcePackage(super::trust::scrub_secrets(
                    &err.to_string(),
                    &secrets,
                )));
            }
            self.visiting.push(plan.fetch_key.clone());
            let deps = fetched.item.registry_dependencies.clone();
            if !deps.is_empty() && depth >= MAX_RECURSION_DEPTH {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn registryDependencies exceeded maximum recursion depth ({MAX_RECURSION_DEPTH}) at '{}'",
                    lpm_common::sanitize_terminal_inline(&plan.base_key)
                )));
            }
            // Only preserve loopback-HTTP inheritance if the FINAL URL after
            // redirects is still loopback HTTP; a loopback endpoint redirecting
            // to remote `https://` must never grant loopback access to the
            // remote item's `registryDependencies`.
            let child_loopback_origin = fetched
                .final_origin
                .filter(UrlOrigin::is_loopback_http)
                .and_then(|final_origin| {
                    plan.loopback_origin
                        .as_ref()
                        .filter(|orig| *orig == &final_origin)
                        .cloned()
                });
            let mut dep_plans: Vec<RequestPlan> =
                Vec::with_capacity(deps.len().min(MAX_RESOLVED_ITEMS));
            let mut seen_raw_deps: std::collections::HashSet<&str> =
                std::collections::HashSet::with_capacity(deps.len().min(MAX_RESOLVED_ITEMS));
            let mut seen_fetch_key_idx: HashMap<String, usize> =
                HashMap::with_capacity(deps.len().min(MAX_RESOLVED_ITEMS));
            let mut new_unseen_plans: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            for dep in &deps {
                let trimmed = dep.trim();
                if !trimmed.is_empty() && !seen_raw_deps.insert(trimmed) {
                    continue;
                }
                let dep_plan = self
                    .plan_dependency(dep, child_loopback_origin.as_ref(), allow_public_index)
                    .await?;
                if let Some(&existing_pos) = seen_fetch_key_idx.get(&dep_plan.fetch_key) {
                    dep_plans[existing_pos]
                        .requested_fragments
                        .extend(dep_plan.requested_fragments);
                    continue;
                }
                seen_fetch_key_idx.insert(dep_plan.fetch_key.clone(), dep_plans.len());
                if !self.resolved_indices.contains_key(&dep_plan.fetch_key)
                    && !self.prefetched.contains_key(&dep_plan.fetch_key)
                    && !self.visiting.contains(&dep_plan.fetch_key)
                {
                    new_unseen_plans.insert(dep_plan.fetch_key.clone());
                    if self.items.len()
                        + self.visiting.len()
                        + self.prefetched.len()
                        + new_unseen_plans.len()
                        > MAX_RESOLVED_ITEMS
                    {
                        return Err(LpmError::SourcePackage(format!(
                            "shadcn registry resolution exceeded maximum item limit ({MAX_RESOLVED_ITEMS})"
                        )));
                    }
                }
                dep_plans.push(dep_plan);
            }
            // Fetch uncached sibling dependencies concurrently while recursing
            // in deterministic declared order.
            self.prefetch_batch(&dep_plans).await?;
            let mut resolved_dependencies = BTreeSet::new();
            for dep_plan in dep_plans {
                resolved_dependencies.insert(dep_plan.fetch_key.clone());
                self.visit(
                    dep_plan,
                    Some(plan.fetch_key.clone()),
                    false,
                    depth + 1,
                    allow_public_index,
                )
                .await?;
            }
            self.visiting.pop();

            let mut required_by = BTreeSet::new();
            if let Some(parent) = parent_fetch_key {
                required_by.insert(parent);
            }

            let idx = self.items.len();
            self.resolved_indices.insert(plan.fetch_key.clone(), idx);
            self.fetch_keys_by_item.push(plan.fetch_key);
            self.requested_fragments_by_item
                .push(plan.requested_fragments);
            self.items.push(ResolvedShadcnItem {
                key: plan.base_key,
                redacted_url: fetched.final_display_url,
                item_digest: fetched.item_digest,
                item: fetched.item,
                direct,
                required_by,
                resolved_dependencies,
            });
            Ok(())
        })
    }
}

fn record_fetched_budget_counters(
    total_files: &mut usize,
    total_bytes: &mut usize,
    total_raw_bytes: &mut usize,
    item: &RegistryItem,
    raw_bytes: usize,
) -> Result<(), LpmError> {
    let item_bytes: usize = item
        .files
        .iter()
        .filter_map(|f| f.content.as_ref().map(String::len))
        .sum();
    *total_files = total_files.saturating_add(item.files.len());
    *total_bytes = total_bytes.saturating_add(item_bytes);
    *total_raw_bytes = total_raw_bytes.saturating_add(raw_bytes);
    if *total_files > MAX_TOTAL_DELIVERED_FILES {
        return Err(LpmError::SourcePackage(format!(
            "shadcn registry resolution exceeded maximum file limit ({MAX_TOTAL_DELIVERED_FILES})"
        )));
    }
    if *total_bytes > MAX_TOTAL_DELIVERED_BYTES {
        return Err(LpmError::SourcePackage(format!(
            "shadcn registry resolution exceeded maximum total file size ({MAX_TOTAL_DELIVERED_BYTES} bytes)"
        )));
    }
    if *total_raw_bytes > MAX_TOTAL_RAW_RESPONSE_BYTES {
        return Err(LpmError::SourcePackage(format!(
            "shadcn registry resolution exceeded maximum total response size ({MAX_TOTAL_RAW_RESPONSE_BYTES} bytes)"
        )));
    }
    Ok(())
}

/// Interpolates `${ENV_VAR}` placeholders inside the path portion of a
/// registry URL template while percent-encoding URL-structural characters
/// (`?`, `#`, `\`, ASCII controls) inside substituted values so WHATWG URL
/// parsing cannot split or mutate a secret across path/query/fragment boundaries.
fn interpolate_url_path_preserving_structure(
    trust: &mut RegistryEnvTrust,
    namespace: &str,
    origin: &UrlOrigin,
    path_template: &str,
) -> Result<String, LpmError> {
    use super::trust::{TemplateSegment, parse_env_template};
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let segments = parse_env_template(path_template)?;
    let mut out = String::with_capacity(path_template.len());
    for seg in segments {
        match seg {
            TemplateSegment::Literal(lit) => out.push_str(lit),
            TemplateSegment::EnvVar(var) => {
                let raw_val =
                    trust.interpolate(namespace, origin, "registry URL", &format!("${{{var}}}"))?;
                for byte in raw_val.as_bytes() {
                    // Percent-encode URL-structural characters, `%`, ASCII controls,
                    // and all non-ASCII UTF-8 bytes so UTF-8 secrets are sent cleanly
                    // without Latin-1 mojibake and remain exact under percent-decoded scrubbing.
                    if matches!(*byte, b'%' | b'?' | b'#' | b'\\') || *byte < 0x20 || *byte >= 0x7f
                    {
                        out.push('%');
                        out.push(HEX[(byte >> 4) as usize] as char);
                        out.push(HEX[(byte & 0x0f) as usize] as char);
                    } else {
                        out.push(*byte as char);
                    }
                }
            }
        }
    }
    Ok(out)
}

fn scrub_env_placeholders_for_precheck(template: &str) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find('}') {
            out.push_str("env_placeholder");
            rest = &after[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

fn build_secret_free_display_url(
    raw_template: &str,
    item_name: &str,
    style: Option<&str>,
) -> String {
    let encoded_name = urlencoding::encode(item_name);
    let effective_style = style
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(super::fetch::DEFAULT_OFFICIAL_STYLE);
    let encoded_style = urlencoding::encode(effective_style);
    // Check whether `{name}` appears anywhere in the full template (including
    // query params like `/api?name={name}`) BEFORE stripping `?`/`#`, so we do
    // not fabricate `/{name}.json` onto query-dispatched endpoints.
    let template_uses_name = raw_template.contains("{name}");
    let without_query = raw_template
        .split(['?', '#'])
        .next()
        .unwrap_or(raw_template);
    let with_style = without_query.replace("{style}", &encoded_style);
    let rendered = if with_style.contains("{name}") {
        with_style.replace("{name}", &encoded_name)
    } else if template_uses_name {
        with_style
    } else {
        format!("{}/{encoded_name}.json", with_style.trim_end_matches('/'))
    };
    // Parse with placeholders temporarily masked to strip any userinfo cleanly.
    let masked = scrub_env_placeholders_for_precheck(&rendered);
    if masked == rendered
        && let Ok(url) = Url::parse(&rendered)
    {
        return redact_url_for_storage(&url);
    }
    lpm_http::redact_urls_in_text(&rendered).into_owned()
}

pub fn validate_namespace(namespace: &str) -> Result<(), LpmError> {
    let Some(rest) = namespace.strip_prefix('@') else {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message: format!(
                "invalid shadcn registry namespace '{}'; must start with '@'",
                lpm_common::sanitize_terminal_inline(namespace)
            ),
        });
    };
    if rest.eq_ignore_ascii_case("lpm.dev") {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message:
                "'@lpm.dev' is reserved for LPM Registry packages and cannot be used as a shadcn registry namespace"
                    .to_string(),
        });
    }
    if rest.is_empty()
        || !rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        || rest.contains("..")
    {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message: format!(
                "invalid shadcn registry namespace '{}'",
                lpm_common::sanitize_terminal_inline(namespace)
            ),
        });
    }
    Ok(())
}

pub fn split_namespaced_dep(raw: &str) -> Option<(&str, &str)> {
    if !raw.starts_with('@') {
        return None;
    }
    let (ns, item) = raw.split_once('/')?;
    if ns.len() <= 1 || item.is_empty() || item.contains('/') {
        return None;
    }
    Some((ns, item))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::add::shadcn::trust::configured_lpm_origins;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn resolves_diamond_dependencies_in_topological_order_with_required_by() {
        let server = MockServer::start().await;
        let mount = |p: &str, body: serde_json::Value| {
            Mock::given(method("GET"))
                .and(path(p.to_string()))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
        };

        mount(
            "/r/button.json",
            serde_json::json!({
                "name": "button",
                "type": "registry:ui",
                "files": [{"path": "ui/button.tsx", "type": "registry:ui", "content": "export const Button = () => null;\n"}]
            }),
        )
        .mount(&server)
        .await;
        mount(
            "/r/dock.json",
            serde_json::json!({
                "name": "dock",
                "type": "registry:ui",
                "registryDependencies": [format!("{}/r/button.json", server.uri())],
                "files": [{"path": "ui/dock.tsx", "type": "registry:ui", "content": "export const Dock = () => null;\n"}]
            }),
        )
        .mount(&server)
        .await;
        mount(
            "/r/navbar.json",
            serde_json::json!({
                "name": "navbar",
                "type": "registry:component",
                "registryDependencies": [format!("{}/r/button.json", server.uri())],
                "files": [{"path": "components/navbar.tsx", "type": "registry:component", "content": "export const Navbar = () => null;\n"}]
            }),
        )
        .mount(&server)
        .await;

        let lpm_home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_HOME",
            lpm_home.path().as_os_str().to_os_string(),
        )]);
        let dir = tempfile::tempdir().unwrap();
        let mut trust = RegistryEnvTrust::load(
            dir.path(),
            &[],
            configured_lpm_origins("https://lpm.dev"),
            true,
            false,
            false,
            false,
        )
        .unwrap();

        let dock_url = format!("{}/r/dock.json", server.uri());
        let navbar_url = format!("{}/r/navbar.json", server.uri());
        let button_url = format!("{}/r/button.json", server.uri());

        let graph = resolve_shadcn_graph(
            &[
                ShadcnTarget::Url {
                    raw_url: dock_url.clone(),
                    redacted_url: dock_url.clone(),
                },
                ShadcnTarget::Url {
                    raw_url: navbar_url.clone(),
                    redacted_url: navbar_url.clone(),
                },
            ],
            None,
            &mut trust,
        )
        .await
        .unwrap();

        assert_eq!(graph.items.len(), 3);
        assert_eq!(graph.items[0].key, button_url);
        assert!(!graph.items[0].direct);
        assert!(graph.items[0].required_by.contains(&dock_url));
        assert!(graph.items[0].required_by.contains(&navbar_url));
        assert_eq!(graph.items[1].key, dock_url);
        assert!(graph.items[1].direct);
        assert_eq!(graph.items[2].key, navbar_url);
        assert!(graph.items[2].direct);
    }

    #[tokio::test]
    async fn distinct_query_param_urls_do_not_collapse_or_trigger_false_cycles() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api"))
            .and(query_param("name", "card"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "card",
                "type": "registry:ui",
                "registryDependencies": [format!("{}/api?name=button", server.uri())],
                "files": [{"path": "ui/card.tsx", "type": "registry:ui", "content": "export const Card = () => null;\n"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api"))
            .and(query_param("name", "button"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "button",
                "type": "registry:ui",
                "files": [{"path": "ui/button.tsx", "type": "registry:ui", "content": "export const Button = () => null;\n"}]
            })))
            .mount(&server)
            .await;

        let lpm_home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_HOME",
            lpm_home.path().as_os_str().to_os_string(),
        )]);
        let dir = tempfile::tempdir().unwrap();
        let mut trust = RegistryEnvTrust::load(
            dir.path(),
            &[],
            configured_lpm_origins("https://lpm.dev"),
            true,
            false,
            false,
            false,
        )
        .unwrap();

        let card_url = format!("{}/api?name=card", server.uri());
        let base_url = format!("{}/api", server.uri());
        let graph = resolve_shadcn_graph(
            &[ShadcnTarget::Url {
                raw_url: card_url,
                redacted_url: base_url.clone(),
            }],
            None,
            &mut trust,
        )
        .await
        .unwrap();

        assert_eq!(graph.items.len(), 2);
        assert_eq!(graph.items[0].key, format!("{base_url}#button"));
        assert_eq!(graph.items[1].key, format!("{base_url}#card"));
        assert!(
            graph.items[0]
                .required_by
                .contains(&format!("{base_url}#card"))
        );
    }

    #[tokio::test]
    async fn path_interpolated_env_secret_never_leaks_into_redacted_url_or_errors() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/r/secret-path-token/button.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "button",
                "type": "registry:ui",
                "files": []
            })))
            .mount(&server)
            .await;

        let lpm_home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", lpm_home.path().as_os_str().to_os_string()),
            (
                "TEST_PATH_SECRET",
                std::ffi::OsString::from("secret-path-token"),
            ),
        ]);
        let components: ComponentsJson = serde_json::from_value(serde_json::json!({
            "registries": {
                "@acme": format!("{}/r/${{TEST_PATH_SECRET}}/{{name}}.json", server.uri())
            }
        }))
        .unwrap();
        let port = server.address().port();
        let grants = vec![
            crate::commands::add::shadcn::trust::AllowRegistryEnv::parse(&format!(
                "127.0.0.1:{port}:TEST_PATH_SECRET"
            ))
            .unwrap(),
        ];
        let dir = tempfile::tempdir().unwrap();
        let mut trust = RegistryEnvTrust::load(
            dir.path(),
            &grants,
            configured_lpm_origins("https://lpm.dev"),
            true,
            false,
            false,
            false,
        )
        .unwrap();

        let graph = resolve_shadcn_graph(
            &[ShadcnTarget::Namespaced {
                namespace: "@acme".to_string(),
                item: "button".to_string(),
                allow_public_index: false,
            }],
            Some(&components),
            &mut trust,
        )
        .await
        .unwrap();
        assert_eq!(graph.items.len(), 1);
        assert!(
            !graph.items[0].redacted_url.contains("secret-path-token"),
            "path secret leaked into redacted_url: {}",
            graph.items[0].redacted_url
        );

        // 404 error must also never contain the interpolated secret.
        let err = resolve_shadcn_graph(
            &[ShadcnTarget::Namespaced {
                namespace: "@acme".to_string(),
                item: "missing".to_string(),
                allow_public_index: false,
            }],
            Some(&components),
            &mut trust,
        )
        .await
        .unwrap_err();
        assert!(
            !err.to_string().contains("secret-path-token"),
            "path secret leaked into error: {err}"
        );
    }

    #[tokio::test]
    async fn rejects_circular_registry_dependencies() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/r/a.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "a",
                "type": "registry:ui",
                "registryDependencies": [format!("{}/r/b.json", server.uri())],
                "files": []
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/r/b.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "b",
                "type": "registry:ui",
                "registryDependencies": [format!("{}/r/a.json", server.uri())],
                "files": []
            })))
            .mount(&server)
            .await;

        let lpm_home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_HOME",
            lpm_home.path().as_os_str().to_os_string(),
        )]);
        let dir = tempfile::tempdir().unwrap();
        let mut trust = RegistryEnvTrust::load(
            dir.path(),
            &[],
            configured_lpm_origins("https://lpm.dev"),
            true,
            false,
            false,
            false,
        )
        .unwrap();

        let a_url = format!("{}/r/a.json", server.uri());
        let err = resolve_shadcn_graph(
            &[ShadcnTarget::Url {
                raw_url: a_url.clone(),
                redacted_url: a_url,
            }],
            None,
            &mut trust,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("circular"), "{err}");
    }

    #[tokio::test]
    async fn cross_origin_registry_dependency_does_not_receive_parent_auth_headers() {
        use wiremock::matchers::header;

        let parent_server = MockServer::start().await;
        let child_server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/r/parent.json"))
            .and(header("authorization", "Bearer parent-secret"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "parent",
                "type": "registry:ui",
                "registryDependencies": ["@other/child"],
                "files": []
            })))
            .mount(&parent_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/r/child.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "child",
                "type": "registry:ui",
                "files": []
            })))
            .mount(&child_server)
            .await;

        let components: ComponentsJson = serde_json::from_value(serde_json::json!({
            "registries": {
                "@parent": {
                    "url": format!("{}/r/{{name}}.json", parent_server.uri()),
                    "headers": {
                        "Authorization": "Bearer ${TEST_PARENT_SHADCN_TOKEN}"
                    }
                },
                "@other": format!("{}/r/{{name}}.json", child_server.uri())
            }
        }))
        .unwrap();

        let lpm_home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", lpm_home.path().as_os_str().to_os_string()),
            (
                "TEST_PARENT_SHADCN_TOKEN",
                std::ffi::OsString::from("parent-secret"),
            ),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let parent_port = parent_server.address().port();
        let grants = vec![
            crate::commands::add::shadcn::trust::AllowRegistryEnv::parse(&format!(
                "127.0.0.1:{parent_port}:TEST_PARENT_SHADCN_TOKEN"
            ))
            .unwrap(),
        ];
        let mut trust = RegistryEnvTrust::load(
            dir.path(),
            &grants,
            configured_lpm_origins("https://lpm.dev"),
            true,
            false,
            false,
            false,
        )
        .unwrap();

        // Cross-port loopback transitive dependency from components.json is refused!
        let err = resolve_shadcn_graph(
            &[ShadcnTarget::Namespaced {
                namespace: "@parent".to_string(),
                item: "parent".to_string(),
                allow_public_index: false,
            }],
            Some(&components),
            &mut trust,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("insecure HTTP"), "{err}");

        let child_reqs = child_server.received_requests().await.unwrap();
        assert!(
            child_reqs.is_empty(),
            "cross-port loopback dependency must never be contacted"
        );
    }

    #[test]
    fn refuses_lpm_dev_as_shadcn_namespace() {
        assert!(validate_namespace("@lpm.dev").is_err());
        assert!(validate_namespace("@LPM.DEV").is_err());
    }
}
