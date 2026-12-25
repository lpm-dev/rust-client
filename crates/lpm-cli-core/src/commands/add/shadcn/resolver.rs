//! Recursive `registryDependencies` graph resolver for shadcn items.
//!
//! Enforces cycle detection, recursion depth cap (16), total item cap (100),
//! total delivered file/byte caps, cross-origin credential isolation, and
//! deterministic post-order topological ordering (dependencies before
//! dependents) with `requiredBy` tracking for shared items.

use super::fetch::{
    UrlOrigin, expand_registry_url_template, fetch_registries_directory, fetch_registry_item,
    official_item_url, redact_url_for_storage, registries_index_url, validate_item_segment,
    validate_top_level_url, validate_url_syntax,
};
use super::schema::{RegistriesDirectory, RegistryItem};
use super::trust::RegistryEnvTrust;
use crate::commands::add::slots::{ComponentsJson, ComponentsRegistryEntry};
use lpm_common::LpmError;
use reqwest::Url;
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const MAX_RECURSION_DEPTH: usize = 16;
pub const MAX_RESOLVED_ITEMS: usize = 100;
pub const MAX_TOTAL_DELIVERED_FILES: usize = 500;
pub const MAX_TOTAL_DELIVERED_BYTES: usize = 20 * 1024 * 1024;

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
    /// Canonical query-stripped URL from which the item was fetched.
    pub redacted_url: String,
    /// Deterministic `sha256-...` digest of the normalized item JSON.
    pub item_digest: String,
    pub item: RegistryItem,
    /// Whether this item was explicitly requested on the CLI (false if pulled in
    /// solely as a transitive `registryDependency`).
    pub direct: bool,
    /// Canonical keys of items that depend on this item via `registryDependencies`.
    pub required_by: BTreeSet<String>,
}

/// Resolved, deduplicated, topologically ordered shadcn delivery graph.
#[derive(Debug, Clone)]
pub struct ResolvedShadcnGraph {
    /// Dependencies appear before dependents.
    pub items: Vec<ResolvedShadcnItem>,
}

struct RequestPlan {
    key: String,
    url: Url,
    headers: BTreeMap<String, String>,
    allow_any_loopback_http: bool,
    loopback_origin: Option<UrlOrigin>,
}

struct GraphResolver<'a> {
    components_json: Option<&'a ComponentsJson>,
    trust: &'a mut RegistryEnvTrust,
    public_directory: Option<RegistriesDirectory>,
    visiting: Vec<String>,
    resolved_indices: HashMap<String, usize>,
    items: Vec<ResolvedShadcnItem>,
    total_files: usize,
    total_bytes: usize,
}

/// Resolves one or more top-level shadcn targets and all transitive
/// `registryDependencies` into a topologically ordered graph.
pub async fn resolve_shadcn_graph(
    targets: &[ShadcnTarget],
    components_json: Option<&ComponentsJson>,
    trust: &mut RegistryEnvTrust,
) -> Result<ResolvedShadcnGraph, LpmError> {
    let mut resolver = GraphResolver {
        components_json,
        trust,
        public_directory: None,
        visiting: Vec::new(),
        resolved_indices: HashMap::new(),
        items: Vec::new(),
        total_files: 0,
        total_bytes: 0,
    };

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
            .visit(plan, None, true, 0, allow_public_index)
            .await?;
    }

    Ok(ResolvedShadcnGraph {
        items: resolver.items,
    })
}

impl<'a> GraphResolver<'a> {
    async fn plan_top_level(&mut self, target: &ShadcnTarget) -> Result<RequestPlan, LpmError> {
        match target {
            ShadcnTarget::Url { raw_url, .. } => {
                let url = validate_top_level_url(raw_url)?;
                let redacted = redact_url_for_storage(&url);
                let origin = UrlOrigin::from_url(&url).filter(UrlOrigin::is_loopback_http);
                Ok(RequestPlan {
                    key: redacted,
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
                self.plan_namespaced(namespace, item, *allow_public_index)
                    .await
            }
        }
    }

    fn plan_official(&mut self, item: &str) -> Result<RequestPlan, LpmError> {
        if let Some(entry) = self
            .components_json
            .and_then(|cfg| cfg.registries.get("@shadcn"))
        {
            return self.plan_from_components_entry("@shadcn", item, entry);
        }
        let style = self.components_json.and_then(|cfg| cfg.style.as_deref());
        let url = official_item_url(style, item)?;
        let origin = UrlOrigin::from_url(&url).filter(UrlOrigin::is_loopback_http);
        Ok(RequestPlan {
            key: format!("@shadcn/{item}"),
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
    ) -> Result<RequestPlan, LpmError> {
        validate_namespace(namespace)?;
        validate_item_segment(item, "item name")?;

        if let Some(entry) = self
            .components_json
            .and_then(|cfg| cfg.registries.get(namespace))
        {
            return self.plan_from_components_entry(namespace, item, entry);
        }

        if namespace == "@shadcn" {
            return self.plan_official(item);
        }

        if !allow_public_index {
            return Err(LpmError::SourcePackage(format!(
                "shadcn registry namespace '{}' is not declared in components.json; add it under \"registries\" in components.json or pass `--shadcn` to look it up in the public registry directory",
                lpm_common::sanitize_terminal_inline(namespace)
            )));
        }

        if self.public_directory.is_none() {
            let index_url = registries_index_url()?;
            self.public_directory = Some(fetch_registries_directory(&index_url).await?);
        }
        let template = self
            .public_directory
            .as_ref()
            .and_then(|dir| dir.lookup(namespace))
            .ok_or_else(|| {
                LpmError::SourcePackage(format!(
                    "shadcn registry namespace '{}' was not found in the public registry directory",
                    lpm_common::sanitize_terminal_inline(namespace)
                ))
            })?;
        let url = expand_registry_url_template(template, item, &BTreeMap::new())?;
        let origin = UrlOrigin::from_url(&url).filter(UrlOrigin::is_loopback_http);
        Ok(RequestPlan {
            key: format!("{namespace}/{item}"),
            url,
            headers: BTreeMap::new(),
            allow_any_loopback_http: origin.is_some(),
            loopback_origin: origin,
        })
    }

    fn plan_from_components_entry(
        &mut self,
        namespace: &str,
        item: &str,
        entry: &ComponentsRegistryEntry,
    ) -> Result<RequestPlan, LpmError> {
        let (raw_template, raw_params, raw_headers) = match entry {
            ComponentsRegistryEntry::Url(url) => (url.as_str(), None, None),
            ComponentsRegistryEntry::Config(cfg) => {
                (cfg.url.as_str(), Some(&cfg.params), Some(&cfg.headers))
            }
        };

        // Determine destination host before resolving any `${ENV_VAR}` placeholders
        // so host-scoped trust checks cannot be bypassed by URL-interpolated secrets.
        let placeholder_free_url = raw_template.replace("{name}", "placeholder");
        let parsed_for_host = Url::parse(&placeholder_free_url).map_err(|_| {
            LpmError::SourcePackage(format!(
                "invalid URL template for registry '{}' in components.json",
                lpm_common::sanitize_terminal_inline(namespace)
            ))
        })?;
        let host = parsed_for_host
            .host_str()
            .ok_or_else(|| {
                LpmError::SourcePackage(format!(
                    "registry '{}' URL template in components.json is missing a host",
                    lpm_common::sanitize_terminal_inline(namespace)
                ))
            })?
            .to_string();

        let interpolated_template =
            self.trust
                .interpolate(namespace, &host, "registry URL", raw_template)?;

        let mut params = BTreeMap::new();
        if let Some(raw_params) = raw_params {
            for (k, v) in raw_params {
                let resolved = self.trust.interpolate(
                    namespace,
                    &host,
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
                        .interpolate(namespace, &host, &format!("'{k}' header"), v)?;
                headers.insert(k.clone(), resolved);
            }
        }

        let url = expand_registry_url_template(&interpolated_template, item, &params)?;
        // Verify interpolation did not redirect the request to a different host.
        let final_host = url.host_str().map(super::trust::normalize_host);
        if final_host.as_deref() != Some(super::trust::normalize_host(&host).as_str()) {
            return Err(LpmError::SourcePackage(format!(
                "registry '{}' URL interpolation changed the target host, which is not permitted",
                lpm_common::sanitize_terminal_inline(namespace)
            )));
        }

        let origin = UrlOrigin::from_url(&url).filter(UrlOrigin::is_loopback_http);
        Ok(RequestPlan {
            key: format!("{namespace}/{item}"),
            url,
            headers,
            allow_any_loopback_http: origin.is_some(),
            loopback_origin: origin,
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
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("https://") || lower.starts_with("http://") {
            let parsed = Url::parse(trimmed).map_err(|_| {
                LpmError::SourcePackage(format!(
                    "invalid URL in shadcn registryDependencies: '{}'",
                    lpm_common::sanitize_terminal_inline(&lpm_http::redact_urls_in_text(trimmed))
                ))
            })?;
            // Transitive HTTP dependencies are rejected unless they match the
            // exact same loopback dev origin as the top-level target.
            validate_url_syntax(&parsed, parent_loopback_origin, false)?;
            let redacted = redact_url_for_storage(&parsed);
            // Cross-origin (and direct URL) dependencies never inherit parent auth headers.
            return Ok(RequestPlan {
                key: redacted,
                url: parsed,
                headers: BTreeMap::new(),
                allow_any_loopback_http: false,
                loopback_origin: parent_loopback_origin.cloned(),
            });
        }

        if let Some((namespace, item)) = split_namespaced_dep(trimmed) {
            return self
                .plan_namespaced(namespace, item, allow_public_index)
                .await;
        }

        validate_item_segment(trimmed, "registryDependency")?;
        self.plan_official(trimmed)
    }

    fn visit<'b>(
        &'b mut self,
        plan: RequestPlan,
        parent_key: Option<String>,
        direct: bool,
        depth: usize,
        allow_public_index: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), LpmError>> + 'b>> {
        Box::pin(async move {
            if depth > MAX_RECURSION_DEPTH {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn registryDependencies exceeded maximum recursion depth ({MAX_RECURSION_DEPTH}) at '{}'",
                    lpm_common::sanitize_terminal_inline(&plan.key)
                )));
            }

            if let Some(cycle_start) = self.visiting.iter().position(|k| k == &plan.key) {
                let mut chain: Vec<&str> = self.visiting[cycle_start..]
                    .iter()
                    .map(String::as_str)
                    .collect();
                chain.push(&plan.key);
                return Err(LpmError::SourcePackage(format!(
                    "circular shadcn registry dependency detected: {}",
                    lpm_common::sanitize_terminal_inline(&chain.join(" -> "))
                )));
            }

            if let Some(&existing_idx) = self.resolved_indices.get(&plan.key) {
                let existing = &mut self.items[existing_idx];
                if direct {
                    existing.direct = true;
                }
                if let Some(parent) = parent_key {
                    existing.required_by.insert(parent);
                }
                return Ok(());
            }

            if self.items.len() + self.visiting.len() >= MAX_RESOLVED_ITEMS {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn registry resolution exceeded maximum item limit ({MAX_RESOLVED_ITEMS})"
                )));
            }

            let (item, item_digest, final_redacted_url) = fetch_registry_item(
                &plan.url,
                &plan.headers,
                plan.loopback_origin.as_ref(),
                plan.allow_any_loopback_http,
            )
            .await?;

            let item_bytes: usize = item
                .files
                .iter()
                .filter_map(|f| f.content.as_ref().map(String::len))
                .sum();
            self.total_files = self.total_files.saturating_add(item.files.len());
            self.total_bytes = self.total_bytes.saturating_add(item_bytes);
            if self.total_files > MAX_TOTAL_DELIVERED_FILES {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn registry resolution exceeded maximum file limit ({MAX_TOTAL_DELIVERED_FILES})"
                )));
            }
            if self.total_bytes > MAX_TOTAL_DELIVERED_BYTES {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn registry resolution exceeded maximum total file size ({MAX_TOTAL_DELIVERED_BYTES} bytes)"
                )));
            }

            self.visiting.push(plan.key.clone());
            let deps = item.registry_dependencies.clone();
            for dep in &deps {
                let dep_plan = self
                    .plan_dependency(dep, plan.loopback_origin.as_ref(), allow_public_index)
                    .await?;
                self.visit(
                    dep_plan,
                    Some(plan.key.clone()),
                    false,
                    depth + 1,
                    allow_public_index,
                )
                .await?;
            }
            self.visiting.pop();

            let mut required_by = BTreeSet::new();
            if let Some(parent) = parent_key {
                required_by.insert(parent);
            }

            let idx = self.items.len();
            self.resolved_indices.insert(plan.key.clone(), idx);
            self.items.push(ResolvedShadcnItem {
                key: plan.key,
                redacted_url: final_redacted_url,
                item_digest,
                item,
                direct,
                required_by,
            });
            Ok(())
        })
    }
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
    use crate::commands::add::shadcn::trust::configured_lpm_hosts;
    use wiremock::matchers::{method, path};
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

        let dir = tempfile::tempdir().unwrap();
        let mut trust = RegistryEnvTrust::load(
            dir.path(),
            &[],
            configured_lpm_hosts("https://lpm.dev"),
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

        let dir = tempfile::tempdir().unwrap();
        let mut trust = RegistryEnvTrust::load(
            dir.path(),
            &[],
            configured_lpm_hosts("https://lpm.dev"),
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

        let _env = crate::test_env::ScopedEnv::set([(
            "TEST_PARENT_SHADCN_TOKEN",
            std::ffi::OsString::from("parent-secret"),
        )]);
        let dir = tempfile::tempdir().unwrap();
        let grants = vec![
            crate::commands::add::shadcn::trust::AllowRegistryEnv::parse(
                "127.0.0.1:TEST_PARENT_SHADCN_TOKEN",
            )
            .unwrap(),
        ];
        let mut trust = RegistryEnvTrust::load(
            dir.path(),
            &grants,
            configured_lpm_hosts("https://lpm.dev"),
            true,
            false,
            false,
            false,
        )
        .unwrap();

        let graph = resolve_shadcn_graph(
            &[ShadcnTarget::Namespaced {
                namespace: "@parent".to_string(),
                item: "parent".to_string(),
                allow_public_index: false,
            }],
            Some(&components),
            &mut trust,
        )
        .await
        .unwrap();
        assert_eq!(graph.items.len(), 2);

        let child_reqs = child_server.received_requests().await.unwrap();
        assert_eq!(child_reqs.len(), 1);
        assert!(
            !child_reqs[0].headers.contains_key("authorization"),
            "cross-origin registryDependency must not receive parent Authorization header"
        );
    }
}
