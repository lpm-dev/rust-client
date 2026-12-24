use super::*;

/// Header used to distinguish LPM-managed tarball fetches from unmanaged clients.
pub const MANAGED_INSTALL_ACCOUNTING_HEADER: &str = "x-lpm-install-accounting";
/// Protocol version sent in [`MANAGED_INSTALL_ACCOUNTING_HEADER`].
pub const MANAGED_INSTALL_ACCOUNTING_VERSION: &str = "explicit-v1";
/// Maximum nodes accepted by one complete Pool install graph.
pub const MAX_MANAGED_POOL_INSTALL_NODES: usize = 10_000;
/// Maximum edges accepted by one complete Pool install graph.
pub const MAX_MANAGED_POOL_INSTALL_EDGES: usize = 50_000;
/// Maximum LPM package instances accepted in a single graph.
pub const MAX_MANAGED_POOL_INSTALL_LPM_NODES: usize = 1_000;

/// Typed proof that an install will submit explicit Pool attribution after linking.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ManagedInstallAccounting;

/// An exact LPM package coordinate used for installation access checks.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize)]
pub struct ManagedInstallRoot {
    /// Canonical LPM package name.
    pub name: String,
    /// Exact resolved package version.
    pub version: String,
}

impl ManagedInstallRoot {
    /// Construct a resolved LPM accounting root.
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
        }
    }
}

/// The completed install graph. The registry derives attribution from its edges.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct ManagedInstallGraph {
    /// Installed package instances in deterministic order.
    pub nodes: Vec<ManagedInstallNode>,
    /// Node indices directly required by the consumer project.
    pub roots: Vec<usize>,
}

/// One installed instance, including its resolved dependency and peer targets.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ManagedInstallNode {
    /// Canonical package name, independent of a manifest-local npm alias.
    pub name: String,
    /// Exact installed version.
    pub version: String,
    /// Indices of installed dependency and peer instances.
    pub dependencies: Vec<usize>,
}

/// What became of a Pool install report.
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum PoolInstallReport {
    /// The Registry recorded it, or the install had nothing to report.
    Recorded,
    /// The graph is over a Pool accounting limit the Registry enforces too,
    /// so no report of it can be recorded; `reason` names the limit. The
    /// install itself stands.
    OverLimit { reason: String },
}

impl RegistryClient {
    /// Report a complete successful install atomically, without caller-supplied depths.
    pub fn report_managed_pool_install<'fut>(
        &'fut self,
        graph: &'fut ManagedInstallGraph,
        _accounting: ManagedInstallAccounting,
    ) -> lpm_common::BoxFuture<'fut, Result<PoolInstallReport, LpmError>> {
        Box::pin(async move {
            if graph.nodes.is_empty() {
                return Ok(PoolInstallReport::Recorded);
            }
            if let Some(reason) = pool_accounting_limit_exceeded(graph) {
                return Ok(PoolInstallReport::OverLimit { reason });
            }
            let url = format!("{}/api/registry/pool/install-report", self.base_url);
            let body = serde_json::json!({ "graph": graph });
            let result = self
                .execute_with_recovery(AuthPosture::PackageRead, || self.post_json_raw(&url, &body))
                .await;
            match result {
                Ok(_) => return Ok(PoolInstallReport::Recorded),
                Err(LpmError::RegistryHttp(ref answer))
                    if answer.status == 400
                        && answer.message == "Request body must contain only a roots array" => {}
                Err(error) => return Err(error),
            }
            let roots = legacy_pool_roots(graph)?;
            for chunk in roots.chunks(200) {
                let body = serde_json::json!({ "roots": chunk });
                self.execute_with_recovery(AuthPosture::PackageRead, || {
                    self.post_json_raw(&url, &body)
                })
                .await?;
            }
            tracing::warn!(
                "Registry uses legacy Pool accounting; dependency credit may be incomplete"
            );
            Ok(PoolInstallReport::Recorded)
        })
    }
}

/// Which Pool accounting limit `graph` is over, said as the reason its
/// attribution can't be reported, or `None` when it fits them all.
fn pool_accounting_limit_exceeded(graph: &ManagedInstallGraph) -> Option<String> {
    let edges = || {
        graph
            .nodes
            .iter()
            .map(|node| node.dependencies.len())
            .sum::<usize>()
    };
    let lpm_nodes = || {
        graph
            .nodes
            .iter()
            .filter(|node| lpm_common::package_name::is_lpm_package(&node.name))
            .count()
    };
    let (count, limit, counted) = if graph.nodes.len() > MAX_MANAGED_POOL_INSTALL_NODES {
        (
            graph.nodes.len(),
            MAX_MANAGED_POOL_INSTALL_NODES,
            "packages",
        )
    } else if let edges = edges()
        && edges > MAX_MANAGED_POOL_INSTALL_EDGES
    {
        (edges, MAX_MANAGED_POOL_INSTALL_EDGES, "dependency links")
    } else if let lpm_nodes = lpm_nodes()
        && lpm_nodes > MAX_MANAGED_POOL_INSTALL_LPM_NODES
    {
        (
            lpm_nodes,
            MAX_MANAGED_POOL_INSTALL_LPM_NODES,
            "LPM packages",
        )
    } else {
        return None;
    };
    Some(format!(
        "the installed dependency graph has {count} {counted}, over the Pool accounting limit of {limit}"
    ))
}

fn legacy_pool_roots(graph: &ManagedInstallGraph) -> Result<Vec<ManagedInstallRoot>, LpmError> {
    let mut seen = vec![false; graph.nodes.len()];
    let mut pending = graph.roots.clone();
    let mut roots = std::collections::BTreeSet::new();
    while let Some(index) = pending.pop() {
        let node = graph.nodes.get(index).ok_or_else(|| {
            LpmError::Internal(
                "Installed dependency graph contains an invalid node reference".into(),
            )
        })?;
        if std::mem::replace(&mut seen[index], true) {
            continue;
        }
        if lpm_common::package_name::is_lpm_package(&node.name) {
            roots.insert(ManagedInstallRoot::new(&node.name, &node.version));
        } else {
            pending.extend_from_slice(&node.dependencies);
        }
    }
    Ok(roots.into_iter().collect())
}

#[derive(serde::Deserialize)]
struct InstallAccessResponse {
    packages: Vec<InstallAccessDecision>,
}

#[derive(serde::Deserialize)]
struct InstallAccessDecision {
    name: String,
    version: String,
    allowed: bool,
    reason: Option<String>,
    deprecated: Option<String>,
}

/// Why [`RegistryClient::can_install_anonymously`] couldn't tell: the
/// error, and the note naming the check when the error's message can't
/// carry it, as a bare rate limit's can't, for the caller to report.
#[derive(Debug)]
pub struct InstallCheckError {
    pub error: LpmError,
    pub unreported_note: Option<String>,
}

impl From<LpmError> for InstallCheckError {
    fn from(error: LpmError) -> Self {
        Self {
            error,
            unreported_note: None,
        }
    }
}

impl RegistryClient {
    /// Check whether exact releases can be installed without a credential.
    /// A protected or older registry response keeps authenticated Swift setup enabled.
    pub fn can_install_anonymously<'fut>(
        &'fut self,
        packages: &'fut [ManagedInstallRoot],
    ) -> lpm_common::BoxFuture<'fut, Result<bool, InstallCheckError>> {
        Box::pin(async move {
            if packages.is_empty() {
                return Ok(true);
            }
            let mut packages = packages.to_vec();
            packages.sort_unstable();
            packages.dedup();
            let url = format!("{}/api/registry/install-check", self.base_url);
            for chunk in packages.chunks(200) {
                let request = self
                    .http
                    .for_url_inner(&url)
                    .await?
                    .post(&url)
                    .json(&serde_json::json!({ "packages": chunk }));
                let response = self.send_once_following_in_scope_redirects(request).await?;
                if matches!(response.status().as_u16(), 401 | 403 | 404) {
                    return Ok(false);
                }
                if !response.status().is_success() {
                    let origin = self.registry_origin(response.url());
                    let refusal = super::transport::answer_refusal(
                        &origin,
                        response,
                        &reqwest::header::HeaderMap::new(),
                    )
                    .await;
                    let (error, unreported_note) =
                        refusal.with_note("anonymous install access could not be verified");
                    return Err(InstallCheckError {
                        error,
                        unreported_note,
                    });
                }
                let response: InstallAccessResponse =
                    parse_capped_api_json(response, "anonymous install access check").await?;
                let expected: std::collections::BTreeSet<_> = chunk
                    .iter()
                    .map(|package| (&package.name, &package.version))
                    .collect();
                let mut received = std::collections::BTreeSet::new();
                let mut allowed = true;
                for decision in &response.packages {
                    let identity = (&decision.name, &decision.version);
                    if !expected.contains(&identity) || !received.insert(identity) {
                        return Err(LpmError::Registry(
                            "Invalid anonymous install access decision".into(),
                        )
                        .into());
                    }
                    allowed &= decision.allowed;
                }
                if received.len() != expected.len() {
                    return Err(LpmError::Registry(
                        "Incomplete anonymous install access response".into(),
                    )
                    .into());
                }
                if !allowed {
                    return Ok(false);
                }
            }
            Ok(true)
        })
    }

    /// Check current installation rights for every exact registry dependency.
    /// Local artifacts and metadata never stand in for this online check.
    pub fn check_install_access<'fut>(
        &'fut self,
        packages: &'fut [ManagedInstallRoot],
    ) -> lpm_common::BoxFuture<'fut, Result<Vec<String>, LpmError>> {
        Box::pin(async move {
            if packages.is_empty() {
                return Ok(Vec::new());
            }
            let mut packages = packages.to_vec();
            packages.sort_unstable();
            packages.dedup();
            let url = format!("{}/api/registry/install-check", self.base_url);
            let mut warnings = Vec::new();
            for chunk in packages.chunks(200) {
                let body = serde_json::json!({ "packages": chunk });
                let chunk_warnings = self
                    .execute_with_package_access_recovery(|| async {
                        let (response, credentials) =
                            self.post_json_raw_with_credentials(&url, &body).await?;
                        let response: InstallAccessResponse =
                            parse_capped_api_json(response, "registry install access check")
                                .await?;
                        validate_install_access(chunk, response, &credentials.secrets())
                    })
                    .await?;
                warnings.extend(chunk_warnings);
            }
            Ok(warnings)
        })
    }
}

/// The warnings an install access answer gives for `chunk`, or the denial it
/// is. What the Registry says loses the request's `secrets` and any URL's
/// userinfo and query, and is cut to one bounded line.
fn validate_install_access(
    chunk: &[ManagedInstallRoot],
    response: InstallAccessResponse,
    secrets: &[&str],
) -> Result<Vec<String>, LpmError> {
    let mut warnings = Vec::new();
    let mut decisions = std::collections::BTreeMap::new();
    for decision in response.packages {
        if decisions
            .insert((decision.name.clone(), decision.version.clone()), decision)
            .is_some()
        {
            return Err(LpmError::Registry(
                "Duplicate registry install access decision".into(),
            ));
        }
    }
    if decisions.len() != chunk.len() {
        return Err(LpmError::Registry(
            "Incomplete registry install access response".into(),
        ));
    }
    for package in chunk {
        let decision = decisions
            .remove(&(package.name.clone(), package.version.clone()))
            .ok_or_else(|| {
                LpmError::Registry(format!(
                    "Registry did not verify {}@{}",
                    package.name, package.version
                ))
            })?;
        let shown = |text: Option<String>| {
            text.map(|text| super::error_body::registry_text_without_secrets(&text, secrets))
                .filter(|text| !text.is_empty())
        };
        if !decision.allowed {
            return Err(LpmError::PackageInstallDenied {
                package: package.name.clone(),
                version: package.version.clone(),
                reason: shown(decision.reason)
                    .unwrap_or_else(|| "Package access denied or version unavailable".into()),
            });
        }
        if let Some(message) = shown(decision.deprecated) {
            warnings.push(format!(
                "{}@{} is deprecated: {}",
                package.name, package.version, message
            ));
        }
    }
    Ok(warnings)
}
