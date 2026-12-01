use super::*;
use lpm_registry::{ManagedInstallRoot, RegistryClient};

pub(super) fn build_managed_install_graph(
    packages: &[InstallPackage],
) -> lpm_registry::ManagedInstallGraph {
    use lpm_registry::{ManagedInstallGraph, ManagedInstallNode};
    let registry_lpm = |package: &InstallPackage| {
        lpm_common::package_name::is_lpm_package(&package.name)
            && matches!(
                package.source_kind(),
                Ok(lpm_lockfile::Source::Registry { .. })
            )
    };
    if !packages.iter().any(registry_lpm) {
        return ManagedInstallGraph::default();
    }
    let traversal = PackageTraversalIndex::new(packages);
    let mut edges = Vec::with_capacity(packages.len());
    let mut parents = vec![Vec::new(); packages.len()];
    for (index, package) in packages.iter().enumerate() {
        let mut children = Vec::with_capacity(package.dependencies.len() + package.peers.len());
        for (name, version) in &package.dependencies {
            if let Some(child) = traversal.dependency(package, name, version) {
                children.push(child);
            }
        }
        for peer in &package.peers {
            if let Some(child) = traversal.peer(package, peer) {
                children.push(child);
            }
        }
        children.sort_unstable();
        children.dedup();
        for &child in &children {
            parents[child].push(index);
        }
        edges.push(children);
    }
    let direct: Vec<_> = packages
        .iter()
        .enumerate()
        .filter_map(|(index, package)| package.is_direct.then_some(index))
        .collect();
    let mut reachable = vec![false; packages.len()];
    let mut pending = direct.clone();
    while let Some(index) = pending.pop() {
        if reachable[index] {
            continue;
        }
        reachable[index] = true;
        pending.extend(edges[index].iter().copied());
    }
    let mut relevant = vec![false; packages.len()];
    pending.extend(packages.iter().enumerate().filter_map(|(index, package)| {
        (reachable[index] && registry_lpm(package)).then_some(index)
    }));
    while let Some(index) = pending.pop() {
        if relevant[index] || !reachable[index] {
            continue;
        }
        relevant[index] = true;
        pending.extend(parents[index].iter().copied());
    }
    let mut ordered: Vec<_> = packages
        .iter()
        .enumerate()
        .filter(|(index, _)| relevant[*index])
        .map(|(index, package)| (install_pkg_key(package), index))
        .collect();
    ordered.sort_unstable();
    let mut translated = vec![None; packages.len()];
    for (new_index, (_, original)) in ordered.iter().enumerate() {
        translated[*original] = Some(new_index);
    }
    let nodes = ordered
        .iter()
        .map(|(_, original)| {
            let package = &packages[*original];
            let mut dependencies: Vec<_> = edges[*original]
                .iter()
                .filter_map(|index| translated[*index])
                .collect();
            dependencies.sort_unstable();
            ManagedInstallNode {
                name: if matches!(
                    package.source_kind(),
                    Ok(lpm_lockfile::Source::Registry { .. })
                ) {
                    package.name.clone()
                } else {
                    format!("source:{}", translated[*original].unwrap_or_default())
                },
                version: package.version.clone(),
                dependencies,
            }
        })
        .collect();
    let mut roots: Vec<_> = direct
        .into_iter()
        .filter_map(|index| translated[index])
        .collect();
    roots.sort_unstable();
    roots.dedup();
    ManagedInstallGraph { nodes, roots }
}

/// Where an install's LPM.dev requests get their client. Each request asks
/// for it only once it knows it has something to send.
pub(super) trait InstallRequestClient {
    fn request_client(&self) -> Result<&RegistryClient, LpmError>;
}

impl InstallRequestClient for RegistryClient {
    #[inline]
    fn request_client(&self) -> Result<&RegistryClient, LpmError> {
        Ok(self)
    }
}

/// A finished install: every step it runs on success ran, so what it
/// changed is the caller's to commit. It still says whether LPM.dev confirmed
/// the report crediting its Pool use; [`Self::into_result`] returns that
/// failure, which a caller does once it has committed, naming the rerun that
/// finds the install done and only sends the report again.
#[must_use = "commit what the install changed, then return `into_result(retry)`"]
#[derive(Debug)]
pub(crate) struct InstallCompletion {
    unconfirmed_attribution: Option<String>,
}

impl InstallCompletion {
    /// An install with nothing left unconfirmed.
    #[inline]
    pub(crate) const fn confirmed() -> Self {
        Self {
            unconfirmed_attribution: None,
        }
    }

    /// An install whose Pool attribution report failed with `error`.
    pub(super) fn attribution_unconfirmed(error: &LpmError) -> Self {
        Self {
            unconfirmed_attribution: Some(error.to_string()),
        }
    }

    /// Whether LPM.dev confirmed the attribution, so the command reports
    /// success.
    #[inline]
    pub(crate) fn is_confirmed(&self) -> bool {
        self.unconfirmed_attribution.is_none()
    }

    /// Adds `other`, an install the same command finished too, keeping the
    /// first attribution left unconfirmed.
    pub(crate) fn merge(&mut self, other: Self) {
        if self.unconfirmed_attribution.is_none() {
            self.unconfirmed_attribution = other.unconfirmed_attribution;
        }
    }

    /// The command's result once it has committed what the install changed:
    /// [`LpmError::PoolAttributionUnconfirmed`] with `retry` when the report
    /// failed. A project that kept the install's changes retries with
    /// [`lpm_common::PoolAttributionRetry::ProjectInstall`], which works where a rerun
    /// with package specs would be frozen; a command that kept nothing, or
    /// installed outside the project, with
    /// [`lpm_common::PoolAttributionRetry::SameCommand`].
    pub(crate) fn into_result(
        self,
        retry: lpm_common::PoolAttributionRetry,
    ) -> Result<(), LpmError> {
        match self.unconfirmed_attribution {
            None => Ok(()),
            Some(reason) => Err(LpmError::PoolAttributionUnconfirmed { reason, retry }),
        }
    }
}

/// What reporting a finished install's Pool use came to.
pub(super) struct PoolAttribution {
    /// The accounting-limit warning, for a JSON report to list.
    pub(super) warning: Option<String>,
    pub(super) completion: InstallCompletion,
}

impl PoolAttribution {
    /// `reported`, the Registry's answer to a Pool report: a graph over the
    /// accounting limit comes back as a warning for a JSON report to list
    /// when `listed`, and is printed otherwise, as [`pool_limit_warning`]
    /// does; any failure leaves the attribution unconfirmed.
    pub(super) fn from_report(
        reported: Result<lpm_registry::PoolInstallReport, LpmError>,
        listed: bool,
    ) -> Self {
        match reported {
            Ok(report) => Self {
                warning: pool_limit_warning(report, listed),
                completion: InstallCompletion::confirmed(),
            },
            Err(error) => Self {
                warning: None,
                completion: InstallCompletion::attribution_unconfirmed(&error),
            },
        }
    }
}

/// Reports a finished install's Pool use, so the packages it reused or
/// downloaded are credited to their authors. Never fails the install: what
/// the report comes to is a [`PoolAttribution`].
pub(super) async fn report_pool_install_attribution(
    client: &(dyn InstallRequestClient + Sync),
    packages: &[InstallPackage],
    accounting: ManagedInstallAccounting,
    listed: bool,
) -> PoolAttribution {
    let graph = build_managed_install_graph(packages);
    if graph.nodes.is_empty() {
        return PoolAttribution {
            warning: None,
            completion: InstallCompletion::confirmed(),
        };
    }
    let reported = match client.request_client() {
        Ok(client) => client.report_managed_pool_install(&graph, accounting).await,
        Err(error) => Err(error),
    };
    PoolAttribution::from_report(reported, listed)
}

/// The warning for a Pool report the accounting limit kept from being
/// sent. It's printed, to stderr, unless `listed` says a JSON report lists
/// it, so `--json` without a report of the install's own still shows it.
pub(super) fn pool_limit_warning(
    report: lpm_registry::PoolInstallReport,
    listed: bool,
) -> Option<String> {
    let lpm_registry::PoolInstallReport::OverLimit { reason } = report else {
        return None;
    };
    let warning = format!(
        "Pool use of this install can't be reported to LPM.dev: {reason}. The packages are installed; their authors aren't credited for this install."
    );
    if !listed {
        output::warn(&warning);
    }
    Some(warning)
}

pub(super) async fn verify_lpm_install_access(
    client: &(dyn InstallRequestClient + Sync),
    packages: &[InstallPackage],
    json_output: bool,
) -> Result<Vec<String>, LpmError> {
    let exact: Vec<_> = packages
        .iter()
        .filter(|package| {
            lpm_common::package_name::is_lpm_package(&package.name)
                && matches!(
                    package.source_kind(),
                    Ok(lpm_lockfile::Source::Registry { .. })
                )
        })
        .map(|package| ManagedInstallRoot::new(&package.name, &package.version))
        .collect();
    if exact.is_empty() {
        return Ok(Vec::new());
    }
    let warnings = client
        .request_client()?
        .check_install_access(&exact)
        .await?;
    if !json_output {
        for warning in &warnings {
            output::warn(warning);
        }
    }
    Ok(warnings)
}
