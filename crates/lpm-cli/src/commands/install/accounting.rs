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

/// Reports a finished install's Pool use, so the packages it reused or
/// downloaded are credited to their authors. A graph over the Pool
/// accounting limit can never be reported, so it doesn't fail the install:
/// it comes back as a warning for a JSON report to list when `listed`, and
/// is printed otherwise, as [`pool_limit_warning`] does. Any other failure
/// leaves the attribution unconfirmed.
pub(super) async fn report_pool_install_attribution(
    client: &(dyn InstallRequestClient + Sync),
    packages: &[InstallPackage],
    accounting: ManagedInstallAccounting,
    listed: bool,
) -> Result<Option<String>, LpmError> {
    let graph = build_managed_install_graph(packages);
    if graph.nodes.is_empty() {
        return Ok(None);
    }
    let report = client
        .request_client()?
        .report_managed_pool_install(&graph, accounting)
        .await
        .map_err(pool_attribution_unconfirmed)?;
    Ok(pool_limit_warning(report, listed))
}

/// Whether `error` came after the install finished: only the report that
/// credits its Pool use failed. The install keeps its packages, lockfile and
/// manifest edits, and running the same command again sends the report
/// again.
pub(crate) fn only_pool_attribution_failed(error: &LpmError) -> bool {
    matches!(error, LpmError::PoolAttributionUnconfirmed { .. })
}

/// Whether the install `result` came from finished, so what it wrote is
/// kept: it succeeded, or [only its Pool attribution
/// failed](only_pool_attribution_failed).
pub(crate) fn install_finished<T>(result: &Result<T, LpmError>) -> bool {
    result
        .as_ref()
        .map_or_else(only_pool_attribution_failed, |_| true)
}

/// `error`, a failed Pool attribution report of a finished install, as the
/// attribution it leaves unconfirmed.
pub(super) fn pool_attribution_unconfirmed(error: LpmError) -> LpmError {
    LpmError::PoolAttributionUnconfirmed {
        reason: error.to_string(),
    }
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
