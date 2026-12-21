use super::*;

pub(super) fn selected_package_skills(
    packages: &[InstallPackage],
) -> Result<Vec<(&str, &str)>, LpmError> {
    let mut selected = std::collections::BTreeMap::<&str, (&str, lpm_resolver::NpmVersion)>::new();
    for package in packages
        .iter()
        .filter(|package| package.is_lpm && package.is_direct)
    {
        let version =
            lpm_resolver::NpmVersion::parse(&package.version).map_err(LpmError::Internal)?;
        let entry = selected
            .entry(package.name.as_str())
            .or_insert_with(|| (package.version.as_str(), version.clone()));
        if (&version, package.version.as_str()) > (&entry.1, entry.0) {
            *entry = (&package.version, version);
        }
    }
    Ok(selected
        .into_iter()
        .map(|(name, (version, _))| (name, version))
        .collect())
}

/// The skills an install materializes besides its dependencies' files.
pub(super) struct ProjectSkills<'a> {
    pub(super) client: &'a (dyn super::accounting::InstallRequestClient + Sync),
    pub(super) project_dir: &'a Path,
    pub(super) dependencies: &'a [(&'a str, &'a str)],
    pub(super) direct: &'a std::collections::BTreeSet<&'a str>,
    pub(super) package_skills: bool,
    pub(super) managed_skills: bool,
    pub(super) json_output: bool,
}

/// Materializes a project's skills via the registered [`super::host::InstallHost`].
pub(super) async fn install_project_skills(input: ProjectSkills<'_>) -> Vec<String> {
    let client = input
        .client
        .request_client()
        .map_err(|error| error.to_string());
    super::host::install_host()
        .install_project_skills(super::host::ProjectSkillsRequest {
            client,
            project_dir: input.project_dir,
            dependencies: input.dependencies,
            direct: input.direct,
            package_skills: input.package_skills,
            managed_skills: input.managed_skills,
            json_output: input.json_output,
        })
        .await
}
