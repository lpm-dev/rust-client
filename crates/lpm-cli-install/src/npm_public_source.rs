#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NpmMetadataSource {
    PublicNpm,
    ConfiguredRegistry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrivateSourceSkipKind {
    MissingSourceEvidence,
    RecordedCustomRegistry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LockfileNpmMetadataDisposition {
    Metadata(NpmMetadataSource),
    Skipped(PrivateSourceSkipKind),
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SkippedPrivatePackages {
    pub missing_source: std::collections::BTreeSet<String>,
    pub custom_registry: std::collections::BTreeSet<String>,
}

impl SkippedPrivatePackages {
    pub fn record(&mut self, name: String, kind: PrivateSourceSkipKind) {
        match kind {
            PrivateSourceSkipKind::MissingSourceEvidence => {
                self.missing_source.insert(name);
            }
            PrivateSourceSkipKind::RecordedCustomRegistry => {
                self.custom_registry.insert(name);
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.missing_source.is_empty() && self.custom_registry.is_empty()
    }

    pub fn len(&self) -> usize {
        self.missing_source.len() + self.custom_registry.len()
    }

    pub fn all_names(&self) -> std::collections::BTreeSet<String> {
        self.missing_source
            .iter()
            .chain(self.custom_registry.iter())
            .cloned()
            .collect()
    }

    pub fn reason(&self) -> &'static str {
        match (
            !self.missing_source.is_empty(),
            !self.custom_registry.is_empty(),
        ) {
            (false, true) => {
                "Packages recorded from a custom or private registry were skipped to avoid sending private names to registry.npmjs.org. Manage custom-registry versions directly in package.json or via your private registry."
            }
            (true, true) => {
                "Packages recorded from a custom or private registry or without a recorded public npm or LPM-registry source were skipped to avoid leaking private names to registry.npmjs.org. Run `lpm install` to record missing sources, or manage custom-registry packages directly in package.json."
            }
            _ => {
                "Packages without a recorded public npm or LPM-registry source were skipped to avoid leaking private names to registry.npmjs.org. Run `lpm install` to resolve sources, then re-run."
            }
        }
    }

    pub fn warn(&self) {
        if !self.custom_registry.is_empty() {
            let count = self.custom_registry.len();
            crate::install_ui::warn_untrusted(&format!(
                "skipped {count} {} recorded from a custom or private registry",
                crate::install_ui::packages_word(count),
            ));
            crate::install_ui::detail_line(
                crate::install_ui::TerminalLine::new("  ")
                    .dim("their names were kept from registry.npmjs.org so private packages are never leaked"),
            );
            crate::install_ui::detail_names(&self.custom_registry);
            crate::install_ui::phase(
                "manage custom-registry versions directly in package.json or via your private registry",
            );
        }
        if !self.missing_source.is_empty() {
            warn_skipped_private(&self.missing_source);
        }
    }

    pub fn requested_upgrade_error(&self) -> String {
        match (
            !self.missing_source.is_empty(),
            !self.custom_registry.is_empty(),
        ) {
            (false, true) => {
                let names: Vec<&str> = self.custom_registry.iter().map(String::as_str).collect();
                format!(
                    "cannot upgrade requested package(s) recorded from a custom or private registry: {}. Their names were kept from registry.npmjs.org; update these dependencies directly in package.json or via your private registry.",
                    names.join(", ")
                )
            }
            (true, true) => {
                let custom: Vec<&str> = self.custom_registry.iter().map(String::as_str).collect();
                let missing: Vec<&str> = self.missing_source.iter().map(String::as_str).collect();
                format!(
                    "cannot upgrade requested package(s): custom/private registry ({}) cannot be queried on public npm, and ({}) have no recorded public npm or LPM-registry source in lpm.lock. Run `lpm install` to record missing sources, or update custom-registry dependencies directly in package.json.",
                    custom.join(", "),
                    missing.join(", ")
                )
            }
            _ => {
                let names: Vec<&str> = self.missing_source.iter().map(String::as_str).collect();
                format!(
                    "cannot upgrade requested package(s) without a recorded public npm or LPM-registry source: {}. Run `lpm install` to record sources in lpm.lock, then re-run.",
                    names.join(", ")
                )
            }
        }
    }
}

pub struct LockfileRootIndex<'a> {
    lockfile: Option<&'a lpm_lockfile::Lockfile>,
    by_instance: std::collections::HashMap<
        lpm_common::PackageInstanceId,
        Option<&'a lpm_lockfile::LockedPackage>,
    >,
    by_name: std::collections::HashMap<&'a str, UniquePackage<'a>>,
    by_name_version: std::collections::HashMap<(&'a str, &'a str), UniquePackage<'a>>,
    by_name_version_source:
        std::collections::HashMap<(&'a str, &'a str, Option<&'a str>), UniquePackage<'a>>,
}

#[derive(Clone, Copy)]
enum UniquePackage<'a> {
    One(&'a lpm_lockfile::LockedPackage),
    Ambiguous,
}

fn insert_unique<'a, K>(
    index: &mut std::collections::HashMap<K, UniquePackage<'a>>,
    key: K,
    package: &'a lpm_lockfile::LockedPackage,
) where
    K: std::hash::Hash + Eq,
{
    match index.entry(key) {
        std::collections::hash_map::Entry::Vacant(entry) => {
            entry.insert(UniquePackage::One(package));
        }
        std::collections::hash_map::Entry::Occupied(mut entry) => {
            entry.insert(UniquePackage::Ambiguous);
        }
    }
}

impl<'a> LockfileRootIndex<'a> {
    pub fn new(lockfile: Option<&'a lpm_lockfile::Lockfile>) -> Self {
        let Some(lockfile) = lockfile else {
            return Self {
                lockfile: None,
                by_instance: std::collections::HashMap::new(),
                by_name: std::collections::HashMap::new(),
                by_name_version: std::collections::HashMap::new(),
                by_name_version_source: std::collections::HashMap::new(),
            };
        };

        let mut by_instance =
            std::collections::HashMap::with_capacity(lockfile.root_resolutions.len());
        let mut need_by_name_version = false;
        let mut need_by_name_version_source = false;
        for root in lockfile.root_resolutions.values() {
            if let Some(instance_id) = root.instance_id {
                by_instance.insert(instance_id, None);
            } else if root.source.is_some() {
                need_by_name_version_source = true;
            } else {
                need_by_name_version = true;
            }
        }
        let need_by_name = lockfile.metadata.lockfile_version
            < lpm_lockfile::LOCKFILE_VERSION_WITH_ROOT_RESOLUTIONS;

        let package_count = lockfile.packages.len();
        let mut by_name = if need_by_name {
            std::collections::HashMap::with_capacity(package_count)
        } else {
            std::collections::HashMap::new()
        };
        let mut by_name_version = if need_by_name_version {
            std::collections::HashMap::with_capacity(package_count)
        } else {
            std::collections::HashMap::new()
        };
        let mut by_name_version_source = if need_by_name_version_source {
            std::collections::HashMap::with_capacity(package_count)
        } else {
            std::collections::HashMap::new()
        };

        if !by_instance.is_empty()
            || need_by_name
            || need_by_name_version
            || need_by_name_version_source
        {
            for package in &lockfile.packages {
                if !by_instance.is_empty()
                    && let Some(instance_id) = package.instance_id
                    && let Some(slot) = by_instance.get_mut(&instance_id)
                {
                    *slot = Some(package);
                }
                if need_by_name {
                    insert_unique(&mut by_name, package.name.as_str(), package);
                }
                if need_by_name_version {
                    insert_unique(
                        &mut by_name_version,
                        (package.name.as_str(), package.version.as_str()),
                        package,
                    );
                }
                if need_by_name_version_source {
                    insert_unique(
                        &mut by_name_version_source,
                        (
                            package.name.as_str(),
                            package.version.as_str(),
                            package.source.as_deref(),
                        ),
                        package,
                    );
                }
            }
        }
        Self {
            lockfile: Some(lockfile),
            by_instance,
            by_name,
            by_name_version,
            by_name_version_source,
        }
    }

    pub fn root_package(
        &self,
        local_name: &str,
        lookup_name: &str,
    ) -> Option<&'a lpm_lockfile::LockedPackage> {
        let lockfile = self.lockfile?;
        if let Some(root) = lockfile.root_resolutions.get(local_name) {
            if root.package != lookup_name {
                return None;
            }
            if let Some(instance_id) = root.instance_id {
                return self.by_instance.get(&instance_id).copied().flatten();
            }
            let selected = if let Some(source) = root.source.as_deref() {
                self.by_name_version_source.get(&(
                    root.package.as_str(),
                    root.version.as_str(),
                    Some(source),
                ))
            } else {
                self.by_name_version
                    .get(&(root.package.as_str(), root.version.as_str()))
            };
            return selected.and_then(|selected| match selected {
                UniquePackage::One(package) => Some(*package),
                UniquePackage::Ambiguous => None,
            });
        }

        if lockfile.metadata.lockfile_version
            >= lpm_lockfile::LOCKFILE_VERSION_WITH_ROOT_RESOLUTIONS
        {
            return None;
        }

        self.by_name
            .get(lookup_name)
            .and_then(|selected| match selected {
                UniquePackage::One(package) => Some(*package),
                UniquePackage::Ambiguous => None,
            })
    }
}

/// Warns that packages without a recorded public source were left out of a
/// registry check, names as many as fit on a line, and says how to record
/// their sources.
pub fn warn_skipped_private<I>(names: I)
where
    I: IntoIterator,
    I::IntoIter: ExactSizeIterator,
    I::Item: AsRef<str>,
{
    let names = names.into_iter();
    let count = names.len();
    if count == 0 {
        return;
    }
    crate::install_ui::warn_untrusted(&format!(
        "skipped {count} {} without a recorded public npm or LPM-registry source",
        crate::install_ui::packages_word(count),
    ));
    crate::install_ui::detail_line(
        crate::install_ui::TerminalLine::new("  ")
            .dim("their names were kept from registry.npmjs.org in case they're private"),
    );
    crate::install_ui::detail_names(names);
    crate::install_ui::phase("run `lpm install` first to record sources in lpm.lock, then re-run");
}

pub fn read_optional_project_lockfile(
    project_dir: &std::path::Path,
) -> Result<Option<lpm_lockfile::Lockfile>, lpm_common::LpmError> {
    match lpm_lockfile::Lockfile::read_project_view(project_dir) {
        Ok(lockfile) => Ok(Some(lockfile)),
        Err(lpm_lockfile::LockfileError::NotFound(_)) => Ok(None),
        Err(error) => Err(lpm_common::LpmError::Lockfile(format!(
            "failed to read project lockfile: {error}"
        ))),
    }
}

pub fn lockfile_npm_metadata_source(
    roots: &LockfileRootIndex<'_>,
    local_name: &str,
    lookup_name: &str,
    client: &lpm_registry::RegistryClient,
) -> Option<NpmMetadataSource> {
    match classify_lockfile_npm_metadata_source(roots, local_name, lookup_name, client) {
        LockfileNpmMetadataDisposition::Metadata(source) => Some(source),
        LockfileNpmMetadataDisposition::Skipped(_) => None,
    }
}

pub fn classify_lockfile_npm_metadata_source(
    roots: &LockfileRootIndex<'_>,
    local_name: &str,
    lookup_name: &str,
    client: &lpm_registry::RegistryClient,
) -> LockfileNpmMetadataDisposition {
    let Some(pkg) = roots.root_package(local_name, lookup_name) else {
        return LockfileNpmMetadataDisposition::Skipped(
            PrivateSourceSkipKind::MissingSourceEvidence,
        );
    };
    if let Some(source) = locked_package_npm_metadata_source(pkg, client) {
        return LockfileNpmMetadataDisposition::Metadata(source);
    }
    if let Some(url) = lockfile_package_registry_source_url(pkg) {
        if is_lpm_registry_origin(&url, client) {
            return LockfileNpmMetadataDisposition::Skipped(
                PrivateSourceSkipKind::MissingSourceEvidence,
            );
        }
        return LockfileNpmMetadataDisposition::Skipped(
            PrivateSourceSkipKind::RecordedCustomRegistry,
        );
    }
    LockfileNpmMetadataDisposition::Skipped(PrivateSourceSkipKind::MissingSourceEvidence)
}

pub fn locked_package_npm_metadata_source(
    pkg: &lpm_lockfile::LockedPackage,
    client: &lpm_registry::RegistryClient,
) -> Option<NpmMetadataSource> {
    let url = lockfile_package_registry_source_url(pkg)?;
    if is_public_npm_origin(&url) {
        return Some(NpmMetadataSource::PublicNpm);
    }
    if is_lpm_registry_origin(&url, client) && pkg.tarball.is_some() {
        return Some(NpmMetadataSource::ConfiguredRegistry);
    }
    None
}

fn lockfile_package_registry_source_url(pkg: &lpm_lockfile::LockedPackage) -> Option<String> {
    match pkg.source_kind()? {
        Ok(lpm_lockfile::Source::Registry { url }) => Some(url),
        _ => None,
    }
}

pub fn is_public_npm_origin(url: &str) -> bool {
    public_npm_url(url).is_some()
}

fn public_npm_url(url: &str) -> Option<reqwest::Url> {
    let parsed = reqwest::Url::parse(url.trim()).ok()?;
    if parsed.scheme() != "https" || parsed.port_or_known_default() != Some(443) {
        return None;
    }
    parsed
        .host_str()
        .is_some_and(lpm_common::is_public_npm_host)
        .then_some(parsed)
}

/// A tarball URL on a host that serves the public npm registry's tarballs:
/// npm's own or Yarn's mirror of it, over HTTPS or plain HTTP on any port
/// its front end answers on, with or without the DNS root's trailing dot.
fn npm_registry_tarball_url(url: &str) -> Option<reqwest::Url> {
    let parsed = reqwest::Url::parse(url.trim()).ok()?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return None;
    }
    parsed
        .host_str()
        .is_some_and(lpm_common::is_public_npm_host)
        .then_some(parsed)
}

/// What a tarball URL downloads, as far as the public npm registry goes.
#[derive(Debug, PartialEq, Eq)]
pub enum PublicNpmTarball {
    /// The URL isn't on the public npm registry.
    Elsewhere,
    /// The package version whose tarball the URL names.
    Release { name: String, version: String },
    /// On the public npm registry, at a path that doesn't name a package
    /// version's tarball.
    Unrecognized,
}

impl PublicNpmTarball {
    /// The npm name and version, when the URL names one on the public
    /// registry.
    pub fn into_release(self) -> Option<(String, String)> {
        match self {
            Self::Release { name, version } => Some((name, version)),
            Self::Elsewhere | Self::Unrecognized => None,
        }
    }
}

/// Reads a tarball URL on the public npm registry as the package version it
/// downloads: the registry's tarball path `/<name>/-/<file name>-<version>.tgz`,
/// where the file name is the package name without its scope, and a scoped
/// name may be percent-encoded as one segment. The query string is ignored,
/// as the registry ignores it.
pub fn public_npm_tarball(url: &str) -> PublicNpmTarball {
    let Some(parsed) = npm_registry_tarball_url(url) else {
        return PublicNpmTarball::Elsewhere;
    };
    public_npm_tarball_path(parsed.path())
        .map_or(PublicNpmTarball::Unrecognized, |(name, version)| {
            PublicNpmTarball::Release { name, version }
        })
}

/// The npm release a tarball URL dependency downloads, when the URL is on the
/// public npm registry. One there that names no package version is refused,
/// since no firewall could check it.
pub fn tarball_url_release(
    dependency: &str,
    url: &str,
) -> Result<Option<(String, String)>, lpm_common::LpmError> {
    match public_npm_tarball(url) {
        PublicNpmTarball::Elsewhere => Ok(None),
        PublicNpmTarball::Release { name, version } => Ok(Some((name, version))),
        PublicNpmTarball::Unrecognized => Err(lpm_common::LpmError::InstallPolicy(format!(
            "the firewall can't check the tarball URL of '{}' ({}): its path names no npm package version; depend on the package by name and version instead",
            lpm_common::sanitize_terminal_inline(dependency),
            lpm_common::safe_url_origin(url),
        ))),
    }
}

fn public_npm_tarball_path(path: &str) -> Option<(String, String)> {
    let path = urlencoding::decode(path).ok()?;
    let (name, file) = path.strip_prefix('/')?.split_once("/-/")?;
    let unscoped = match name.split_once('/') {
        None if !name.starts_with('@') => name,
        Some((scope, unscoped))
            if scope.len() > 1 && scope.starts_with('@') && !unscoped.contains('/') =>
        {
            unscoped
        }
        _ => return None,
    };
    if unscoped.is_empty() || file.contains('/') {
        return None;
    }
    let version = file
        .strip_suffix(".tgz")?
        .strip_prefix(unscoped)?
        .strip_prefix('-')?;
    let canonical = lpm_semver::Version::parse(version)
        .ok()
        .is_some_and(|parsed| parsed.to_string() == version);
    canonical.then(|| (name.to_string(), version.to_string()))
}

pub fn is_lpm_worker_origin(url: &str) -> bool {
    let lower = url.trim_end_matches('/').to_ascii_lowercase();
    matches!(lower.as_str(), "https://lpm.dev")
}

pub fn is_lpm_registry_origin(url: &str, client: &lpm_registry::RegistryClient) -> bool {
    let Ok(candidate) = reqwest::Url::parse(url.trim()) else {
        return false;
    };
    if candidate.query().is_some() || candidate.fragment().is_some() {
        return false;
    }
    if is_lpm_worker_origin(candidate.as_str()) {
        return true;
    }

    let Ok(base) = reqwest::Url::parse(client.base_url().trim()) else {
        return false;
    };
    if candidate.origin().ascii_serialization() != base.origin().ascii_serialization() {
        return false;
    }

    is_root_path(candidate.path()) || is_lpm_npm_proxy_registry_path(candidate.path())
}

fn is_root_path(path: &str) -> bool {
    path.trim_end_matches('/').is_empty()
}

fn is_lpm_npm_proxy_registry_path(path: &str) -> bool {
    path.trim_end_matches('/') == "/api/registry"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lockfile_with_source(source: &str, tarball: Option<&str>) -> lpm_lockfile::Lockfile {
        lpm_lockfile::Lockfile {
            metadata: lpm_lockfile::LockfileMetadata {
                lockfile_version: 2,
                resolved_with: Some("greedy-fusion".into()),
                auto_isolated_peer_conflicts: false,
                scoped_peers: false,
            },
            importers: Default::default(),
            patches: Default::default(),
            catalogs: Default::default(),
            provenance: Default::default(),
            packages: vec![lpm_lockfile::LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "ms".into(),
                version: "2.1.3".into(),
                source: Some(source.into()),
                tarball: tarball.map(str::to_string),
                ..Default::default()
            }],
            workspace_packages: Default::default(),
            root_aliases: Default::default(),
            root_resolutions: Default::default(),
            ambient_peer_installs: Vec::new(),
            removed_peers: Default::default(),
            runtimes: Default::default(),
        }
    }

    fn release(name: &str, version: &str) -> PublicNpmTarball {
        PublicNpmTarball::Release {
            name: name.to_string(),
            version: version.to_string(),
        }
    }

    #[test]
    fn a_public_npm_tarball_url_names_its_package_version() {
        assert_eq!(
            public_npm_tarball("https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"),
            release("left-pad", "1.3.0")
        );
        assert_eq!(
            public_npm_tarball("https://registry.npmjs.com/@babel/core/-/core-7.24.0-rc.1.tgz"),
            release("@babel/core", "7.24.0-rc.1")
        );
        assert_eq!(
            public_npm_tarball("https://registry.npmjs.org/@babel%2fcore/-/core-7.24.0.tgz"),
            release("@babel/core", "7.24.0")
        );
        assert_eq!(
            public_npm_tarball("https://registry.npmjs.org/%40babel%2Fcore/-/core-7.24.0.tgz"),
            release("@babel/core", "7.24.0")
        );
        assert_eq!(
            public_npm_tarball("https://registry.npmjs.org/evil/-/evil-1.0.0.tgz?cache=0"),
            release("evil", "1.0.0")
        );
        assert_eq!(
            public_npm_tarball("https://registry.npmjs.org/a/./b/../../evil/-/evil-1.0.0.tgz"),
            release("evil", "1.0.0")
        );
        for url in [
            "https://registry.yarnpkg.com/evil/-/evil-1.0.0.tgz",
            "https://registry.npmjs.org./evil/-/evil-1.0.0.tgz",
            "https://REGISTRY.NPMJS.ORG/evil/-/evil-1.0.0.tgz",
            "http://registry.npmjs.org/evil/-/evil-1.0.0.tgz",
            "https://registry.npmjs.org:8443/evil/-/evil-1.0.0.tgz",
            "http://registry.npmjs.org:443/evil/-/evil-1.0.0.tgz",
        ] {
            assert_eq!(public_npm_tarball(url), release("evil", "1.0.0"), "{url}");
        }
    }

    #[test]
    fn a_public_npm_url_that_names_no_package_version_is_unrecognized() {
        for url in [
            "https://registry.npmjs.org/evil/-/evil-latest.tgz",
            "https://registry.npmjs.org/evil/-/evil-v1.0.0.tgz",
            "https://registry.npmjs.org/evil/-/evil-1.0.tgz",
            "https://registry.npmjs.org/evil/-/other-1.0.0.tgz",
            "https://registry.npmjs.org/evil/-/evil-1.0.0.tar.gz",
            "https://registry.npmjs.org/evil/-/nested/evil-1.0.0.tgz",
            "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz/-/evil-2.0.0.tgz",
            "https://registry.npmjs.org//evil/-/evil-1.0.0.tgz",
            "https://registry.npmjs.org/@/core/-/core-1.0.0.tgz",
            "https://registry.npmjs.org/@babel/-/-1.0.0.tgz",
            "https://registry.npmjs.org/@babel/core/extra/-/extra-1.0.0.tgz",
            "https://registry.npmjs.org/core/x/-/x-1.0.0.tgz",
            "https://registry.npmjs.org/evil/-/evil-%FF.tgz",
            "https://registry.npmjs.org/evil",
            "https://registry.npmjs.org/",
        ] {
            assert_eq!(
                public_npm_tarball(url),
                PublicNpmTarball::Unrecognized,
                "{url}"
            );
        }
    }

    #[test]
    fn a_tarball_url_off_the_public_npm_registry_is_elsewhere() {
        for url in [
            "https://example.com/evil/-/evil-1.0.0.tgz",
            "https://registry.npmjs.org.example.com/evil/-/evil-1.0.0.tgz",
            "https://registry.npmjs.org../evil/-/evil-1.0.0.tgz",
            "ftp://registry.npmjs.org/evil/-/evil-1.0.0.tgz",
            "file:./evil-1.0.0.tgz",
        ] {
            assert_eq!(
                public_npm_tarball(url),
                PublicNpmTarball::Elsewhere,
                "{url}"
            );
        }
    }

    #[test]
    fn public_npm_origin_recognises_canonical_shapes() {
        assert!(is_public_npm_origin("https://registry.npmjs.org"));
        assert!(is_public_npm_origin("https://registry.npmjs.org/"));
        assert!(is_public_npm_origin("https://registry.npmjs.org:443/"));
        assert!(is_public_npm_origin("https://registry.npmjs.org./"));
        assert!(is_public_npm_origin("https://registry.npmjs.org.:443/"));
        assert!(is_public_npm_origin("https://registry.npmjs.com"));
        assert!(is_public_npm_origin("https://registry.npmjs.com:443/"));
        assert!(is_public_npm_origin("https://registry.npmjs.com./"));
        assert!(is_public_npm_origin("https://registry.yarnpkg.com"));
        assert!(is_public_npm_origin("https://registry.yarnpkg.com/"));
        assert!(is_public_npm_origin("https://registry.yarnpkg.com:443/"));
        assert!(is_public_npm_origin("https://registry.yarnpkg.com./"));
        assert!(is_public_npm_origin("https://REGISTRY.NPMJS.ORG"));
        assert!(is_public_npm_origin("https://REGISTRY.YARNPKG.COM./"));
    }

    #[test]
    fn public_npm_origin_rejects_private_mirrors() {
        assert!(!is_public_npm_origin("https://npm.internal.example.com"));
        assert!(!is_public_npm_origin("https://npm.pkg.github.com"));
        assert!(!is_public_npm_origin("https://verdaccio.local"));
        assert!(!is_public_npm_origin("http://localhost:4873"));
        assert!(!is_public_npm_origin("https://registry.npmjs.org:444"));
        assert!(!is_public_npm_origin("https://registry.npmjs.org../"));
        assert!(!is_public_npm_origin(
            "https://registry.yarnpkg.com.example.com/"
        ));
        assert!(!is_public_npm_origin("http://registry.yarnpkg.com/"));
        assert!(!is_public_npm_origin(""));
    }

    #[test]
    fn lpm_worker_origin_recognises_canonical_registry() {
        assert!(is_lpm_worker_origin("https://lpm.dev"));
        assert!(is_lpm_worker_origin("https://lpm.dev/"));
        assert!(is_lpm_worker_origin("https://LPM.DEV"));
        assert!(!is_lpm_worker_origin("https://npm.internal.example.com"));
    }

    #[test]
    fn lpm_registry_source_recognises_current_base_url_origin() {
        let client = lpm_registry::RegistryClient::new().with_base_url("http://127.0.0.1:4873");
        assert!(is_lpm_registry_origin("http://127.0.0.1:4873", &client));
        assert!(is_lpm_registry_origin(
            "http://127.0.0.1:4873/api/registry",
            &client,
        ));
        assert!(is_lpm_registry_origin(
            "http://127.0.0.1:4873/api/registry/",
            &client,
        ));
        assert!(!is_lpm_registry_origin("http://127.0.0.1:4874", &client,));
    }

    #[test]
    fn lpm_registry_source_rejects_same_origin_custom_registry_paths() {
        let client = lpm_registry::RegistryClient::new().with_base_url("https://lpm.dev");
        for registry in [
            "https://lpm.dev/private-registry",
            "https://lpm.dev/api/registry-private",
            "https://lpm.dev/api/registry?tenant=private",
            "https://lpm.dev/api/registry#private",
        ] {
            assert!(
                !is_lpm_registry_origin(registry, &client),
                "{registry} must not be treated as the lpm.dev npm proxy"
            );
        }
    }

    #[test]
    fn configured_private_npm_registry_is_not_treated_as_lpm_proxy_source() {
        let client = lpm_registry::RegistryClient::new()
            .with_base_url("https://lpm.dev")
            .with_npm_registry_url("https://npm.internal.example.com");
        let lockfile = lockfile_with_source(
            "registry+https://npm.internal.example.com",
            Some("https://npm.internal.example.com/ms/-/ms-2.1.3.tgz"),
        );
        assert_eq!(
            lockfile_npm_metadata_source(
                &LockfileRootIndex::new(Some(&lockfile)),
                "ms",
                "ms",
                &client,
            ),
            None,
        );
    }

    #[test]
    fn configured_lpm_registry_source_with_tarball_uses_proxy_metadata() {
        let client = lpm_registry::RegistryClient::new().with_base_url("http://127.0.0.1:4873");
        let lockfile = lockfile_with_source(
            "registry+http://127.0.0.1:4873/api/registry",
            Some("http://127.0.0.1:4873/api/registry/tarballs/ms/-/ms-2.1.3.tgz"),
        );
        assert_eq!(
            lockfile_npm_metadata_source(
                &LockfileRootIndex::new(Some(&lockfile)),
                "ms",
                "ms",
                &client,
            ),
            Some(NpmMetadataSource::ConfiguredRegistry),
        );
    }

    #[test]
    fn root_metadata_source_uses_the_exact_root_instance_not_a_same_name_transitive() {
        let client = lpm_registry::RegistryClient::new().with_base_url("https://lpm.dev");
        let mut lockfile = lpm_lockfile::Lockfile::new();
        let transitive_id = lpm_common::PackageInstanceId::derive(
            "private-tool",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "transitive/public",
        );
        let root_id = lpm_common::PackageInstanceId::derive(
            "private-tool",
            "3.0.0",
            "registry+https://npm.internal.example.com",
            "root/private",
        );
        lockfile.add_package(lpm_lockfile::LockedPackage {
            name: "private-tool".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            instance_id: Some(transitive_id),
            ..Default::default()
        });
        lockfile.add_package(lpm_lockfile::LockedPackage {
            name: "private-tool".into(),
            version: "3.0.0".into(),
            source: Some("registry+https://npm.internal.example.com".into()),
            instance_id: Some(root_id),
            ..Default::default()
        });
        lockfile.root_resolutions.insert(
            "private-tool-alias".into(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(root_id),
                package: "private-tool".into(),
                version: "3.0.0".into(),
                source: Some("registry+https://npm.internal.example.com".into()),
            },
        );

        assert_eq!(
            lockfile_npm_metadata_source(
                &LockfileRootIndex::new(Some(&lockfile)),
                "private-tool-alias",
                "private-tool",
                &client,
            ),
            None,
            "a private root must not inherit the public source of a same-name transitive"
        );
        assert_eq!(
            LockfileRootIndex::new(Some(&lockfile))
                .root_package("private-tool-alias", "private-tool")
                .and_then(|package| package.instance_id),
            Some(root_id)
        );
    }

    #[test]
    fn root_package_rejects_stale_canonical_target_evidence() {
        let mut lockfile = lpm_lockfile::Lockfile::new();
        let old_id = lpm_common::PackageInstanceId::derive(
            "old-public-tool",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/old-public-tool",
        );
        lockfile.add_package(lpm_lockfile::LockedPackage {
            name: "old-public-tool".to_string(),
            version: "1.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            instance_id: Some(old_id),
            ..Default::default()
        });
        lockfile.root_resolutions.insert(
            "tool".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(old_id),
                package: "old-public-tool".to_string(),
                version: "1.0.0".to_string(),
                source: Some("registry+https://registry.npmjs.org".to_string()),
            },
        );

        assert!(
            LockfileRootIndex::new(Some(&lockfile))
                .root_package("tool", "@company/private-tool")
                .is_none()
        );
    }

    #[test]
    fn modern_lockfile_without_an_exact_root_does_not_select_a_unique_transitive() {
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.add_package(lpm_lockfile::LockedPackage {
            name: "shared-name".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            ..Default::default()
        });

        assert!(
            LockfileRootIndex::new(Some(&lockfile))
                .root_package("shared-name", "shared-name")
                .is_none()
        );
    }

    #[test]
    fn legacy_lockfile_selects_a_unique_package_when_root_resolutions_are_unavailable() {
        let mut lockfile = lockfile_with_source(
            "registry+https://registry.npmjs.org",
            Some("https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"),
        );
        lockfile.metadata.lockfile_version =
            lpm_lockfile::LOCKFILE_VERSION_WITH_ROOT_RESOLUTIONS - 1;

        assert_eq!(
            LockfileRootIndex::new(Some(&lockfile))
                .root_package("ms", "ms")
                .map(|package| package.version.as_str()),
            Some("2.1.3")
        );
    }

    #[test]
    fn legacy_lockfile_with_ambiguous_packages_fails_closed() {
        let mut lockfile = lockfile_with_source(
            "registry+https://registry.npmjs.org",
            Some("https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"),
        );
        lockfile.metadata.lockfile_version =
            lpm_lockfile::LOCKFILE_VERSION_WITH_ROOT_RESOLUTIONS - 1;
        lockfile.add_package(lpm_lockfile::LockedPackage {
            name: "ms".into(),
            version: "3.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            ..Default::default()
        });

        assert!(
            LockfileRootIndex::new(Some(&lockfile))
                .root_package("ms", "ms")
                .is_none()
        );
    }

    #[test]
    fn stale_root_canonical_target_does_not_authorize_a_different_lookup_name() {
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.add_package(lpm_lockfile::LockedPackage {
            name: "old-target".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            ..Default::default()
        });
        lockfile.root_resolutions.insert(
            "alias".into(),
            lpm_lockfile::LockedRootResolution {
                instance_id: None,
                package: "old-target".into(),
                version: "1.0.0".into(),
                source: Some("registry+https://registry.npmjs.org".into()),
            },
        );

        assert!(
            LockfileRootIndex::new(Some(&lockfile))
                .root_package("alias", "new-target")
                .is_none()
        );
    }

    #[test]
    fn modern_lockfile_with_instance_ids_skips_legacy_fallback_maps_and_transitive_instances() {
        let mut lockfile = lpm_lockfile::Lockfile::new();
        let root_id = lpm_common::PackageInstanceId::derive(
            "root-pkg",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/root-pkg",
        );
        let transitive_id = lpm_common::PackageInstanceId::derive(
            "transitive-pkg",
            "2.0.0",
            "registry+https://registry.npmjs.org",
            "transitive/pkg",
        );
        lockfile.add_package(lpm_lockfile::LockedPackage {
            name: "root-pkg".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            instance_id: Some(root_id),
            ..Default::default()
        });
        lockfile.add_package(lpm_lockfile::LockedPackage {
            name: "transitive-pkg".into(),
            version: "2.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            instance_id: Some(transitive_id),
            ..Default::default()
        });
        lockfile.root_resolutions.insert(
            "root-pkg".into(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(root_id),
                package: "root-pkg".into(),
                version: "1.0.0".into(),
                source: Some("registry+https://registry.npmjs.org".into()),
            },
        );

        let index = LockfileRootIndex::new(Some(&lockfile));
        assert_eq!(index.by_instance.len(), 1);
        assert!(index.by_name.is_empty());
        assert!(index.by_name_version.is_empty());
        assert!(index.by_name_version_source.is_empty());
        assert_eq!(
            index
                .root_package("root-pkg", "root-pkg")
                .and_then(|package| package.instance_id),
            Some(root_id)
        );
        assert!(
            index
                .root_package("transitive-pkg", "transitive-pkg")
                .is_none()
        );
    }

    #[test]
    fn classify_distinguishes_recorded_custom_registry_from_missing_source_evidence() {
        let mut lockfile = lpm_lockfile::Lockfile::new();
        let custom_id = lpm_common::PackageInstanceId::derive(
            "@corp/internal",
            "1.0.0",
            "registry+https://npm.corp.internal",
            "root/@corp/internal",
        );
        lockfile.add_package(lpm_lockfile::LockedPackage {
            name: "@corp/internal".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://npm.corp.internal".into()),
            instance_id: Some(custom_id),
            ..Default::default()
        });
        lockfile.root_resolutions.insert(
            "@corp/internal".into(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(custom_id),
                package: "@corp/internal".into(),
                version: "1.0.0".into(),
                source: Some("registry+https://npm.corp.internal".into()),
            },
        );

        let roots = LockfileRootIndex::new(Some(&lockfile));
        let client = lpm_registry::RegistryClient::new();

        assert_eq!(
            classify_lockfile_npm_metadata_source(
                &roots,
                "@corp/internal",
                "@corp/internal",
                &client
            ),
            LockfileNpmMetadataDisposition::Skipped(PrivateSourceSkipKind::RecordedCustomRegistry)
        );
        assert_eq!(
            classify_lockfile_npm_metadata_source(&roots, "unrecorded", "unrecorded", &client),
            LockfileNpmMetadataDisposition::Skipped(PrivateSourceSkipKind::MissingSourceEvidence)
        );

        let mut custom_only = SkippedPrivatePackages::default();
        custom_only.record(
            "@corp/internal".into(),
            PrivateSourceSkipKind::RecordedCustomRegistry,
        );
        assert!(custom_only.reason().contains("custom or private registry"));
        assert!(!custom_only.reason().contains("Run `lpm install`"));
        assert!(
            custom_only
                .requested_upgrade_error()
                .contains("custom or private registry")
        );

        let mut missing_only = SkippedPrivatePackages::default();
        missing_only.record(
            "unrecorded".into(),
            PrivateSourceSkipKind::MissingSourceEvidence,
        );
        assert!(missing_only.reason().contains("Run `lpm install`"));
    }
}
