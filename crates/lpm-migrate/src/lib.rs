//! Lockfile migration from npm/yarn/pnpm/bun to LPM.
//!
//! Parses foreign lockfiles into a common intermediate (`MigratedPackage`),
//! then converts to `lpm_lockfile::Lockfile` for writing.
//!
//! The converted lockfile uses the newest schema that does not require
//! LPM-specific package-instance identities. A mutable `lpm install`
//! resolves those identities and writes the current lockfile schema.

pub mod backup;
pub mod bun;
pub mod ci;
pub mod detect;
pub mod normalize;
pub mod npm;
pub mod pnpm;
mod registry_config;
pub mod turbo;
pub mod validate;
pub mod yarn;

use lpm_common::LpmError;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::marker::PhantomData;
use std::ops::Deref;
use std::path::Path;

/// The `resolved-with` a lockfile `lpm migrate` writes records. No install
/// replays such a lockfile; the next one resolves every package again.
pub const MIGRATED_LOCKFILE_RESOLVER: &str = "migrate";

/// Maximum accepted size of a foreign lockfile snapshot.
pub const FOREIGN_LOCKFILE_SIZE_CAP_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum number of packages accepted from a foreign lockfile.
pub const MAX_PACKAGES: usize = 200_000;

trait MapStorage: Sized {
    type Key;
    type Value;

    fn with_capacity(capacity: usize) -> Self;
    fn insert(&mut self, key: Self::Key, value: Self::Value);
}

impl<K, V> MapStorage for HashMap<K, V>
where
    K: Eq + Hash,
{
    type Key = K;
    type Value = V;

    fn with_capacity(capacity: usize) -> Self {
        Self::with_capacity(capacity)
    }

    fn insert(&mut self, key: K, value: V) {
        HashMap::insert(self, key, value);
    }
}

/// Insertion-ordered map preserving first-seen key order with last-write-wins
/// value updates, matching `serde_json::Map` under `preserve_order`.
pub(crate) struct OrderedMap<K, V> {
    entries: Vec<(K, V)>,
    index: HashMap<K, usize>,
}

impl<K, V> OrderedMap<K, V> {
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn iter(&self) -> std::slice::Iter<'_, (K, V)> {
        self.entries.iter()
    }
}

impl<K, V> MapStorage for OrderedMap<K, V>
where
    K: Eq + Hash + Clone,
{
    type Key = K;
    type Value = V;

    fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
            index: HashMap::with_capacity(capacity),
        }
    }

    fn insert(&mut self, key: K, value: V) {
        if let Some(&slot) = self.index.get(&key) {
            self.entries[slot].1 = value;
        } else {
            let slot = self.entries.len();
            self.index.insert(key.clone(), slot);
            self.entries.push((key, value));
        }
    }
}

pub(crate) struct BoundedMap<M, const LIMIT: usize>(M);

impl<M, const LIMIT: usize> Default for BoundedMap<M, LIMIT>
where
    M: MapStorage,
{
    fn default() -> Self {
        Self(M::with_capacity(0))
    }
}

impl<M, const LIMIT: usize> Deref for BoundedMap<M, LIMIT> {
    type Target = M;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<'de, M, const LIMIT: usize> Deserialize<'de> for BoundedMap<M, LIMIT>
where
    M: MapStorage,
    M::Key: Deserialize<'de>,
    M::Value: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BoundedMapVisitor<M, const LIMIT: usize>(PhantomData<M>);

        impl<'de, M, const LIMIT: usize> Visitor<'de> for BoundedMapVisitor<M, LIMIT>
        where
            M: MapStorage,
            M::Key: Deserialize<'de>,
            M::Value: Deserialize<'de>,
        {
            type Value = BoundedMap<M, LIMIT>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "a package map with at most {LIMIT} entries")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let capacity = access.size_hint().unwrap_or(0).min(LIMIT);
                let mut map = M::with_capacity(capacity);
                let mut entry_count = 0usize;
                while let Some(key) = access.next_key()? {
                    if entry_count == LIMIT {
                        return Err(<A::Error as serde::de::Error>::custom(format!(
                            "package map exceeds the {LIMIT}-entry limit"
                        )));
                    }
                    let value = access.next_value()?;
                    map.insert(key, value);
                    entry_count += 1;
                }
                Ok(BoundedMap(map))
            }
        }

        deserializer.deserialize_map(BoundedMapVisitor::<M, LIMIT>(PhantomData))
    }
}

/// Common intermediate for all foreign lockfile formats.
/// Every parser normalizes its format into this structure.
#[derive(Debug, Clone, PartialEq)]
pub struct MigratedPackage {
    /// Exact package-manager instance key when the source format distinguishes
    /// multiple installed instances with the same name and version.
    pub lockfile_key: Option<String>,
    /// Package name (e.g., "express", "@scope/name").
    pub name: String,
    /// Exact resolved version.
    pub version: String,
    /// Tarball download URL (if available).
    pub resolved: Option<String>,
    /// SRI integrity hash (e.g., "sha512-...").
    pub integrity: Option<String>,
    /// Direct dependencies: (name, exact_version).
    pub dependencies: Vec<(String, String)>,
    /// Whether this is an optional dependency.
    pub is_optional: bool,
    /// Whether this is a dev dependency.
    pub is_dev: bool,
    /// The name the package is published under, when it's installed under
    /// another: the target of an npm alias, or the name a tarball's own
    /// manifest gives. `None` when it's [`Self::name`].
    pub published_as: Option<String>,
    /// Where the source package manager fetched the package from.
    pub fetched_from: FetchedFrom,
}

impl MigratedPackage {
    /// The name the package is published under.
    #[inline]
    pub fn published_name(&self) -> &str {
        self.published_as.as_deref().unwrap_or(&self.name)
    }

    /// The name the package is published under on its registry, or `None`
    /// for a package fetched from its dependency spec.
    #[inline]
    pub fn registry_name(&self) -> Option<&str> {
        match self.fetched_from {
            FetchedFrom::Registry => Some(self.published_name()),
            FetchedFrom::DependencySpec => None,
        }
    }
}

/// Where a package manager fetched a package from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FetchedFrom {
    /// A registry.
    #[default]
    Registry,
    /// The tarball URL or Git host a dependency spec names. LPM fetches the
    /// package from that spec too, so no registry routes it.
    DependencySpec,
}

/// A migrated package that the source package manager fetched from a
/// registry other than npm's and LPM's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomRegistryPackage {
    /// The name the package is published under on that registry.
    pub name: String,
    pub version: String,
    /// The tarball URL, without credentials, query or fragment: where the
    /// lockfile says the package came from or, for a lockfile that records
    /// none, where the package manager's registry configuration placed it.
    /// A configured registry LPM can't read as a URL is described by where
    /// it's set instead, never by its value.
    pub tarball_url: String,
    /// How to name where the package came from in messages and JSON: the
    /// tarball URL, or, when that URL holds values expanded from environment
    /// variables, the setting that configures its registry.
    pub shown_as: String,
}

/// Detected source package manager.
#[derive(Debug, Clone, PartialEq)]
pub struct DetectedSource {
    /// Which package manager.
    pub kind: SourceKind,
    /// Path to the lockfile.
    pub path: std::path::PathBuf,
    /// Lockfile format version (e.g., 2, 3 for npm; 1 for yarn v1).
    pub version: u32,
}

/// A selected foreign lockfile before its format version is decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedLockfile {
    pub kind: SourceKind,
    pub path: std::path::PathBuf,
}

/// Package manager type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    Npm,
    Yarn,
    Pnpm,
    Bun,
}

/// Read one bounded, immutable foreign-lockfile snapshot.
pub fn read_lockfile_snapshot(path: &Path) -> Result<String, LpmError> {
    lpm_common::read_text_file_capped(path, FOREIGN_LOCKFILE_SIZE_CAP_BYTES).map_err(|error| {
        bounded_read_error(
            format_args!("failed to read foreign lockfile {}", path.display()),
            error,
        )
    })
}

/// Convert a bounded read failure into an error that keeps `context`. A file
/// over its size limit is a migration limit, not an I/O failure; every other
/// failure is I/O and keeps the operating system's error kind.
pub fn bounded_read_error(
    context: impl fmt::Display,
    error: lpm_common::BoundedReadError,
) -> LpmError {
    let message = format!("{context}: {error}");
    if matches!(error, lpm_common::BoundedReadError::TooLarge { .. }) {
        LpmError::Migrate(message)
    } else {
        LpmError::Io(std::io::Error::new(error.kind(), message))
    }
}

/// Reject a foreign lockfile before a parser or converter consumes it.
pub fn ensure_lockfile_size(path: &Path) -> Result<(), LpmError> {
    let metadata = std::fs::metadata(path).map_err(LpmError::Io)?;
    if metadata.len() > FOREIGN_LOCKFILE_SIZE_CAP_BYTES {
        return Err(LpmError::Migrate(format!(
            "foreign lockfile {} is {} bytes, exceeding the {} byte limit",
            path.display(),
            metadata.len(),
            FOREIGN_LOCKFILE_SIZE_CAP_BYTES
        )));
    }
    Ok(())
}

pub(crate) fn enforce_package_limit(package_count: usize) -> Result<(), LpmError> {
    if package_count > MAX_PACKAGES {
        return Err(LpmError::Migrate(format!(
            "lockfile contains {package_count} packages (max: {MAX_PACKAGES}). This may indicate a corrupt lockfile."
        )));
    }
    Ok(())
}

impl std::fmt::Display for SourceKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SourceKind::Npm => write!(f, "npm"),
            SourceKind::Yarn => write!(f, "yarn"),
            SourceKind::Pnpm => write!(f, "pnpm"),
            SourceKind::Bun => write!(f, "bun"),
        }
    }
}

/// Direct dependency version pins keyed by importer path relative to the
/// project root (`"."` for the root manifest, `"packages/a"` for a member),
/// then by local dependency name -> exact semver version.
pub type DirectImporterPins =
    std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>;

/// Relative path under the project root where `lpm migrate` persists direct
/// per-importer version pins until the first `lpm install` succeeds or rollback runs.
pub const MIGRATE_PINS_REL_PATH: &str = ".lpm/migrate-pins.json";

/// Maximum serialized size accepted when writing or reading `.lpm/migrate-pins.json`.
pub const MIGRATE_PINS_MAX_BYTES: u64 = lpm_common::CONFIG_FILE_SIZE_CAP_BYTES;

/// Persist direct per-importer pins under `.lpm/migrate-pins.json`.
pub fn write_migrate_pins(project_root: &Path, pins: &DirectImporterPins) -> Result<(), LpmError> {
    if pins.is_empty() {
        remove_migrate_pins(project_root);
        return Ok(());
    }
    let bytes = serde_json::to_vec_pretty(pins)?;
    if bytes.len() as u64 > MIGRATE_PINS_MAX_BYTES {
        return Err(LpmError::Migrate(format!(
            "direct migration pin map is {} bytes, exceeding the {} byte limit",
            bytes.len(),
            MIGRATE_PINS_MAX_BYTES
        )));
    }
    lpm_common::ensure_project_state_dir(project_root)?;
    let path = project_root.join(MIGRATE_PINS_REL_PATH);
    lpm_common::write_file_atomic(&path, &bytes).map_err(LpmError::Io)
}

/// Read persisted direct per-importer pins from `.lpm/migrate-pins.json`, if present.
pub fn read_migrate_pins(project_root: &Path) -> Option<DirectImporterPins> {
    let path = project_root.join(MIGRATE_PINS_REL_PATH);
    let content = lpm_common::read_text_file_capped(&path, MIGRATE_PINS_MAX_BYTES).ok()?;
    serde_json::from_str(&content).ok()
}

/// Remove `.lpm/migrate-pins.json` after a successful install or migration rollback.
pub fn remove_migrate_pins(project_root: &Path) {
    let _ = std::fs::remove_file(project_root.join(MIGRATE_PINS_REL_PATH));
}

/// Result of a migration.
#[derive(Debug)]
pub struct MigrateResult {
    /// The converted lockfile.
    pub lockfile: lpm_lockfile::Lockfile,
    /// Detected source.
    pub source: DetectedSource,
    /// Total packages migrated.
    pub package_count: usize,
    /// Packages with integrity hashes preserved.
    pub integrity_count: usize,
    /// Warnings generated during migration.
    pub warnings: Vec<String>,
    /// Packages skipped (workspace links, git deps, etc.).
    pub skipped: Vec<SkippedPackage>,
    /// Number of workspace members detected (0 = not a monorepo).
    pub workspace_members: usize,
    /// Migrated packages the source package manager fetched from a registry
    /// other than npm's and LPM's, which LPM must still fetch them from.
    pub custom_registry_packages: Vec<CustomRegistryPackage>,
    /// Direct per-importer locked versions preserved across shared-name conflicts.
    pub direct_pins: DirectImporterPins,
}

/// A package that was skipped during migration.
#[derive(Debug, Clone)]
pub struct SkippedPackage {
    pub name: String,
    pub reason: String,
}

/// Names each registry whose URL holds values expanded from environment
/// variables by the setting that configures it, and records only its origin
/// in the lockfile, so no token those values carry is printed or committed.
fn keep_expanded_registries_unshown(
    lockfile: &mut lpm_lockfile::Lockfile,
    custom_registry_packages: &mut [CustomRegistryPackage],
    expanded: &HashMap<(String, String), String>,
) {
    let mut by_name: HashMap<&str, HashMap<&str, &str>> = HashMap::new();
    for ((name, version), shown) in expanded {
        by_name
            .entry(name.as_str())
            .or_default()
            .insert(version.as_str(), shown.as_str());
    }
    let shown_for = |name: &str, version: &str| {
        by_name
            .get(name)
            .and_then(|versions| versions.get(version))
            .copied()
    };
    for package in custom_registry_packages.iter_mut() {
        if let Some(shown) = shown_for(&package.name, &package.version) {
            package.shown_as = shown.to_owned();
        }
    }
    for package in &mut lockfile.packages {
        if shown_for(&package.name, &package.version).is_none() {
            continue;
        }
        let origin = package
            .source
            .as_deref()
            .and_then(|source| source.strip_prefix("registry+"))
            .and_then(|base| url::Url::parse(base).ok())
            .map(|base| format!("registry+{}/", base.origin().ascii_serialization()));
        if let Some(origin) = origin {
            package.source = Some(origin);
        }
    }
}

/// Run the full migration pipeline: detect → parse → normalize → validate.
///
/// Does NOT write files — caller decides what to do with the result.
pub fn migrate(project_dir: &Path) -> Result<MigrateResult, LpmError> {
    migrate_with_workspace_members(project_dir, None)
}

/// Run the full migration pipeline, optionally reusing a precomputed workspace
/// member count when the caller has already discovered the workspace under lock.
pub fn migrate_with_workspace_members(
    project_dir: &Path,
    known_workspace_members: Option<usize>,
) -> Result<MigrateResult, LpmError> {
    let selected = detect::detect_lockfile(project_dir)?.ok_or_else(|| LpmError::NotFound(
        "no lockfile found. Expected npm-shrinkwrap.json, package-lock.json, yarn.lock, pnpm-lock.yaml, bun.lockb, or bun.lock".into(),
    ))?;
    migrate_selected_lockfile_with_workspace_members(
        project_dir,
        selected,
        None,
        known_workspace_members,
    )
}

/// In-memory foreign lockfile payload used by `--dry-run` when reading a
/// lockfile that was moved into `.lpm/migrate-backup/` without mutating disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockfileSnapshotOverride {
    Text(String),
    Binary(Vec<u8>),
}

/// Migrate a specifically selected foreign lockfile, optionally parsing from an
/// in-memory `snapshot_override` (used by `--dry-run` when the source lockfile
/// was moved into `.lpm/migrate-backup/`).
pub fn migrate_selected_lockfile_with_workspace_members(
    project_dir: &Path,
    selected: DetectedLockfile,
    snapshot_override: Option<LockfileSnapshotOverride>,
    known_workspace_members: Option<usize>,
) -> Result<MigrateResult, LpmError> {
    let mut yarn_berry = false;
    let mut direct_pins = DirectImporterPins::new();
    let mut bun_platforms: std::collections::BTreeMap<(String, String), bun::BunPackagePlatform> =
        std::collections::BTreeMap::new();
    let (version, mut packages) = match snapshot_override {
        Some(LockfileSnapshotOverride::Binary(bytes)) => (0, bun::parse_binary_bytes(&bytes)?),
        None if selected.kind == SourceKind::Bun
            && selected
                .path
                .extension()
                .is_some_and(|extension| extension == "lockb") =>
        {
            (0, bun::parse_selected(&selected.path)?)
        }
        other => {
            let snapshot = match other {
                Some(LockfileSnapshotOverride::Text(text)) => text,
                Some(LockfileSnapshotOverride::Binary(_)) => unreachable!(),
                None => read_lockfile_snapshot(&selected.path)?,
            };
            if selected.kind == SourceKind::Npm {
                let parsed = npm::parse_snapshot(&snapshot)?;
                direct_pins = parsed.direct_pins;
                (parsed.version, parsed.packages)
            } else {
                let version = detect::snapshot_version(&snapshot, &selected.path, selected.kind)?;
                let packages = match selected.kind {
                    SourceKind::Yarn => {
                        let parsed = yarn::parse_str_with_pins(&snapshot, project_dir)?;
                        yarn_berry = parsed.is_berry;
                        direct_pins = parsed.direct_pins;
                        parsed.packages
                    }
                    SourceKind::Pnpm => {
                        let parsed = pnpm::parse_str_with_pins(&snapshot)?;
                        direct_pins = parsed.direct_pins;
                        parsed.packages
                    }
                    SourceKind::Bun => {
                        let parsed = bun::parse_json_str_with_metadata(&snapshot)?;
                        direct_pins = parsed.direct_pins;
                        bun_platforms = parsed.platform_constraints;
                        parsed.packages
                    }
                    SourceKind::Npm => unreachable!("npm snapshot was parsed above"),
                };
                (version, packages)
            }
        }
    };
    let source = DetectedSource {
        kind: selected.kind,
        path: selected.path,
        version,
    };

    // Guard against corrupt/malicious lockfiles with excessive entries
    enforce_package_limit(packages.len())?;

    // For yarn v1: mark dev/optional from package.json (yarn doesn't encode this per-entry)
    if source.kind == SourceKind::Yarn
        && let Some((dev_deps, optional_deps)) = read_dep_sets(project_dir)
    {
        normalize::mark_dev_optional(&mut packages, &dev_deps, &optional_deps);
    }

    // Detect workspace members unless already discovered by the caller.
    let workspace_members = match known_workspace_members {
        Some(count) => count,
        None => detect_workspace_members(project_dir)?,
    };

    // Yarn v1 and npm record a URL for every registry package, and pnpm
    // takes its registries from `.npmrc`, as LPM does.
    let configured = match source.kind {
        SourceKind::Yarn if yarn_berry => {
            registry_config::ConfiguredRegistries::yarn_berry(project_dir)?
        }
        SourceKind::Bun => registry_config::ConfiguredRegistries::bun(project_dir)?,
        SourceKind::Yarn | SourceKind::Npm | SourceKind::Pnpm => None,
    };
    let registry_config::Placement {
        unreadable: unreadable_registries,
        expanded,
    } = configured
        .map(|registries| registry_config::place_unrecorded(&mut packages, &registries))
        .unwrap_or_default();

    // Normalize to LPM lockfile
    let (mut lockfile, skipped, mut custom_registry_packages) =
        normalize::to_lockfile_with_registries(packages)?;
    if !bun_platforms.is_empty() {
        for package in &mut lockfile.packages {
            if let Some(platform) =
                bun_platforms.get(&(package.name.clone(), package.version.clone()))
            {
                package.os = platform.os.clone();
                package.cpu = platform.cpu.clone();
            }
        }
    }
    if !expanded.is_empty() {
        keep_expanded_registries_unshown(&mut lockfile, &mut custom_registry_packages, &expanded);
    }
    if !unreadable_registries.is_empty() {
        let locked: std::collections::HashSet<(&str, &str)> = lockfile
            .packages
            .iter()
            .map(|package| (package.name.as_str(), package.version.as_str()))
            .collect();
        custom_registry_packages.extend(
            unreadable_registries.into_iter().filter(|package| {
                locked.contains(&(package.name.as_str(), package.version.as_str()))
            }),
        );
    }

    // Validate against the lockfile writer schema so dry-run agrees with real writes.
    lockfile.stream_to_toml(|_| {}).map_err(|error| {
        LpmError::Migrate(format!("migrated lockfile failed validation: {error}"))
    })?;

    // Validate
    let warnings = validate::validate(&lockfile, project_dir);

    let integrity_count = lockfile
        .packages
        .iter()
        .filter(|p| p.integrity.is_some())
        .count();

    Ok(MigrateResult {
        package_count: lockfile.packages.len(),
        integrity_count,
        lockfile,
        source,
        warnings,
        skipped,
        workspace_members,
        custom_registry_packages,
        direct_pins,
    })
}

/// Read devDependencies and optionalDependencies from package.json.
fn read_dep_sets(
    project_dir: &Path,
) -> Option<(
    std::collections::HashSet<String>,
    std::collections::HashSet<String>,
)> {
    let content = lpm_common::read_text_file_capped(
        &project_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .ok()?;
    let json: serde_json::Value =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&content)).ok()?;

    let dev_deps = json
        .get("devDependencies")
        .and_then(|d| d.as_object())
        .map(|d| d.keys().cloned().collect())
        .unwrap_or_default();

    let optional_deps = json
        .get("optionalDependencies")
        .and_then(|d| d.as_object())
        .map(|d| d.keys().cloned().collect())
        .unwrap_or_default();

    Some((dev_deps, optional_deps))
}

/// Detect how many workspace members exist in the project.
fn detect_workspace_members(project_dir: &Path) -> Result<usize, LpmError> {
    let workspace = lpm_workspace::discover_workspace(project_dir)
        .map_err(|error| LpmError::Workspace(error.to_string()))?;
    Ok(workspace
        .filter(|workspace| workspace.root == project_dir)
        .map_or(0, |workspace| workspace.members.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn an_oversized_snapshot_is_a_migration_limit_and_other_read_failures_are_io() {
        let dir = tempfile::tempdir().unwrap();
        let oversized = dir.path().join("package-lock.json");
        fs::write(&oversized, vec![b' '; 8]).unwrap();
        let too_large = lpm_common::read_text_file_capped(&oversized, 4).unwrap_err();
        assert!(matches!(
            bounded_read_error("failed to read foreign lockfile", too_large),
            LpmError::Migrate(message) if message.starts_with("failed to read foreign lockfile: ")
        ));

        let missing = dir.path().join("yarn.lock");
        let not_found = lpm_common::read_text_file_capped(&missing, 4).unwrap_err();
        match bounded_read_error("failed to read foreign lockfile", not_found) {
            LpmError::Io(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
                assert!(
                    error
                        .to_string()
                        .starts_with("failed to read foreign lockfile: "),
                    "{error}"
                );
            }
            other => panic!("a missing snapshot must be an I/O error: {other:?}"),
        }
    }

    #[test]
    fn dependency_sets_are_read_from_a_package_json_with_a_byte_order_mark() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            "\u{FEFF}{\"devDependencies\": {\"vitest\": \"^3.0.0\"}}",
        )
        .unwrap();
        let (dev_deps, optional_deps) = read_dep_sets(dir.path()).unwrap();
        assert!(dev_deps.contains("vitest"));
        assert!(optional_deps.is_empty());
    }

    #[test]
    fn workspace_detection_npm_workspaces() {
        let dir = tempfile::tempdir().unwrap();
        // Create workspace structure
        fs::write(
            dir.path().join("package.json"),
            r#"{"workspaces": ["packages/*"]}"#,
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("packages/a")).unwrap();
        fs::write(
            dir.path().join("packages/a/package.json"),
            r#"{"name": "a"}"#,
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("packages/b")).unwrap();
        fs::write(
            dir.path().join("packages/b/package.json"),
            r#"{"name": "b"}"#,
        )
        .unwrap();

        assert_eq!(detect_workspace_members(dir.path()).unwrap(), 2);
    }

    #[test]
    fn workspace_detection_pnpm_workspace_yaml() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), r#"{"name": "root"}"#).unwrap();
        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - 'apps/*'\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("apps/web")).unwrap();
        fs::write(
            dir.path().join("apps/web/package.json"),
            r#"{"name": "web"}"#,
        )
        .unwrap();

        assert_eq!(detect_workspace_members(dir.path()).unwrap(), 1);
    }

    #[test]
    fn workspace_detection_no_workspaces() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name": "single-package"}"#,
        )
        .unwrap();

        assert_eq!(detect_workspace_members(dir.path()).unwrap(), 0);
    }

    #[test]
    fn workspace_detection_yarn_object_form() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"workspaces": {"packages": ["libs/*"]}}"#,
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("libs/utils")).unwrap();
        fs::write(
            dir.path().join("libs/utils/package.json"),
            r#"{"name": "utils"}"#,
        )
        .unwrap();

        assert_eq!(detect_workspace_members(dir.path()).unwrap(), 1);
    }

    #[test]
    fn migrate_result_includes_workspace_members() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies": {"ms": "2.1.3"}}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("package-lock.json"),
            r#"{
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"ms": "2.1.3"}},
                    "node_modules/ms": {
                        "version": "2.1.3",
                        "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
                        "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                    }
                }
            }"#,
        )
        .unwrap();

        let result = migrate(dir.path()).unwrap();
        assert_eq!(result.workspace_members, 0);
        assert_eq!(result.package_count, 1);
    }

    #[test]
    fn foreign_lockfile_snapshot_rejects_file_over_size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("package-lock.json");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(FOREIGN_LOCKFILE_SIZE_CAP_BYTES + 1).unwrap();

        let error = read_lockfile_snapshot(&path).unwrap_err();

        assert!(error.to_string().contains("exceeds"));
    }

    #[test]
    fn binary_foreign_lockfile_rejects_file_over_size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bun.lockb");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(FOREIGN_LOCKFILE_SIZE_CAP_BYTES + 1).unwrap();

        let error = ensure_lockfile_size(&path).unwrap_err();

        assert!(error.to_string().contains("exceeding"));
    }

    #[test]
    fn migrate_rejects_lockfile_that_fails_schema_validation() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies": {"ms": "2.1.3"}}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("package-lock.json"),
            r#"{
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"ms": "2.1.3"}},
                    "node_modules/ms": {
                        "version": "2.1.3",
                        "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
                        "integrity": "not-a-valid-sri-digest"
                    }
                }
            }"#,
        )
        .unwrap();

        let err = migrate(dir.path()).unwrap_err();
        assert!(
            err.to_string().contains("integrity") || err.to_string().contains("validation"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn direct_pins_preserve_per_importer_versions_across_shared_name_conflicts() {
        let valid_sri = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let npm_dir = tempfile::tempdir().unwrap();
        fs::write(
            npm_dir.path().join("package.json"),
            r#"{"dependencies": {"ms": "^2.1.0", "debug": "^4.3.4"}}"#,
        )
        .unwrap();
        fs::write(
            npm_dir.path().join("package-lock.json"),
            format!(
                r#"{{
  "lockfileVersion": 3,
  "packages": {{
    "": {{ "dependencies": {{ "ms": "^2.1.0", "debug": "^4.3.4" }} }},
    "node_modules/ms": {{ "version": "2.1.1", "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.1.tgz", "integrity": "{valid_sri}" }},
    "node_modules/debug": {{ "version": "4.3.4", "resolved": "https://registry.npmjs.org/debug/-/debug-4.3.4.tgz", "integrity": "{valid_sri}", "dependencies": {{ "ms": "^2.1.2" }} }},
    "node_modules/debug/node_modules/ms": {{ "version": "2.1.2", "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.2.tgz", "integrity": "{valid_sri}" }}
  }}
}}"#
            ),
        )
        .unwrap();
        let npm_res = migrate(npm_dir.path()).unwrap();
        assert_eq!(
            npm_res
                .direct_pins
                .get(".")
                .and_then(|m| m.get("ms"))
                .map(String::as_str),
            Some("2.1.1")
        );

        let pnpm_yaml = format!(
            r#"
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      ms: {{ specifier: ^2.1.0, version: 2.1.1 }}
  packages/app:
    dependencies:
      ms: {{ specifier: ^2.1.0, version: 2.1.2 }}
packages:
  ms@2.1.1: {{ resolution: {{ integrity: {valid_sri} }} }}
  ms@2.1.2: {{ resolution: {{ integrity: {valid_sri} }} }}
snapshots:
  ms@2.1.1: {{}}
  ms@2.1.2: {{}}
"#
        );
        let pnpm_pins = pnpm::extract_direct_pins(&pnpm_yaml);
        assert_eq!(
            pnpm_pins
                .get(".")
                .and_then(|m| m.get("ms"))
                .map(String::as_str),
            Some("2.1.1")
        );
        assert_eq!(
            pnpm_pins
                .get("packages/app")
                .and_then(|m| m.get("ms"))
                .map(String::as_str),
            Some("2.1.2")
        );

        let bun_json = format!(
            r#"{{
  "lockfileVersion": 1,
  "workspaces": {{
    "": {{ "dependencies": {{ "ms": "^2.1.0" }} }},
    "packages/app": {{ "dependencies": {{ "ms": "^2.1.2" }} }}
  }},
  "packages": {{
    "ms": ["ms@2.1.1", "", {{}}, "{valid_sri}"],
    "packages/app/ms": ["ms@2.1.2", "", {{}}, "{valid_sri}"]
  }}
}}"#
        );
        let bun_pins = bun::extract_direct_pins(&bun_json);
        assert_eq!(
            bun_pins
                .get(".")
                .and_then(|m| m.get("ms"))
                .map(String::as_str),
            Some("2.1.1")
        );
        assert_eq!(
            bun_pins
                .get("packages/app")
                .and_then(|m| m.get("ms"))
                .map(String::as_str),
            Some("2.1.2")
        );
    }
}
