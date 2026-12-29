//! The integrity a lockfile recorded for each package version, Git commit,
//! or remote tarball URL.
//!
//! When an install cannot replay the existing `lpm.lock` directly (for example
//! after `lpm migrate`, or after adding, removing, or editing a dependency),
//! the fresh resolution must still hold every unchanged package identity to the
//! integrity hash already recorded in `lpm.lock` before any bytes are accepted.

use super::package::{InstallPackage, install_pkg_key};
use lpm_common::integrity::{HashAlgorithm, sri_hashes};
use lpm_common::{LpmError, SriComparison, compare_sri};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

/// How much of a lockfile [`LockedIntegrities::detect`] reads to find the
/// resolver its `[metadata]` table records.
const LOCKFILE_HEAD_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LockedIntegrityOrigin {
    /// Lockfile written by `lpm migrate` (`resolved-with = "migrate"`).
    #[default]
    Migrated,
    /// Lockfile written by LPM's own installer (any readable schema).
    Recorded,
}

#[derive(Debug, Default)]
pub struct LockedIntegrities {
    origin: LockedIntegrityOrigin,
    /// The recorded integrity of each registry package, by canonical name,
    /// then version.
    by_name: HashMap<String, HashMap<String, String>>,
    /// The recorded integrities of packages fetched from a remote tarball URL.
    /// For `Migrated` lockfiles, keyed without credentials, query or fragment
    /// (URLs differing only by query share a key). For `Recorded` lockfiles,
    /// query strings are preserved so distinct URLs stay distinct.
    by_tarball: HashMap<String, Vec<String>>,
    /// The recorded integrity of each GitHub / Git dependency, keyed by
    /// canonical `git+https://...#<commit>` identity without credentials.
    by_git: HashMap<String, String>,
}

/// Additional SRI pins that must ALSO be verified against downloaded bytes
/// when a locked hash and a newly resolved hash share no common algorithm
/// (e.g. locked `sha1` vs registry `sha512`). Empty on normal installs.
#[derive(Debug, Default)]
pub(super) struct AlsoVerifyIntegrities {
    by_package: HashMap<String, Vec<String>>,
}

impl AlsoVerifyIntegrities {
    pub(super) fn is_empty(&self) -> bool {
        self.by_package.is_empty()
    }

    pub(super) fn insert(&mut self, key: String, pin: String) {
        let entry = self.by_package.entry(key).or_default();
        if !entry.iter().any(|existing| existing == &pin) {
            entry.push(pin);
        }
    }

    pub(super) fn into_map(self) -> HashMap<String, Vec<String>> {
        self.by_package
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static DETECTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How a resolved package's integrity relates to the pin recorded in `lpm.lock`.
enum PinHold {
    /// No lockfile pin applies, or the resolved integrity is already contained
    /// in the locked pin at the same strongest algorithm.
    Keep,
    /// Hold the package to `pin` (replacing the resolved integrity).
    /// `restorable_signed_weaker` is `true` only when the resolved integrity is
    /// a strictly weaker single-digest hash (never same-strongest widening).
    Hold {
        pin: String,
        restorable_signed_weaker: bool,
    },
    /// Keep the resolved integrity for fetch, and also require downloaded bytes
    /// to match `extra_pin`. `is_strict_upgrade` is `true` only when the
    /// resolved integrity's strongest algorithm is strictly stronger than the
    /// locked pin's strongest algorithm.
    AlsoVerify {
        extra_pin: String,
        is_strict_upgrade: bool,
    },
}

impl LockedIntegrities {
    /// The integrities in the lockfile `lpm migrate` wrote at `root`, or
    /// `None` when `root` holds no lockfile, another one, or one with no
    /// integrities.
    pub fn detect(root: &Path) -> Result<Option<Arc<Self>>, LpmError> {
        #[cfg(test)]
        DETECTIONS.set(DETECTIONS.get() + 1);
        let path = root.join(lpm_lockfile::LOCKFILE_NAME);
        let marker = format!(
            "resolved-with = \"{}\"",
            lpm_migrate::MIGRATED_LOCKFILE_RESOLVER
        );
        let unreadable = |error: &dyn std::fmt::Display| {
            LpmError::Io(std::io::Error::other(format!(
                "can't read {}: {error}",
                path.display()
            )))
        };
        // The `[metadata]` table that records the resolver comes first, so
        // the head of the file settles nearly every install without reading
        // the rest.
        let mut head = Vec::with_capacity(LOCKFILE_HEAD_BYTES);
        match lpm_common::open_regular_file_nonblocking(&path) {
            Ok((file, _)) => {
                use std::io::Read as _;
                file.take(LOCKFILE_HEAD_BYTES as u64)
                    .read_to_end(&mut head)
                    .map_err(|error| unreadable(&error))?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(unreadable(&error)),
        }
        if !head
            .windows(marker.len())
            .any(|window| window == marker.as_bytes())
        {
            return Ok(None);
        }
        let (content, _) = lpm_common::read_text_regular_file_capped_with_metadata(
            &path,
            lpm_lockfile::TOML_LOCKFILE_SIZE_CAP_BYTES,
        )
        .map_err(|error| unreadable(&error))?;
        // Install would otherwise resolve again with nothing held to the
        // recorded integrities, as after a merge left conflict markers.
        let lockfile = lpm_lockfile::Lockfile::from_toml_shared(&content).map_err(|error| {
            LpmError::Lockfile(format!(
                "{} was written by `lpm migrate`, but it can't be read: {error}. Fix the file, \
                 or restore the original lockfile with `lpm migrate --rollback` and migrate \
                 again.",
                path.display()
            ))
        })?;
        if lockfile.metadata.resolved_with.as_deref()
            != Some(lpm_migrate::MIGRATED_LOCKFILE_RESOLVER)
        {
            return Ok(None);
        }
        Self::recorded(&lockfile)
    }

    #[inline]
    pub fn is_migrated(&self) -> bool {
        self.origin == LockedIntegrityOrigin::Migrated
    }

    pub(super) fn recorded(
        lockfile: &lpm_lockfile::Lockfile,
    ) -> Result<Option<Arc<Self>>, LpmError> {
        let integrities =
            Self::from_lockfile_with_origin(lockfile, LockedIntegrityOrigin::Migrated)?;
        let holds_any = !integrities.by_name.is_empty()
            || !integrities.by_tarball.is_empty()
            || !integrities.by_git.is_empty();
        Ok(holds_any.then(|| Arc::new(integrities)))
    }

    /// Build recorded integrity pins from an already-parsed LPM lockfile
    /// (indexing both standalone `packages` and workspace `workspace_packages`).
    /// Returns an error if the lockfile itself contains contradictory pins for
    /// the same package identity.
    pub(super) fn from_recorded_lockfile(
        lockfile: &lpm_lockfile::Lockfile,
    ) -> Result<Option<Arc<Self>>, LpmError> {
        let origin = if lockfile.metadata.resolved_with.as_deref()
            == Some(lpm_migrate::MIGRATED_LOCKFILE_RESOLVER)
        {
            LockedIntegrityOrigin::Migrated
        } else {
            LockedIntegrityOrigin::Recorded
        };
        let integrities = Self::from_lockfile_with_origin(lockfile, origin)?;
        let holds_any = !integrities.by_name.is_empty()
            || !integrities.by_tarball.is_empty()
            || !integrities.by_git.is_empty();
        Ok(holds_any.then(|| Arc::new(integrities)))
    }

    fn from_lockfile_with_origin(
        lockfile: &lpm_lockfile::Lockfile,
        origin: LockedIntegrityOrigin,
    ) -> Result<Self, LpmError> {
        let mut integrities = Self {
            origin,
            ..Self::default()
        };
        for package in lockfile
            .packages
            .iter()
            .chain(lockfile.workspace_packages.values())
        {
            let Some(integrity) = package
                .integrity
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let source = package.source.as_deref();
            if let Some(url) = source.and_then(|s| s.strip_prefix("tarball+")) {
                if url.starts_with("file:") {
                    continue;
                }
                let Some(key) = tarball_key_for_origin(url, origin) else {
                    continue;
                };
                let records = integrities.by_tarball.entry(key).or_default();
                if origin == LockedIntegrityOrigin::Recorded {
                    merge_tarball_recorded_pin(records, url, integrity)?;
                } else if !records.iter().any(|existing| existing == integrity) {
                    records.push(integrity.to_owned());
                }
            } else if let Some(git_url) = source.and_then(|s| s.strip_prefix("git+")) {
                let Some(key) = git_key(git_url) else {
                    continue;
                };
                merge_single_pin(&mut integrities.by_git, key, integrity, || {
                    format!("git dependency {}", lpm_common::safe_url_origin(git_url))
                })?;
            } else if source.is_none_or(|s| s.starts_with("registry+")) {
                let versions = integrities.by_name.entry(package.name.clone()).or_default();
                merge_single_pin(versions, package.version.clone(), integrity, || {
                    format!("{}@{}", package.name, package.version)
                })?;
            }
        }
        Ok(integrities)
    }

    /// Whether a remote tarball URL already has at least one recorded pin.
    pub(super) fn has_tarball_record(&self, url: &str) -> bool {
        tarball_key_for_origin(url, self.origin)
            .and_then(|key| self.by_tarball.get(&key))
            .is_some_and(|records| !records.is_empty())
    }

    /// Returns the unique recorded SRI pin for a remote tarball URL when one exists.
    pub(super) fn tarball_integrity_for_url(&self, url: &str) -> Option<&str> {
        let records =
            tarball_key_for_origin(url, self.origin).and_then(|key| self.by_tarball.get(&key))?;
        (records.len() == 1).then(|| records[0].as_str())
    }

    /// Refuses a tarball downloaded from `url` whose bytes match none of the
    /// integrities recorded for that URL, before anything extracts it.
    pub(super) fn check_tarball_file(&self, url: &str, file: &Path) -> Result<(), LpmError> {
        let Some(records) =
            tarball_key_for_origin(url, self.origin).and_then(|key| self.by_tarball.get(&key))
        else {
            return Ok(());
        };
        for record in records {
            if file_matches(record, file)? {
                return Ok(());
            }
        }
        Err(tarball_refusal(self.origin, url, records))
    }

    /// Refuses a Git archive downloaded for `locked_source` (`git+https://...#<commit>`)
    /// whose bytes do not match the integrity recorded for that commit.
    pub(super) fn check_git_file(&self, locked_source: &str, file: &Path) -> Result<(), LpmError> {
        let Some(git_url) = locked_source.strip_prefix("git+") else {
            return Ok(());
        };
        let Some(record) = git_key(git_url).and_then(|key| self.by_git.get(&key)) else {
            return Ok(());
        };
        if file_matches(record, file)? {
            return Ok(());
        }
        Err(git_refusal(self.origin, git_url, record))
    }

    /// Holds each package resolved at a recorded identity to the recorded
    /// integrity, refusing one whose registry integrity disagrees with it.
    ///
    /// Both `packages` (to fetch/link) and `packages_for_lockfile` (the full
    /// unfiltered graph written to `lpm.lock`) are sanitized so omitted,
    /// foreign-platform, or warm-cache entries cannot leak unverified or
    /// widened hashes into `lpm.lock`.
    ///
    /// A strictly weaker single-digest published integrity is recorded in
    /// [`PublishedIntegrities`] only when `verify_registry_signatures` is
    /// enabled and the package carries signatures — and is also added to
    /// [`AlsoVerifyIntegrities`] so downloaded bytes must match both hashes.
    /// Same-strongest widening (e.g. `sha512-EXTRA sha512-LOCKED` against
    /// locked `sha512-LOCKED`) is never recorded or restored.
    pub(super) fn apply(
        &self,
        packages: &mut [InstallPackage],
        packages_for_lockfile: &mut [InstallPackage],
        changed_manifest_tarballs: &HashSet<String>,
        verify_registry_signatures: bool,
        will_fetch_packages: bool,
    ) -> Result<(PublishedIntegrities, AlsoVerifyIntegrities), LpmError> {
        let mut published = PublishedIntegrities::default();
        let mut also_verify = AlsoVerifyIntegrities::default();
        for package in packages.iter_mut() {
            match self.classify_pin(package, changed_manifest_tarballs)? {
                PinHold::Keep => {}
                PinHold::Hold {
                    pin,
                    restorable_signed_weaker,
                } => {
                    if let Some(previous) = package.integrity.replace(pin)
                        && verify_registry_signatures
                        && restorable_signed_weaker
                        && !package.registry_signatures.is_empty()
                    {
                        // Verified registry signatures cover the strictly
                        // weaker published integrity; require downloaded bytes
                        // to also verify against it before restoring it onto
                        // the lockfile row.
                        also_verify.insert(install_pkg_key(package), previous.clone());
                        published.insert(package, previous);
                    }
                }
                PinHold::AlsoVerify {
                    extra_pin,
                    is_strict_upgrade,
                } => {
                    also_verify.insert(install_pkg_key(package), extra_pin);
                    // Preserve the exact signed published integrity string (such
                    // as `sha256-...` or multi-hash `sha256-... sha512-...`) onto
                    // the lockfile row after fetch verifies both hashes ONLY on
                    // a strict algorithm upgrade whose strongest algorithm has a
                    // unique digest. Multi-digest locked pins (`sha512-A sha512-B`)
                    // never record a downgrade or same-strength widening here.
                    if is_strict_upgrade
                        && !package.registry_signatures.is_empty()
                        && let Some(resolved_published) = package.integrity.as_deref()
                        && !super::linking::names_stored_object(resolved_published)
                        && lpm_common::Sri::parse(resolved_published)
                            .ok()
                            .is_some_and(|sri| sri.single_canonical().is_some())
                    {
                        published.insert(package, resolved_published.to_owned());
                    }
                }
            }
        }
        let fetched_keys: HashSet<(&str, &str, &str)> = packages
            .iter()
            .map(|p| (p.name.as_str(), p.version.as_str(), p.source.as_str()))
            .collect();
        for package in packages_for_lockfile.iter_mut() {
            let will_fetch = will_fetch_packages
                && fetched_keys.contains(&(
                    package.name.as_str(),
                    package.version.as_str(),
                    package.source.as_str(),
                ));
            match self.classify_pin(package, changed_manifest_tarballs)? {
                PinHold::Keep => {}
                PinHold::Hold { pin, .. } => {
                    let changed = package.integrity.as_deref() != Some(pin.as_str());
                    package.integrity = Some(pin);
                    if changed && !(will_fetch && published.contains(package)) {
                        // Registry signatures on the newly resolved metadata
                        // covered the replaced integrity, not this held pin.
                        package.registry_signatures.clear();
                    }
                }
                PinHold::AlsoVerify { extra_pin, .. } => {
                    // Keep the recorded locked pin until a verified fetch writes
                    // back the proven upgrade; omitted, foreign-platform,
                    // lockfile-only, or non-restorable rows must not pair the
                    // older pin (or a different rewritten hash) with signatures
                    // covering the replaced published string.
                    let original_names_stored_object = package
                        .integrity
                        .as_deref()
                        .is_some_and(super::linking::names_stored_object);
                    let changed = package.integrity.as_deref() != Some(extra_pin.as_str());
                    package.integrity = Some(extra_pin);
                    if changed
                        && !(will_fetch
                            && (original_names_stored_object || published.contains(package)))
                    {
                        package.registry_signatures.clear();
                    }
                }
            }
        }
        Ok((published, also_verify))
    }

    /// Returns the integrity pin to retain on `package` during lockfile-only
    /// resolution (where no tarball is downloaded to prove a newer hash).
    pub(super) fn held_integrity_for_lockfile_only(
        &self,
        package: &InstallPackage,
        changed_manifest_tarballs: &HashSet<String>,
    ) -> Result<Option<String>, LpmError> {
        match self.classify_pin(package, changed_manifest_tarballs)? {
            PinHold::Keep => Ok(None),
            PinHold::Hold { pin, .. } => Ok(Some(pin)),
            PinHold::AlsoVerify { extra_pin, .. } => Ok(Some(extra_pin)),
        }
    }

    fn classify_pin(
        &self,
        package: &InstallPackage,
        changed_manifest_tarballs: &HashSet<String>,
    ) -> Result<PinHold, LpmError> {
        let records: &[String] = if let Some(url) = package.source.strip_prefix("tarball+") {
            if url.starts_with("file:") || changed_manifest_tarballs.contains(url) {
                return Ok(PinHold::Keep);
            }
            tarball_key_for_origin(url, self.origin)
                .and_then(|url| self.by_tarball.get(&url))
                .map_or(&[], Vec::as_slice)
        } else if let Some(git_url) = package.source.strip_prefix("git+") {
            git_key(git_url)
                .and_then(|key| self.by_git.get(&key))
                .map_or(&[], std::slice::from_ref)
        } else if package.source.starts_with("registry+") {
            self.by_name
                .get(&package.name)
                .and_then(|versions| versions.get(&package.version))
                .map_or(&[], std::slice::from_ref)
        } else {
            return Ok(PinHold::Keep);
        };
        let Some(first) = records.first() else {
            return Ok(PinHold::Keep);
        };

        let Some(resolved) = package.integrity.as_deref() else {
            if records.len() > 1 {
                return Ok(PinHold::Keep);
            }
            let locked_sri = lpm_common::Sri::parse(first)?;
            return match locked_sri.single_canonical() {
                Some(strongest) => Ok(PinHold::Hold {
                    pin: strongest.to_string(),
                    restorable_signed_weaker: false,
                }),
                None => {
                    let origin_label = match self.origin {
                        LockedIntegrityOrigin::Migrated => "the lockfile `lpm migrate` wrote",
                        LockedIntegrityOrigin::Recorded => "lpm.lock",
                    };
                    Err(LpmError::Lockfile(format!(
                        "{}@{}'s registry gives no integrity, and {origin_label} records {first}, \
                         several digests of one algorithm, so LPM can't tell which one the download \
                         must match. Nothing was installed.",
                        package.name, package.version,
                    )))
                }
            };
        };

        let resolved_sri = lpm_common::Sri::parse(resolved)?;
        let mut parsed_records: Vec<(&String, lpm_common::Sri)> = Vec::with_capacity(records.len());
        for record in records {
            parsed_records.push((record, lpm_common::Sri::parse(record)?));
        }

        let mut matched_agree: Option<(&String, &lpm_common::Sri)> = None;
        let mut matched_no_common: Option<(&String, &lpm_common::Sri)> = None;
        for (record, locked_sri) in &parsed_records {
            match compare_sri(record, resolved) {
                SriComparison::Agree => {
                    if resolved_sri.strongest_digests_contained_in(locked_sri) {
                        return Ok(PinHold::Keep);
                    }
                    matched_agree.get_or_insert((record, locked_sri));
                }
                SriComparison::NoCommonAlgorithm => {
                    matched_no_common.get_or_insert((record, locked_sri));
                }
                SriComparison::Disagree => {}
            }
        }
        let Some((locked, locked_sri)) = matched_agree.or(matched_no_common) else {
            return Err(refusal(self.origin, package, resolved, first));
        };

        if resolved_sri.strongest_algorithm() > locked_sri.strongest_algorithm() {
            // Even when `resolved` shares a weaker algorithm with `locked`
            // (e.g. `sha1-LEGIT sha512-ATTACKER` vs locked `sha1-LEGIT`), SRI
            // verification only checks the strongest algorithm. Require the
            // downloaded bytes to also match `locked` so a stronger token
            // cannot bypass the locked pin.
            return Ok(PinHold::AlsoVerify {
                extra_pin: locked.clone(),
                is_strict_upgrade: true,
            });
        }

        if resolved_sri.strongest_algorithm() == locked_sri.strongest_algorithm() {
            // Same strongest algorithm, but `resolved` includes strongest
            // digests not authorized by `locked` (e.g. `sha512-ATTACKER
            // sha512-LEGIT` vs locked `sha512-LEGIT`). Hold strictly to
            // `locked` and never widen via `PublishedIntegrities`.
            return match locked_sri.single_canonical() {
                Some(strongest) => Ok(PinHold::Hold {
                    pin: strongest.to_string(),
                    restorable_signed_weaker: false,
                }),
                None => Ok(PinHold::AlsoVerify {
                    extra_pin: locked.clone(),
                    is_strict_upgrade: false,
                }),
            };
        }

        // `locked` is strictly stronger than `resolved` (e.g. locked `sha512`
        // vs registry `sha1`). Hold the download to the stronger locked hash;
        // a single-digest weaker hash covered by verified registry signatures
        // is also checked and restored onto the lockfile row via `apply()`.
        let restorable_signed_weaker = resolved_sri.single_canonical().is_some();
        match locked_sri.single_canonical() {
            Some(strongest) => Ok(PinHold::Hold {
                pin: strongest.to_string(),
                restorable_signed_weaker,
            }),
            None => Ok(PinHold::AlsoVerify {
                extra_pin: locked.clone(),
                is_strict_upgrade: false,
            }),
        }
    }
}

/// The integrities registries published for the packages whose fetch
/// [`LockedIntegrities::apply`] held to a stronger recorded hash.
#[derive(Debug, Default)]
pub(super) struct PublishedIntegrities {
    by_package: HashMap<String, String>,
}

impl PublishedIntegrities {
    fn insert(&mut self, package: &InstallPackage, integrity: String) {
        self.by_package.insert(install_pkg_key(package), integrity);
    }

    fn contains(&self, package: &InstallPackage) -> bool {
        !self.by_package.is_empty() && self.by_package.contains_key(&install_pkg_key(package))
    }

    /// Puts back the published integrity the fetch replaced, so the
    /// lockfile records the integrity the registry's signatures cover.
    pub(super) fn restore(&self, packages_for_lockfile: &mut [InstallPackage]) {
        if self.by_package.is_empty() {
            return;
        }
        for package in packages_for_lockfile {
            if package.registry_signatures.is_empty() {
                continue;
            }
            if let Some(published) = self.by_package.get(&install_pkg_key(package)) {
                package.integrity = Some(published.clone());
            }
        }
    }
}

/// Collects every distinct declared `#sha…` integrity fragment per remote
/// tarball URL across all entries in `deps`.
pub(super) fn collect_manifest_tarball_fragments(
    deps: &HashMap<String, String>,
) -> HashMap<String, BTreeSet<String>> {
    let mut fragments: HashMap<String, BTreeSet<String>> = HashMap::new();
    for raw in deps.values() {
        if let Ok(lpm_resolver::Specifier::Tarball {
            url,
            integrity: Some(declared),
        }) = lpm_resolver::Specifier::parse(raw)
        {
            fragments.entry(url).or_default().insert(declared);
        }
    }
    fragments
}

/// Returns remote tarball URLs whose explicit `#sha…` manifest pin in `deps`
/// actually changed relative to `prior_lockfile`, so the updated manifest pin
/// takes precedence over a stale recorded lockfile hash.
///
/// Prior fragments are compared by bare URL across ALL entries of the prior
/// importer snapshot (resolving `catalog:` / `catalog:<name>` references
/// through the lockfile's recorded catalogs), so renaming an alias or using a
/// catalog reference with an unchanged weak fragment (`#sha1-` / `#sha256-`)
/// continues to enforce the stronger SHA-512 hash recorded in `lpm.lock`.
pub(super) fn changed_manifest_tarball_urls(
    deps: &HashMap<String, String>,
    prior_lockfile: Option<&lpm_lockfile::Lockfile>,
    locked_integrities: Option<&LockedIntegrities>,
) -> HashSet<String> {
    let mut by_url: HashMap<String, Vec<Option<String>>> = HashMap::new();
    for raw in deps.values() {
        if let Ok(lpm_resolver::Specifier::Tarball { url, integrity }) =
            lpm_resolver::Specifier::parse(raw)
        {
            by_url.entry(url).or_default().push(integrity);
        }
    }
    if by_url.is_empty() {
        return HashSet::new();
    }
    let prior_importer = prior_lockfile.and_then(|lf| lf.importers.get("."));
    let mut prior_fragments_by_url: HashMap<String, HashSet<Option<String>>> = HashMap::new();
    if let (Some(lf), Some(importer)) = (prior_lockfile, prior_importer) {
        for (dep_name, raw) in importer
            .dependencies
            .iter()
            .chain(importer.dev_dependencies.iter())
            .chain(importer.optional_dependencies.iter())
            .chain(importer.peer_dependencies.iter())
        {
            let trimmed = raw.trim();
            let resolved_raw = if let Some(rest) = trimmed.strip_prefix("catalog:") {
                let catalog_name = if rest.is_empty() { "default" } else { rest };
                importer
                    .catalogs
                    .get(catalog_name)
                    .and_then(|catalog| catalog.get(dep_name))
                    .map(String::as_str)
                    .or_else(|| {
                        lf.catalogs
                            .get(catalog_name)
                            .and_then(|catalog| catalog.get(dep_name))
                            .map(|entry| entry.specifier.as_str())
                    })
            } else {
                Some(trimmed)
            };
            let Some(resolved_raw) = resolved_raw else {
                continue;
            };
            if let Ok(lpm_resolver::Specifier::Tarball {
                url: prior_url,
                integrity: prior_integrity,
            }) = lpm_resolver::Specifier::parse(resolved_raw)
            {
                prior_fragments_by_url
                    .entry(prior_url)
                    .or_default()
                    .insert(prior_integrity);
            }
        }
    }
    let mut changed = HashSet::new();
    for (url, declared_fragments) in by_url {
        // Every manifest entry pointing to this URL must declare an explicit
        // `#sha…` fragment; any fragmentless entry relies on the locked pin.
        if declared_fragments.iter().any(Option::is_none) {
            continue;
        }
        if prior_importer.is_some() {
            let any_unchanged = prior_fragments_by_url.get(&url).is_some_and(|prior_set| {
                declared_fragments
                    .iter()
                    .any(|declared| prior_set.contains(declared))
            });
            if !any_unchanged {
                changed.insert(url);
            }
        } else if let Some(locked_pin) =
            locked_integrities.and_then(|locked| locked.tarball_integrity_for_url(&url))
        {
            // Legacy lockfile without an importer snapshot: only treat as an
            // explicit pin change when every declared fragment explicitly
            // disagrees on a shared algorithm with the locked pin (so an
            // unchanged weak `#sha1-` vs locked `sha512` stays locked).
            let all_disagree = declared_fragments.iter().all(|declared| {
                declared.as_deref().is_some_and(|declared| {
                    compare_sri(declared, locked_pin) == SriComparison::Disagree
                })
            });
            if all_disagree {
                changed.insert(url);
            }
        }
    }
    changed
}

/// Whether `file` has the integrity `record` names, failing closed on empty
/// or malformed records and hashing in a single pass at the strongest
/// supported algorithm.
fn file_matches(record: &str, file: &Path) -> Result<bool, LpmError> {
    let parsed = lpm_common::Sri::parse(record)?;
    match parsed.verify_file(file) {
        Ok(()) => Ok(true),
        Err(LpmError::IntegrityMismatch { .. }) => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) fn sri_is_strictly_stronger(candidate: &str, current: Option<&str>) -> bool {
    let Some(candidate_strength) = strongest_algorithm(candidate) else {
        return false;
    };
    let Some(current) = current else {
        return true;
    };
    if compare_sri(candidate, current) == SriComparison::Disagree {
        return false;
    }
    strongest_algorithm(current).is_none_or(|cur_strength| candidate_strength > cur_strength)
}

fn strongest_algorithm(sri: &str) -> Option<HashAlgorithm> {
    sri_hashes(sri).map(|hash| hash.algorithm).max()
}

fn merge_single_pin(
    map: &mut HashMap<String, String>,
    key: String,
    candidate: &str,
    label: impl FnOnce() -> String,
) -> Result<(), LpmError> {
    if let Some(existing) = map.get_mut(&key) {
        if existing == candidate {
            return Ok(());
        }
        match compare_sri(existing, candidate) {
            SriComparison::Disagree => {
                return Err(LpmError::Lockfile(format!(
                    "lpm.lock contains contradictory integrity hashes for {}: {existing} vs {candidate}. \
                     Resolve the conflict in lpm.lock before running install.",
                    label(),
                )));
            }
            SriComparison::Agree => {
                if strongest_algorithm(candidate) > strongest_algorithm(existing) {
                    *existing = candidate.to_owned();
                }
            }
            SriComparison::NoCommonAlgorithm => {
                if !existing
                    .split_ascii_whitespace()
                    .any(|token| token == candidate)
                {
                    existing.push(' ');
                    existing.push_str(candidate);
                }
            }
        }
    } else {
        map.insert(key, candidate.to_owned());
    }
    Ok(())
}

fn merge_tarball_recorded_pin(
    records: &mut Vec<String>,
    url: &str,
    candidate: &str,
) -> Result<(), LpmError> {
    if let Some(existing) = records.first_mut() {
        if existing == candidate {
            return Ok(());
        }
        match compare_sri(existing, candidate) {
            SriComparison::Disagree => {
                return Err(LpmError::Lockfile(format!(
                    "lpm.lock contains contradictory integrity hashes for tarball {}: {existing} vs {candidate}. \
                     Resolve the conflict in lpm.lock before running install.",
                    lpm_common::safe_url_origin(url),
                )));
            }
            SriComparison::Agree => {
                if strongest_algorithm(candidate) > strongest_algorithm(existing) {
                    *existing = candidate.to_owned();
                }
            }
            SriComparison::NoCommonAlgorithm => {
                if !existing
                    .split_ascii_whitespace()
                    .any(|token| token == candidate)
                {
                    existing.push(' ');
                    existing.push_str(candidate);
                }
            }
        }
    } else {
        records.push(candidate.to_owned());
    }
    Ok(())
}

fn tarball_key_for_origin(url: &str, origin: LockedIntegrityOrigin) -> Option<String> {
    let mut parsed = reqwest::Url::parse(url).ok()?;
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    if origin == LockedIntegrityOrigin::Migrated {
        parsed.set_query(None);
    }
    parsed.set_fragment(None);
    Some(parsed.into())
}

fn git_key(git_url: &str) -> Option<String> {
    let (repo_url, commit) = git_url.rsplit_once('#')?;
    if commit.len() != 40 || !commit.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    if let Ok(repo) =
        super::github_source::canonicalize_github_repository(&format!("git+{repo_url}"))
    {
        return Some(format!(
            "{}#{}",
            repo.canonical_source.to_ascii_lowercase(),
            commit.to_ascii_lowercase(),
        ));
    }
    let mut parsed = reqwest::Url::parse(repo_url).ok()?;
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    parsed.set_fragment(Some(&commit.to_ascii_lowercase()));
    Some(parsed.into())
}

fn tarball_refusal(origin: LockedIntegrityOrigin, url: &str, records: &[String]) -> LpmError {
    let safe_origin = lpm_common::safe_url_origin(url);
    let expected = records.join(" or ");
    match origin {
        LockedIntegrityOrigin::Migrated => LpmError::Lockfile(format!(
            "the tarball at {safe_origin} doesn't have the integrity {expected} that the \
             lockfile `lpm migrate` wrote recorded for it, so these aren't the bytes the project \
             had. Nothing was installed. Find out which tarball is the right one before going on: \
             `lpm migrate --rollback` restores the original lockfile.",
        )),
        LockedIntegrityOrigin::Recorded => LpmError::Lockfile(format!(
            "the tarball at {safe_origin} does not match the integrity {expected} recorded in \
             lpm.lock. Nothing was installed. If this change was intentional, run \
             `lpm install --force` or update the tarball URL hash in package.json.",
        )),
    }
}

fn git_refusal(origin: LockedIntegrityOrigin, git_url: &str, locked: &str) -> LpmError {
    let safe_origin = lpm_common::safe_url_origin(git_url);
    match origin {
        LockedIntegrityOrigin::Migrated => LpmError::Lockfile(format!(
            "the Git archive at {safe_origin} doesn't have the integrity {locked} that the \
             lockfile `lpm migrate` wrote recorded for it. Nothing was installed. \
             `lpm migrate --rollback` restores the original lockfile.",
        )),
        LockedIntegrityOrigin::Recorded => LpmError::Lockfile(format!(
            "the Git archive at {safe_origin} does not match the integrity {locked} recorded in \
             lpm.lock. Nothing was installed. If this change was intentional, run \
             `lpm install --force` to refresh lpm.lock.",
        )),
    }
}

fn refusal(
    origin: LockedIntegrityOrigin,
    package: &InstallPackage,
    resolved: &str,
    locked: &str,
) -> LpmError {
    let url = package
        .source
        .split_once('+')
        .map_or(package.source.as_str(), |(_, url)| url);
    let source = lpm_common::safe_url_origin(url);
    match origin {
        LockedIntegrityOrigin::Migrated => LpmError::Lockfile(format!(
            "{}@{} from {source} has integrity {resolved}, but the lockfile `lpm migrate` wrote \
             recorded {locked} for that version, so these aren't the bytes the project had. \
             Nothing was installed. Find out which package is the right one before going on: \
             `lpm migrate --rollback` restores the original lockfile.",
            package.name, package.version,
        )),
        LockedIntegrityOrigin::Recorded => LpmError::Lockfile(format!(
            "{}@{} from {source} has integrity {resolved}, which disagrees with the integrity \
             {locked} recorded in lpm.lock. Nothing was installed. If this change was intentional, \
             run `lpm install --force` to refresh lpm.lock.",
            package.name, package.version,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_common::integrity::HashAlgorithm::{Sha1, Sha256, Sha512};
    use lpm_common::integrity::Integrity;

    fn resolved(name: &str, version: &str, integrity: Option<&str>) -> InstallPackage {
        InstallPackage {
            instance_id: None,
            dependency_targets: HashMap::new(),
            peer_targets: HashMap::new(),
            name: name.to_owned(),
            version: version.to_owned(),
            source: "registry+https://registry.npmjs.org".to_owned(),
            dependencies: Vec::new(),
            aliases: HashMap::new(),
            root_link_names: None,
            is_direct: true,
            is_lpm: false,
            optional_dependencies: None,
            peers: Vec::new(),
            integrity: integrity.map(str::to_owned),
            unpacked_size: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            registry_publish_time_old_by_modified: false,
            packument_modified: None,
            platform: None,
            node_engine: None,
            optional: false,
            tarball_url: None,
            metadata_checked_for_tarball: false,
            manifest_fingerprint: None,
        }
    }

    fn locked(name: &str, version: &str, integrity: &str) -> LockedIntegrities {
        LockedIntegrities {
            origin: LockedIntegrityOrigin::Migrated,
            by_name: HashMap::from([(
                name.to_owned(),
                HashMap::from([(version.to_owned(), integrity.to_owned())]),
            )]),
            by_tarball: HashMap::new(),
            by_git: HashMap::new(),
        }
    }

    fn sri(algorithm: lpm_common::integrity::HashAlgorithm, data: &[u8]) -> String {
        Integrity::from_bytes(algorithm, data).to_string()
    }

    fn apply_one(
        pins: &LockedIntegrities,
        package: InstallPackage,
    ) -> Result<InstallPackage, LpmError> {
        let mut packages = vec![package];
        pins.apply(&mut packages, &mut [], &HashSet::new(), false, true)?;
        Ok(packages.remove(0))
    }

    #[test]
    fn a_package_at_a_locked_version_with_other_bytes_is_refused() {
        let pins = locked("corp-utils", "1.0.0", &sri(Sha512, b"private"));
        let error = apply_one(
            &pins,
            resolved("corp-utils", "1.0.0", Some(&sri(Sha512, b"public"))),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("corp-utils@1.0.0"), "{error}");
        assert!(error.contains("registry.npmjs.org"), "{error}");
        assert!(error.contains("lpm migrate --rollback"), "{error}");
        let mut tokened = resolved("corp-utils", "1.0.0", Some(&sri(Sha512, b"public")));
        tokened.source = "registry+https://npm.example/tok_5a1/".to_owned();
        let error = apply_one(&pins, tokened).unwrap_err().to_string();
        assert!(!error.contains("tok_5a1"), "{error}");
    }

    #[test]
    fn a_package_in_the_lockfile_list_with_other_bytes_is_refused_too() {
        let pins = locked("corp-utils", "1.0.0", &sri(Sha512, b"private"));
        let mut for_lockfile = vec![resolved(
            "corp-utils",
            "1.0.0",
            Some(&sri(Sha512, b"public")),
        )];
        assert!(
            pins.apply(&mut [], &mut for_lockfile, &HashSet::new(), false, true)
                .is_err()
        );
    }

    #[test]
    fn a_package_at_a_locked_version_with_the_recorded_bytes_installs_unchanged() {
        let integrity = sri(Sha512, b"same");
        let pins = locked("corp-utils", "1.0.0", &integrity);
        let package = apply_one(&pins, resolved("corp-utils", "1.0.0", Some(&integrity))).unwrap();
        assert_eq!(package.integrity.as_deref(), Some(integrity.as_str()));
    }

    #[test]
    fn a_package_at_another_version_is_not_compared() {
        let pins = locked("corp-utils", "1.0.0", &sri(Sha512, b"private"));
        let public = sri(Sha512, b"public");
        let package = apply_one(&pins, resolved("corp-utils", "1.0.1", Some(&public))).unwrap();
        assert_eq!(package.integrity.as_deref(), Some(public.as_str()));
    }

    #[test]
    fn a_registry_that_gives_no_integrity_has_its_bytes_verified_against_the_record() {
        let recorded = sri(Sha512, b"private");
        let pins = locked(
            "corp-utils",
            "1.0.0",
            &format!("{} {recorded}", sri(Sha1, b"private")),
        );
        let package = apply_one(&pins, resolved("corp-utils", "1.0.0", None)).unwrap();
        assert_eq!(package.integrity.as_deref(), Some(recorded.as_str()));
    }

    #[test]
    fn a_registry_that_gives_only_a_weaker_hash_has_its_bytes_verified_against_the_record() {
        let recorded = sri(Sha512, b"private");
        let pins = locked("corp-utils", "1.0.0", &recorded);
        let package = apply_one(
            &pins,
            resolved("corp-utils", "1.0.0", Some(&sri(Sha1, b"public"))),
        )
        .unwrap();
        assert_eq!(package.integrity.as_deref(), Some(recorded.as_str()));
    }

    #[test]
    fn a_registry_hash_weaker_than_the_record_is_replaced_even_when_it_agrees() {
        let recorded = sri(Sha512, b"private");
        let pins = locked(
            "corp-utils",
            "1.0.0",
            &format!("{} {recorded}", sri(Sha1, b"private")),
        );
        let package = apply_one(
            &pins,
            resolved("corp-utils", "1.0.0", Some(&sri(Sha1, b"private"))),
        )
        .unwrap();
        assert_eq!(package.integrity.as_deref(), Some(recorded.as_str()));
    }

    #[test]
    fn a_record_with_several_digests_of_its_strongest_algorithm_and_no_registry_integrity_is_refused()
     {
        let pins = locked(
            "corp-utils",
            "1.0.0",
            &format!("{} {}", sri(Sha512, b"one"), sri(Sha512, b"two")),
        );
        let error = apply_one(&pins, resolved("corp-utils", "1.0.0", None))
            .unwrap_err()
            .to_string();
        assert!(error.contains("corp-utils@1.0.0"), "{error}");
    }

    #[test]
    fn the_lockfile_keeps_the_published_integrity_the_fetch_was_held_above() {
        let recorded = sri(Sha512, b"private");
        let published = sri(Sha1, b"private");
        let pins = locked("corp-utils", "1.0.0", &recorded);
        let mut pkg = resolved("corp-utils", "1.0.0", Some(&published));
        pkg.registry_signatures
            .push(lpm_registry::RegistrySignature {
                keyid: Some("SHA256:test".to_owned()),
                sig: Some("sig".to_owned()),
            });
        let mut packages = vec![pkg];
        let mut for_lockfile = packages.clone();
        let key = install_pkg_key(&packages[0]);
        let (restore, also_verify) = pins
            .apply(
                &mut packages,
                &mut for_lockfile,
                &HashSet::new(),
                true,
                true,
            )
            .unwrap();
        assert_eq!(packages[0].integrity.as_deref(), Some(recorded.as_str()));
        assert_eq!(
            for_lockfile[0].integrity.as_deref(),
            Some(recorded.as_str())
        );
        assert_eq!(
            also_verify.into_map().get(&key),
            Some(&vec![published.clone()])
        );
        restore.restore(&mut for_lockfile);
        assert_eq!(
            for_lockfile[0].integrity.as_deref(),
            Some(published.as_str())
        );
    }

    #[test]
    fn unsigned_stronger_recorded_pin_is_not_downgraded_by_published_restore() {
        let recorded = sri(Sha512, b"private");
        let published = sri(Sha1, b"other");
        let mut pins = locked("corp-utils", "1.0.0", &recorded);
        pins.origin = LockedIntegrityOrigin::Recorded;
        let mut packages = vec![resolved("corp-utils", "1.0.0", Some(&published))];
        let mut for_lockfile = packages.clone();
        let (restore, also_verify) = pins
            .apply(
                &mut packages,
                &mut for_lockfile,
                &HashSet::new(),
                false,
                true,
            )
            .unwrap();
        assert_eq!(packages[0].integrity.as_deref(), Some(recorded.as_str()));
        assert_eq!(
            for_lockfile[0].integrity.as_deref(),
            Some(recorded.as_str())
        );
        assert!(also_verify.into_map().is_empty());
        restore.restore(&mut for_lockfile);
        assert_eq!(
            for_lockfile[0].integrity.as_deref(),
            Some(recorded.as_str())
        );
    }

    #[test]
    fn unverified_signatures_cannot_widen_or_downgrade_recorded_pin_in_lockfile() {
        let legit = sri(Sha512, b"legit");
        let evil = sri(Sha512, b"evil");
        let weak = sri(Sha1, b"legit");
        let mut pins = locked("corp-utils", "1.0.0", &legit);
        pins.origin = LockedIntegrityOrigin::Recorded;

        // Same-strongest widening with junk signature must NOT widen even if
        // verify_registry_signatures is on or off.
        for verify_sigs in [false, true] {
            let widened = format!("{evil} {legit}");
            let mut pkg = resolved("corp-utils", "1.0.0", Some(&widened));
            pkg.registry_signatures
                .push(lpm_registry::RegistrySignature {
                    keyid: Some("SHA256:junk".to_owned()),
                    sig: Some("sig".to_owned()),
                });
            let mut packages = vec![pkg];
            let mut for_lockfile = packages.clone();
            let (restore, also_verify) = pins
                .apply(
                    &mut packages,
                    &mut for_lockfile,
                    &HashSet::new(),
                    verify_sigs,
                    true,
                )
                .unwrap();
            assert_eq!(packages[0].integrity.as_deref(), Some(legit.as_str()));
            assert_eq!(for_lockfile[0].integrity.as_deref(), Some(legit.as_str()));
            assert!(for_lockfile[0].registry_signatures.is_empty());
            assert!(also_verify.into_map().is_empty());
            restore.restore(&mut for_lockfile);
            assert_eq!(for_lockfile[0].integrity.as_deref(), Some(legit.as_str()));
        }

        // Strictly weaker hash with junk signature when signature verification
        // is disabled must NOT downgrade locked SHA-512 and must clear stale
        // signatures that covered the replaced weaker hash.
        let mut pkg = resolved("corp-utils", "1.0.0", Some(&weak));
        pkg.registry_signatures
            .push(lpm_registry::RegistrySignature {
                keyid: Some("SHA256:junk".to_owned()),
                sig: Some("sig".to_owned()),
            });
        let mut packages = vec![pkg];
        let mut for_lockfile = packages.clone();
        let (restore, also_verify) = pins
            .apply(
                &mut packages,
                &mut for_lockfile,
                &HashSet::new(),
                false,
                true,
            )
            .unwrap();
        assert_eq!(packages[0].integrity.as_deref(), Some(legit.as_str()));
        assert_eq!(for_lockfile[0].integrity.as_deref(), Some(legit.as_str()));
        assert!(for_lockfile[0].registry_signatures.is_empty());
        assert!(also_verify.into_map().is_empty());
        restore.restore(&mut for_lockfile);
        assert_eq!(for_lockfile[0].integrity.as_deref(), Some(legit.as_str()));

        // Omitted devDep / foreign-platform package present ONLY in
        // packages_for_lockfile is also sanitized to the locked pin and does
        // not carry mismatched registry signatures from the newer metadata.
        let mut omitted_only_pkg =
            resolved("corp-utils", "1.0.0", Some(&format!("{evil} {legit}")));
        omitted_only_pkg
            .registry_signatures
            .push(lpm_registry::RegistrySignature {
                keyid: Some("SHA256:sig".to_owned()),
                sig: Some("sig".to_owned()),
            });
        let mut omitted_only = vec![omitted_only_pkg];
        pins.apply(&mut [], &mut omitted_only, &HashSet::new(), false, true)
            .unwrap();
        assert_eq!(omitted_only[0].integrity.as_deref(), Some(legit.as_str()));
        assert!(omitted_only[0].registry_signatures.is_empty());

        // Same for AlsoVerify on an omitted signed row (locked sha1 vs new signed sha512):
        // do not pair old sha1 with signatures covering sha512.
        let mut sha1_pins = locked("corp-utils", "1.0.0", &weak);
        sha1_pins.origin = LockedIntegrityOrigin::Recorded;
        let mut omitted_upgrade = resolved("corp-utils", "1.0.0", Some(&legit));
        omitted_upgrade
            .registry_signatures
            .push(lpm_registry::RegistrySignature {
                keyid: Some("SHA256:sig".to_owned()),
                sig: Some("sig".to_owned()),
            });
        let mut omitted_upgrade_list = vec![omitted_upgrade.clone()];
        sha1_pins
            .apply(
                &mut [],
                &mut omitted_upgrade_list,
                &HashSet::new(),
                true,
                true,
            )
            .unwrap();
        assert_eq!(
            omitted_upgrade_list[0].integrity.as_deref(),
            Some(weak.as_str())
        );
        assert!(omitted_upgrade_list[0].registry_signatures.is_empty());

        // Lockfile-only mode (`will_fetch_packages = false`) also clears
        // signatures when holding an AlsoVerify row to the locked sha1 pin.
        let mut no_fetch_pkgs = vec![omitted_upgrade.clone()];
        let mut no_fetch_lf = vec![omitted_upgrade];
        sha1_pins
            .apply(
                &mut no_fetch_pkgs,
                &mut no_fetch_lf,
                &HashSet::new(),
                true,
                false,
            )
            .unwrap();
        assert_eq!(no_fetch_lf[0].integrity.as_deref(), Some(weak.as_str()));
        assert!(no_fetch_lf[0].registry_signatures.is_empty());

        // When upgrading locked sha1 -> signed sha256 or signed `sha256 sha512`
        // with fetch enabled, PublishedIntegrities records the exact signed
        // digest string so lockfile restore keeps what the signature covers.
        let signed_sha256 = sri(lpm_common::integrity::HashAlgorithm::Sha256, b"legit");
        let signed_multi = format!("{signed_sha256} {legit}");
        for signed_resolved in [&signed_sha256, &signed_multi] {
            let mut upgraded = resolved("corp-utils", "1.0.0", Some(signed_resolved));
            upgraded
                .registry_signatures
                .push(lpm_registry::RegistrySignature {
                    keyid: Some("SHA256:sig".to_owned()),
                    sig: Some("sig".to_owned()),
                });
            let mut pkgs = vec![upgraded];
            let mut pkgs_lf = pkgs.clone();
            let (restore, also_verify) = sha1_pins
                .apply(&mut pkgs, &mut pkgs_lf, &HashSet::new(), true, true)
                .unwrap();
            assert_eq!(
                also_verify.into_map().get(&install_pkg_key(&pkgs[0])),
                Some(&vec![weak.clone()])
            );
            assert!(!pkgs_lf[0].registry_signatures.is_empty());
            pkgs_lf[0].integrity = Some(legit.clone());
            restore.restore(&mut pkgs_lf);
            assert_eq!(
                pkgs_lf[0].integrity.as_deref(),
                Some(signed_resolved.as_str())
            );
        }

        // Multi-digest lock row (`sha512-A sha512-B`):
        // (a) published weaker `sha1-X` + unverified signature must NOT downgrade.
        let sha512_a = sri(Sha512, b"alpha");
        let sha512_b = sri(Sha512, b"beta");
        let sha512_c = sri(Sha512, b"gamma");
        let sha1_x = sri(Sha1, b"alpha");
        let multi_locked = format!("{sha512_a} {sha512_b}");
        let mut multi_pins = locked("corp-utils", "1.0.0", &multi_locked);
        multi_pins.origin = LockedIntegrityOrigin::Recorded;

        let mut weak_pub = resolved("corp-utils", "1.0.0", Some(&sha1_x));
        weak_pub
            .registry_signatures
            .push(lpm_registry::RegistrySignature {
                keyid: Some("SHA256:junk".to_owned()),
                sig: Some("sig".to_owned()),
            });
        let mut pkgs = vec![weak_pub];
        let mut pkgs_lf = pkgs.clone();
        let (restore, also_verify) = multi_pins
            .apply(&mut pkgs, &mut pkgs_lf, &HashSet::new(), false, true)
            .unwrap();
        assert_eq!(
            also_verify.into_map().get(&install_pkg_key(&pkgs[0])),
            Some(&vec![multi_locked.clone()])
        );
        assert_eq!(pkgs_lf[0].integrity.as_deref(), Some(multi_locked.as_str()));
        assert!(pkgs_lf[0].registry_signatures.is_empty());
        pkgs_lf[0].integrity = Some(sha512_a.clone());
        restore.restore(&mut pkgs_lf);
        assert_eq!(pkgs_lf[0].integrity.as_deref(), Some(sha512_a.as_str()));

        // (b) published `sha512-A sha512-C` + verified signature must NOT widen.
        let widened_pub = format!("{sha512_a} {sha512_c}");
        let mut widened_pkg = resolved("corp-utils", "1.0.0", Some(&widened_pub));
        widened_pkg
            .registry_signatures
            .push(lpm_registry::RegistrySignature {
                keyid: Some("SHA256:sig".to_owned()),
                sig: Some("sig".to_owned()),
            });
        let mut pkgs = vec![widened_pkg];
        let mut pkgs_lf = pkgs.clone();
        let (restore, also_verify) = multi_pins
            .apply(&mut pkgs, &mut pkgs_lf, &HashSet::new(), true, true)
            .unwrap();
        assert_eq!(
            also_verify.into_map().get(&install_pkg_key(&pkgs[0])),
            Some(&vec![multi_locked.clone()])
        );
        assert_eq!(pkgs_lf[0].integrity.as_deref(), Some(multi_locked.as_str()));
        assert!(pkgs_lf[0].registry_signatures.is_empty());
        pkgs_lf[0].integrity = Some(sha512_a.clone());
        restore.restore(&mut pkgs_lf);
        assert_eq!(pkgs_lf[0].integrity.as_deref(), Some(sha512_a.as_str()));
    }

    #[test]
    fn multi_hash_sri_smuggling_cannot_bypass_locked_pin() {
        // Case 1: locked sha1 vs resolved `sha1-LEGIT sha512-ATTACKER` (shares sha1,
        // upgrades strongest to sha512). Must add locked sha1 to `also_verify`.
        let legit_sha1 = sri(Sha1, b"legit");
        let attacker_sha512 = sri(Sha512, b"attacker");
        let smuggled_upgrade = format!("{legit_sha1} {attacker_sha512}");
        let mut pins = locked("bar", "1.0.0", &legit_sha1);
        pins.origin = LockedIntegrityOrigin::Recorded;
        let mut packages = vec![resolved("bar", "1.0.0", Some(&smuggled_upgrade))];
        let mut for_lockfile = packages.clone();
        let key = install_pkg_key(&packages[0]);
        let (_restore, also_verify) = pins
            .apply(
                &mut packages,
                &mut for_lockfile,
                &HashSet::new(),
                false,
                true,
            )
            .unwrap();
        assert_eq!(
            also_verify.into_map().get(&key),
            Some(&vec![legit_sha1.clone()])
        );
        assert_eq!(
            for_lockfile[0].integrity.as_deref(),
            Some(legit_sha1.as_str())
        );

        // Case 2: locked sha512 vs resolved `sha512-ATTACKER sha512-LEGIT` (same
        // strongest algorithm, extra unauthorized digest). Must hold to locked sha512.
        let legit_sha512 = sri(Sha512, b"legit");
        let smuggled_same = format!("{attacker_sha512} {legit_sha512}");
        let mut pins512 = locked("bar", "1.0.0", &legit_sha512);
        pins512.origin = LockedIntegrityOrigin::Recorded;
        let mut pkgs = vec![resolved("bar", "1.0.0", Some(&smuggled_same))];
        let mut pkgs_lf = pkgs.clone();
        pins512
            .apply(&mut pkgs, &mut pkgs_lf, &HashSet::new(), false, true)
            .unwrap();
        assert_eq!(pkgs[0].integrity.as_deref(), Some(legit_sha512.as_str()));
        assert_eq!(pkgs_lf[0].integrity.as_deref(), Some(legit_sha512.as_str()));

        // Case 3: malformed supported token fails closed instead of downgrading.
        let malformed = format!("sha512-not_valid_base64!!! {}", sri(Sha1, b"legit"));
        let mut bad_pkgs = vec![resolved("bar", "1.0.0", Some(&malformed))];
        assert!(
            pins.apply(&mut bad_pkgs, &mut [], &HashSet::new(), false, true)
                .is_err()
        );
    }

    #[test]
    fn file_matches_fails_closed_on_empty_or_malformed_record() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("payload.tgz");
        std::fs::write(&file, b"payload").unwrap();
        assert!(file_matches("", &file).is_err());
        assert!(file_matches("md5-AAAA", &file).is_err());
        assert!(
            file_matches(
                &format!("sha512-not_base64!!! {}", sri(Sha1, b"payload")),
                &file
            )
            .is_err()
        );
    }

    #[test]
    fn lockfile_only_held_integrity_preserves_unverified_locked_sha1() {
        let locked_sha1 = sri(Sha1, b"original");
        let registry_sha512 = sri(Sha512, b"tampered");
        let mut pins = locked("bar", "1.0.0", &locked_sha1);
        pins.origin = LockedIntegrityOrigin::Recorded;
        let pkg = resolved("bar", "1.0.0", Some(&registry_sha512));
        let kept = pins
            .held_integrity_for_lockfile_only(&pkg, &HashSet::new())
            .unwrap();
        assert_eq!(kept.as_deref(), Some(locked_sha1.as_str()));
    }

    #[test]
    fn a_tarball_is_held_to_the_integrity_recorded_for_its_url_before_extraction() {
        let mut pins = LockedIntegrities::default();
        pins.by_tarball.insert(
            "https://cdn.example/actual-1.0.0.tgz".to_owned(),
            vec![format!(
                "{} {}",
                sri(Sha1, b"original"),
                sri(Sha512, b"original")
            )],
        );
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("downloaded.tgz");

        std::fs::write(&file, b"original").unwrap();
        pins.check_tarball_file(
            "https://user:token@cdn.example/actual-1.0.0.tgz?sig=1#x",
            &file,
        )
        .unwrap();

        std::fs::write(&file, b"swapped").unwrap();
        let error = pins
            .check_tarball_file("https://cdn.example/actual-1.0.0.tgz", &file)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("cdn.example") && error.contains("lpm migrate --rollback"),
            "{error}"
        );
        assert!(!error.contains("token"), "{error}");

        pins.check_tarball_file("https://cdn.example/other-1.0.0.tgz", &file)
            .unwrap();
    }

    #[test]
    fn a_record_weaker_than_the_registry_hash_leaves_the_fetch_to_verify_the_registrys() {
        let pins = locked("old-pkg", "1.0.0", &sri(Sha1, b"old"));
        let registry = sri(Sha256, b"old");
        let package = apply_one(&pins, resolved("old-pkg", "1.0.0", Some(&registry))).unwrap();
        assert_eq!(package.integrity.as_deref(), Some(registry.as_str()));
    }

    #[test]
    fn tarballs_whose_urls_differ_only_by_query_are_each_held_to_their_own_record() {
        let mut pins = LockedIntegrities::default();
        pins.by_tarball.insert(
            "https://host.example/download".to_owned(),
            vec![sri(Sha512, b"a"), sri(Sha512, b"b")],
        );
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("downloaded.tgz");
        for (url, bytes) in [
            ("https://host.example/download?file=a.tgz", b"a"),
            ("https://host.example/download?file=b.tgz", b"b"),
        ] {
            std::fs::write(&file, bytes).unwrap();
            pins.check_tarball_file(url, &file).unwrap();
        }
        std::fs::write(&file, b"c").unwrap();
        assert!(
            pins.check_tarball_file("https://host.example/download?file=a.tgz", &file)
                .is_err()
        );

        let mut package = resolved("a", "1.0.0", Some(&sri(Sha512, b"a")));
        package.source = "tarball+https://host.example/download?file=a.tgz".to_owned();
        apply_one(&pins, package.clone()).unwrap();
        package.integrity = Some(sri(Sha512, b"c"));
        assert!(apply_one(&pins, package).is_err());
    }

    #[test]
    fn a_tarball_package_is_held_to_the_record_for_its_url_not_a_registry_copys() {
        let mut pins = locked("foo", "1.0.0", &sri(Sha512, b"registry"));
        pins.by_tarball.insert(
            "https://example.test/foo-1.0.0.tgz".to_owned(),
            vec![sri(Sha512, b"fork")],
        );
        let mut fork = resolved("foo", "1.0.0", Some(&sri(Sha512, b"fork")));
        fork.source = "tarball+https://example.test/foo-1.0.0.tgz".to_owned();
        apply_one(&pins, fork.clone()).unwrap();
        apply_one(
            &pins,
            resolved("foo", "1.0.0", Some(&sri(Sha512, b"registry"))),
        )
        .unwrap();

        fork.integrity = Some(sri(Sha512, b"swapped"));
        assert!(apply_one(&pins, fork).is_err());
    }

    #[test]
    fn tarballs_wait_for_the_check_while_a_migrated_lockfile_holds_integrities() {
        let without = super::super::InstallExpectations::default();
        assert!(!without.hold_tarball_prefetch(&[]));
        let with = super::super::InstallExpectations {
            locked_integrities: Some(Arc::new(LockedIntegrities::default())),
            ..Default::default()
        };
        assert!(with.hold_tarball_prefetch(&[]));
    }

    #[test]
    fn a_migrated_lockfile_holding_only_a_tarball_package_is_detected() {
        let directory = tempfile::tempdir().unwrap();
        let (mut lockfile, _) =
            lpm_migrate::normalize::to_lockfile(vec![lpm_migrate::MigratedPackage {
                lockfile_key: None,
                name: "shim".to_owned(),
                version: "1.0.0".to_owned(),
                resolved: Some("https://example.test/actual-1.0.0.tgz".to_owned()),
                integrity: Some(sri(Sha512, b"original")),
                dependencies: Vec::new(),
                is_optional: false,
                is_dev: false,
                published_as: Some("actual".to_owned()),
                fetched_from: lpm_migrate::FetchedFrom::DependencySpec,
            }])
            .unwrap();
        lockfile.metadata.resolved_with = Some(lpm_migrate::MIGRATED_LOCKFILE_RESOLVER.to_owned());
        lockfile
            .write_all(&directory.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let detected = LockedIntegrities::detect(directory.path())
            .unwrap()
            .unwrap();
        let file = directory.path().join("downloaded.tgz");
        std::fs::write(&file, b"swapped").unwrap();
        assert!(
            detected
                .check_tarball_file("https://example.test/actual-1.0.0.tgz", &file)
                .is_err()
        );
    }

    #[test]
    fn a_migrated_lockfile_that_no_longer_parses_stops_the_install() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join(lpm_lockfile::LOCKFILE_NAME),
            "[metadata]\nlockfile-version = 12\nresolved-with = \"migrate\"\n<<<<<<< HEAD\n",
        )
        .unwrap();
        let error = LockedIntegrities::detect(directory.path())
            .unwrap_err()
            .to_string();
        assert!(error.contains("lpm migrate --rollback"), "{error}");
    }

    #[test]
    fn only_a_lockfile_lpm_migrate_wrote_is_detected() {
        let directory = tempfile::tempdir().unwrap();
        assert!(
            LockedIntegrities::detect(directory.path())
                .unwrap()
                .is_none()
        );

        let (mut lockfile, _) =
            lpm_migrate::normalize::to_lockfile(vec![lpm_migrate::MigratedPackage {
                lockfile_key: None,
                name: "migrate".to_owned(),
                version: "1.0.0".to_owned(),
                resolved: Some("https://registry.npmjs.org/migrate/-/migrate-1.0.0.tgz".to_owned()),
                integrity: Some(sri(Sha512, b"migrate")),
                dependencies: Vec::new(),
                is_optional: false,
                is_dev: false,
                published_as: None,
                fetched_from: lpm_migrate::FetchedFrom::Registry,
            }])
            .unwrap();
        let path = directory.path().join(lpm_lockfile::LOCKFILE_NAME);
        lockfile.metadata.resolved_with = Some("greedy-fusion".to_owned());
        lockfile.write_all(&path).unwrap();
        assert!(
            LockedIntegrities::detect(directory.path())
                .unwrap()
                .is_none(),
            "a lockfile an install wrote is the install's to replay"
        );

        lockfile.metadata.resolved_with = Some(lpm_migrate::MIGRATED_LOCKFILE_RESOLVER.to_owned());
        lockfile.write_all(&path).unwrap();
        let detected = LockedIntegrities::detect(directory.path())
            .unwrap()
            .unwrap();
        assert!(
            apply_one(
                &detected,
                resolved("migrate", "1.0.0", Some(&sri(Sha512, b"other")))
            )
            .is_err()
        );
    }

    #[test]
    fn recorded_lockfile_enforces_pins_without_disabling_prefetch_or_mentioning_migrate() {
        let mut lf = lpm_lockfile::Lockfile::new();
        let original = sri(Sha512, b"original");
        let tampered = sri(Sha512, b"tampered");
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "bar".to_owned(),
            version: "1.0.0".to_owned(),
            source: Some("registry+https://registry.npmjs.org".to_owned()),
            integrity: Some(original),
            ..Default::default()
        });
        let pins = LockedIntegrities::from_recorded_lockfile(&lf)
            .unwrap()
            .expect("recorded lockfile should yield pins");
        assert!(!pins.is_migrated());
        let with = super::super::InstallExpectations {
            locked_integrities: Some(Arc::clone(&pins)),
            ..Default::default()
        };
        assert!(
            !with.hold_tarball_prefetch(&[]),
            "recorded lockfiles must keep speculative prefetch enabled"
        );
        let err = apply_one(&pins, resolved("bar", "1.0.0", Some(&tampered)))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("bar@1.0.0") && err.contains("lpm.lock"),
            "{err}"
        );
        assert!(!err.contains("lpm migrate"), "{err}");
    }

    #[test]
    fn locked_sha1_with_registry_sha512_records_also_verify_pin() {
        let locked_sha1 = sri(Sha1, b"original");
        let registry_sha512 = sri(Sha512, b"tampered");
        let mut pins = locked("bar", "1.0.0", &locked_sha1);
        pins.origin = LockedIntegrityOrigin::Recorded;
        let mut packages = vec![resolved("bar", "1.0.0", Some(&registry_sha512))];
        let key = install_pkg_key(&packages[0]);
        let (_restore, also_verify) = pins
            .apply(&mut packages, &mut [], &HashSet::new(), false, true)
            .unwrap();
        assert_eq!(
            packages[0].integrity.as_deref(),
            Some(registry_sha512.as_str())
        );
        let extra = also_verify.into_map();
        assert_eq!(extra.get(&key), Some(&vec![locked_sha1]));
    }

    #[test]
    fn recorded_lockfile_preserves_tarball_query_strings_and_indexes_git_and_workspace_rows() {
        let mut lf = lpm_lockfile::Lockfile::new();
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let git_hash = sri(Sha512, b"git-archive");
        let tarball_a = sri(Sha512, b"tarball-a");
        let tarball_b = sri(Sha512, b"tarball-b");
        let ws_hash = sri(Sha512, b"ws-pkg");
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "my-git".to_owned(),
            version: "1.0.0".to_owned(),
            source: Some(format!("git+https://github.com/Acme/Repo.git#{commit}")),
            integrity: Some(git_hash),
            ..Default::default()
        });
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "dl".to_owned(),
            version: "1.0.0".to_owned(),
            source: Some("tarball+https://host.example/dl?file=a.tgz".to_owned()),
            integrity: Some(tarball_a.clone()),
            ..Default::default()
        });
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "dl".to_owned(),
            version: "1.0.0".to_owned(),
            source: Some("tarball+https://host.example/dl?file=b.tgz".to_owned()),
            integrity: Some(tarball_b.clone()),
            ..Default::default()
        });
        lf.workspace_packages.insert(
            "ws-pkg@1.0.0#r-0".to_owned(),
            lpm_lockfile::LockedPackage {
                name: "ws-pkg".to_owned(),
                version: "1.0.0".to_owned(),
                source: Some("registry+https://registry.npmjs.org".to_owned()),
                integrity: Some(ws_hash.clone()),
                ..Default::default()
            },
        );
        let pins = LockedIntegrities::from_recorded_lockfile(&lf)
            .unwrap()
            .unwrap();
        assert_eq!(
            pins.tarball_integrity_for_url("https://host.example/dl?file=a.tgz"),
            Some(tarball_a.as_str())
        );
        assert_eq!(
            pins.tarball_integrity_for_url("https://host.example/dl?file=b.tgz"),
            Some(tarball_b.as_str())
        );

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("archive.tgz");
        std::fs::write(&file, b"tampered").unwrap();
        assert!(
            pins.check_git_file(
                &format!("git+https://github.com/acme/repo.git#{commit}"),
                &file
            )
            .is_err()
        );
        std::fs::write(&file, b"git-archive").unwrap();
        pins.check_git_file(
            &format!("git+https://github.com/acme/repo.git#{commit}"),
            &file,
        )
        .unwrap();

        assert!(
            apply_one(
                &pins,
                resolved("ws-pkg", "1.0.0", Some(&sri(Sha512, b"other")))
            )
            .is_err()
        );
        apply_one(&pins, resolved("ws-pkg", "1.0.0", Some(&ws_hash))).unwrap();
    }

    #[test]
    fn changed_manifest_tarball_urls_keeps_unchanged_weak_fragments_locked() {
        let url = "https://cdn.example/pkg.tgz";
        let sha1_old = sri(Sha1, b"v1");
        let sha256_old = sri(Sha256, b"v1");
        let sha256_new = sri(Sha256, b"v2");
        let sha512_old = sri(Sha512, b"v1");
        let sha512_new = sri(Sha512, b"v2");

        let mut lf = lpm_lockfile::Lockfile::new();
        let mut importer = lpm_lockfile::ImporterSnapshot::default();
        importer
            .dependencies
            .insert("pkg".to_owned(), format!("{url}#{sha1_old}"));
        lf.importers.insert(".".to_owned(), importer);
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "pkg".to_owned(),
            version: "1.0.0".to_owned(),
            source: Some(format!("tarball+{url}")),
            integrity: Some(sha512_old),
            ..Default::default()
        });
        let pins = LockedIntegrities::from_recorded_lockfile(&lf)
            .unwrap()
            .unwrap();

        // Unchanged `#sha1-` must NOT bypass the locked SHA-512 — even after
        // renaming the dependency alias or resolving through `catalog:`.
        let unchanged = HashMap::from([("pkg".to_owned(), format!("{url}#{sha1_old}"))]);
        assert!(!changed_manifest_tarball_urls(&unchanged, Some(&lf), Some(&pins)).contains(url));
        let renamed_alias = HashMap::from([("renamed".to_owned(), format!("{url}#{sha1_old}"))]);
        assert!(
            !changed_manifest_tarball_urls(&renamed_alias, Some(&lf), Some(&pins)).contains(url)
        );

        let mut catalog_lf = lpm_lockfile::Lockfile::new();
        let mut catalog_importer = lpm_lockfile::ImporterSnapshot::default();
        catalog_importer
            .dependencies
            .insert("pkg".to_owned(), "catalog:".to_owned());
        catalog_importer.catalogs.insert(
            "default".to_owned(),
            std::collections::BTreeMap::from([("pkg".to_owned(), format!("{url}#{sha1_old}"))]),
        );
        catalog_lf
            .importers
            .insert(".".to_owned(), catalog_importer);
        assert!(
            !changed_manifest_tarball_urls(&unchanged, Some(&catalog_lf), Some(&pins))
                .contains(url),
            "unchanged catalog: tarball fragment must stay locked"
        );

        // Updated `#sha256-` or `#sha512-` MUST override the stale lock pin.
        let updated_sha256 = HashMap::from([("pkg".to_owned(), format!("{url}#{sha256_new}"))]);
        assert!(
            changed_manifest_tarball_urls(&updated_sha256, Some(&lf), Some(&pins)).contains(url)
        );
        let updated_sha512 = HashMap::from([("pkg".to_owned(), format!("{url}#{sha512_new}"))]);
        assert!(
            changed_manifest_tarball_urls(&updated_sha512, Some(&lf), Some(&pins)).contains(url)
        );

        // Two aliases where one is unchanged keeps the URL locked.
        let mixed = HashMap::from([
            ("pkg".to_owned(), format!("{url}#{sha1_old}")),
            ("alias".to_owned(), format!("{url}#{sha256_new}")),
        ]);
        assert!(!changed_manifest_tarball_urls(&mixed, Some(&lf), Some(&pins)).contains(url));

        // Legacy lockfile without importer snapshot: disjoint `#sha256-` does
        // not bypass locked SHA-512, while disagreeing `#sha512-NEW` does.
        let mut legacy = lf.clone();
        legacy.importers.clear();
        let legacy_sha256 = HashMap::from([("pkg".to_owned(), format!("{url}#{sha256_old}"))]);
        assert!(
            !changed_manifest_tarball_urls(&legacy_sha256, Some(&legacy), Some(&pins))
                .contains(url)
        );
        assert!(
            changed_manifest_tarball_urls(&updated_sha512, Some(&legacy), Some(&pins))
                .contains(url)
        );
    }

    #[test]
    fn contradictory_pins_in_recorded_lockfile_are_refused() {
        let mut lf = lpm_lockfile::Lockfile::new();
        lf.packages.push(lpm_lockfile::LockedPackage {
            name: "dup".to_owned(),
            version: "1.0.0".to_owned(),
            source: Some("registry+https://registry.npmjs.org".to_owned()),
            integrity: Some(sri(Sha512, b"one")),
            ..Default::default()
        });
        lf.workspace_packages.insert(
            "dup@1.0.0#r-1".to_owned(),
            lpm_lockfile::LockedPackage {
                name: "dup".to_owned(),
                version: "1.0.0".to_owned(),
                source: Some("registry+https://registry.npmjs.org".to_owned()),
                integrity: Some(sri(Sha512, b"two")),
                ..Default::default()
            },
        );
        let err = LockedIntegrities::from_recorded_lockfile(&lf)
            .unwrap_err()
            .to_string();
        assert!(err.contains("contradictory integrity hashes"), "{err}");
    }
}
