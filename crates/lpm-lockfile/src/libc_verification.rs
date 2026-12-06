//! Verify the `libc` restriction that rows of older lockfiles may have lost.
//!
//! Before lockfile version 14 a writer could record a Linux native build from
//! npm's abbreviated packument, which drops `libc`. Such a row reads as "no
//! libc restriction" and installs on glibc and musl hosts alike. An install
//! asks the registry for those rows' version documents and records the answers
//! here before it relies on the lockfile: parsing an older lockfile fills the
//! recovered values in, writing fills them into rows parsed before the answers
//! arrived, and a lockfile is labelled version 14 only once none of the rows it
//! carries over from an older lockfile is still unverified.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use crate::model::{
    LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES, LOCKFILE_VERSION_WITH_VERIFIED_LIBC, LockedPackage,
    Lockfile, workspace_package_id_for_version,
};
use crate::source::SourceRef;

/// A row whose `libc` restriction the version's registry document must confirm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibcVerificationCandidate {
    pub name: String,
    pub version: String,
    /// The row's `source`, which also identifies the answer.
    pub source: Option<String>,
    /// The registry recorded in the row's `source`, if it names one.
    pub registry: Option<String>,
    /// The locked artifact's integrity; an answer must describe this artifact.
    pub integrity: Option<String>,
}

/// The `libc` restriction a registry document gives a locked artifact; empty
/// when the version has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibcVerification {
    pub name: String,
    pub version: String,
    /// The `source` of the rows this answer is for.
    pub source: Option<String>,
    pub libc: Vec<String>,
}

#[derive(Default)]
struct Ledger {
    /// Registry answers by source and `name@version`.
    verified: HashMap<String, Vec<String>>,
    /// Rows parsed from an older lockfile that no answer covers yet.
    unverified: HashSet<String>,
    /// Rows this process asked the registry about without an answer.
    attempted: HashSet<String>,
}

static LEDGER: LazyLock<Mutex<Ledger>> = LazyLock::new(Mutex::default);

/// Bumped whenever answers are recorded, so parses cached before them are not
/// reused.
static GENERATION: AtomicU64 = AtomicU64::new(0);

fn ledger() -> MutexGuard<'static, Ledger> {
    LEDGER.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

fn answer_key(source: Option<&str>, name: &str, version: &str) -> String {
    let source = source.unwrap_or_default();
    let mut key = String::with_capacity(source.len() + name.len() + version.len() + 2);
    key.push_str(source);
    key.push('\n');
    key.push_str(name);
    key.push('@');
    key.push_str(version);
    key
}

fn row_key(package: &LockedPackage) -> String {
    answer_key(package.source.as_deref(), &package.name, &package.version)
}

/// Only rows resolved from npm's registry could have come from its abbreviated
/// packument; other registries were read through paths that keep `libc`.
fn row_needs_verification(package: &LockedPackage) -> bool {
    lpm_common::platform::libc_restriction_may_be_missing(
        package.os.iter().map(String::as_str),
        !package.cpu.is_empty(),
        !package.libc.is_empty(),
    ) && is_npm_registry_row(package)
}

fn is_npm_registry_row(package: &LockedPackage) -> bool {
    match package.source_ref() {
        None => true,
        Some(Ok(SourceRef::Registry(url))) => {
            url.trim_end_matches('/') == lpm_common::NPM_REGISTRY_URL
        }
        Some(_) => false,
    }
}

/// Record registry answers for rows of older lockfiles. Later parses and
/// writes of those lockfiles use them.
pub fn record_libc_verifications(verifications: impl IntoIterator<Item = LibcVerification>) {
    let mut ledger = ledger();
    let mut recorded = false;
    for verification in verifications {
        let key = answer_key(
            verification.source.as_deref(),
            &verification.name,
            &verification.version,
        );
        ledger.unverified.remove(&key);
        ledger.attempted.remove(&key);
        ledger.verified.insert(key, verification.libc);
        recorded = true;
    }
    if recorded {
        GENERATION.fetch_add(1, Ordering::AcqRel);
    }
}

/// Note rows the registry was asked about without an answer, so this process
/// doesn't ask again; they stay unverified.
pub fn record_libc_verification_attempts(candidates: &[LibcVerificationCandidate]) {
    let mut ledger = ledger();
    for candidate in candidates {
        let key = answer_key(
            candidate.source.as_deref(),
            &candidate.name,
            &candidate.version,
        );
        if !ledger.verified.contains_key(&key) {
            ledger.attempted.insert(key);
        }
    }
}

impl Lockfile {
    /// Whether this is an older lockfile with rows whose `libc` a version-14
    /// write still has to record: rows still unverified, and rows this process
    /// filled in when parsing. An install from it can't be treated as already
    /// up to date, since its tree may have been built from the unfilled rows.
    pub fn libc_upgrade_pending(&self) -> bool {
        if self.metadata.lockfile_version >= LOCKFILE_VERSION_WITH_VERIFIED_LIBC {
            return false;
        }
        let ledger = ledger();
        self.packages
            .iter()
            .chain(self.workspace_packages.values())
            .any(|package| {
                row_needs_verification(package)
                    || (is_npm_registry_row(package)
                        && ledger.verified.contains_key(&row_key(package)))
            })
    }

    /// Whether every row an older lockfile needs verified has an answer in this
    /// process, so writing it now records version 14.
    pub fn libc_verification_complete(&self) -> bool {
        self.libc_verification_candidates().is_empty() && self.libc_unanswered_attempts().is_empty()
    }

    fn libc_unanswered_attempts(&self) -> Vec<String> {
        if self.metadata.lockfile_version >= LOCKFILE_VERSION_WITH_VERIFIED_LIBC {
            return Vec::new();
        }
        let ledger = ledger();
        self.packages
            .iter()
            .chain(self.workspace_packages.values())
            .filter(|package| row_needs_verification(package))
            .map(row_key)
            .filter(|key| ledger.attempted.contains(key))
            .collect()
    }

    /// Rows of an older lockfile whose `libc` restriction the registry has not
    /// confirmed in this process. Empty for version 14 and later.
    pub fn libc_verification_candidates(&self) -> Vec<LibcVerificationCandidate> {
        if self.metadata.lockfile_version >= LOCKFILE_VERSION_WITH_VERIFIED_LIBC {
            return Vec::new();
        }
        let ledger = ledger();
        let mut seen = HashSet::new();
        self.packages
            .iter()
            .chain(self.workspace_packages.values())
            .filter(|package| row_needs_verification(package))
            .filter_map(|package| {
                let key = row_key(package);
                (!ledger.verified.contains_key(&key)
                    && !ledger.attempted.contains(&key)
                    && seen.insert(key))
                .then(|| LibcVerificationCandidate {
                    name: package.name.clone(),
                    version: package.version.clone(),
                    source: package.source.clone(),
                    registry: match package.source_ref() {
                        Some(Ok(SourceRef::Registry(url))) => Some(url.to_owned()),
                        _ => None,
                    },
                    integrity: package.integrity.clone(),
                })
            })
            .collect()
    }
}

/// Fill recorded answers into a freshly parsed older lockfile and note the
/// rows no answer covers yet.
pub(crate) fn fill_after_parse(lockfile: &mut Lockfile) {
    if lockfile.metadata.lockfile_version >= LOCKFILE_VERSION_WITH_VERIFIED_LIBC {
        return;
    }
    let mut ledger = ledger();
    fill_rows(lockfile, &mut ledger, true);
}

/// The lockfile to serialize: recorded answers filled into rows parsed before
/// they arrived, and version 14 withheld while a row carried over from an
/// older lockfile is still unverified.
pub(crate) fn lockfile_for_write(lockfile: &Lockfile) -> Cow<'_, Lockfile> {
    let mut ledger = ledger();
    if ledger.verified.is_empty() && ledger.unverified.is_empty() {
        return Cow::Borrowed(lockfile);
    }
    let mut fillable = false;
    let mut unverified = false;
    for package in lockfile
        .packages
        .iter()
        .chain(lockfile.workspace_packages.values())
        .filter(|package| row_needs_verification(package))
    {
        let key = row_key(package);
        match ledger.verified.get(&key) {
            Some(libc) => fillable |= !libc.is_empty(),
            None => unverified |= ledger.unverified.contains(&key),
        }
    }
    let withhold_version =
        unverified && lockfile.metadata.lockfile_version >= LOCKFILE_VERSION_WITH_VERIFIED_LIBC;
    if !fillable && !withhold_version {
        return Cow::Borrowed(lockfile);
    }
    let mut lockfile = lockfile.clone();
    if withhold_version {
        lockfile.metadata.lockfile_version = LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;
    }
    if fillable {
        fill_rows(&mut lockfile, &mut ledger, false);
    }
    Cow::Owned(lockfile)
}

fn fill_rows(lockfile: &mut Lockfile, ledger: &mut Ledger, note_unverified: bool) {
    for package in &mut lockfile.packages {
        fill_row(package, ledger, note_unverified);
    }
    if lockfile.workspace_packages.is_empty() {
        return;
    }
    // Workspace rows are keyed by a hash of their content, `libc` included,
    // so a filled row moves to a new key and its importers follow it.
    let version = lockfile.metadata.lockfile_version;
    let mut moved: HashMap<String, String> = HashMap::new();
    let rows = std::mem::take(&mut lockfile.workspace_packages);
    let mut rekeyed = BTreeMap::new();
    for (id, mut package) in rows {
        if fill_row(&mut package, ledger, note_unverified) {
            let new_id = workspace_package_id_for_version(&package, version);
            moved.insert(id, new_id.clone());
            rekeyed.entry(new_id).or_insert(package);
        } else {
            rekeyed.entry(id).or_insert(package);
        }
    }
    lockfile.workspace_packages = rekeyed;
    if moved.is_empty() {
        return;
    }
    for snapshot in lockfile.importers.values_mut() {
        let mut kept = HashSet::with_capacity(snapshot.locked_packages.len());
        snapshot.locked_packages = std::mem::take(&mut snapshot.locked_packages)
            .into_iter()
            .map(|id| moved.get(&id).cloned().unwrap_or(id))
            .filter(|id| kept.insert(id.clone()))
            .collect();
    }
}

/// Returns whether the row's `libc` changed.
fn fill_row(package: &mut LockedPackage, ledger: &mut Ledger, note_unverified: bool) -> bool {
    if !row_needs_verification(package) {
        return false;
    }
    let key = row_key(package);
    match ledger.verified.get(&key) {
        Some(libc) if !libc.is_empty() => {
            package.libc = libc.clone();
            true
        }
        Some(_) => false,
        None => {
            if note_unverified {
                ledger.unverified.insert(key);
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LOCKFILE_VERSION, LockedRootResolution};

    // The ledger is process-wide, so every test uses package names of its own.
    const NPM: &str = "registry+https://registry.npmjs.org";

    fn instance(name: &str) -> lpm_common::PackageInstanceId {
        lpm_common::PackageInstanceId::derive(name, "1.0.0", NPM, &format!("root/{name}"))
    }

    /// A version-13 lockfile whose root depends on `native`, a Linux build that
    /// records no `libc`, and on `pure`, which has no platform restriction.
    fn older_lockfile(native: &str, pure: &str) -> Lockfile {
        let mut lockfile = Lockfile::new();
        lockfile.metadata.lockfile_version = LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES;
        let mut importer = crate::ImporterSnapshot::default();
        for name in [native, pure] {
            importer
                .dependencies
                .insert(name.to_string(), "1.0.0".to_string());
            let is_native = name == native;
            lockfile.add_package(LockedPackage {
                instance_id: Some(instance(name)),
                name: name.to_string(),
                version: "1.0.0".to_string(),
                source: Some(NPM.to_string()),
                os: if is_native {
                    vec!["linux".to_string()]
                } else {
                    Vec::new()
                },
                cpu: if is_native {
                    vec!["arm64".to_string()]
                } else {
                    Vec::new()
                },
                ..LockedPackage::default()
            });
            lockfile.root_resolutions.insert(
                name.to_string(),
                LockedRootResolution {
                    instance_id: Some(instance(name)),
                    package: name.to_string(),
                    version: "1.0.0".to_string(),
                    source: Some(NPM.to_string()),
                },
            );
        }
        lockfile.importers.insert(".".to_string(), importer);
        lockfile
    }

    fn row<'a>(lockfile: &'a Lockfile, name: &str) -> &'a LockedPackage {
        lockfile
            .packages
            .iter()
            .chain(lockfile.workspace_packages.values())
            .find(|package| package.name == name)
            .unwrap_or_else(|| panic!("{name} is locked"))
    }

    fn verify(name: &str, libc: &[&str]) {
        record_libc_verifications([LibcVerification {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            source: Some(NPM.to_string()),
            libc: libc.iter().map(|value| (*value).to_string()).collect(),
        }]);
    }

    #[test]
    fn older_lockfile_lists_only_linux_native_rows_without_libc_as_candidates() {
        let text = older_lockfile("libc-list-native", "libc-list-pure")
            .to_toml()
            .unwrap();
        let lockfile = Lockfile::from_toml(&text).unwrap();

        assert_eq!(
            lockfile.libc_verification_candidates(),
            vec![LibcVerificationCandidate {
                name: "libc-list-native".to_string(),
                version: "1.0.0".to_string(),
                source: Some(NPM.to_string()),
                registry: Some("https://registry.npmjs.org".to_string()),
                integrity: None,
            }]
        );
    }

    #[test]
    fn an_npm_answer_leaves_the_same_version_from_another_registry_unchanged() {
        let mut lockfile = older_lockfile("libc-mirror-native", "libc-mirror-pure");
        let mut mirrored = lockfile
            .packages
            .iter()
            .find(|package| package.name == "libc-mirror-native")
            .unwrap()
            .clone();
        mirrored.name = "libc-mirror-native".to_string();
        mirrored.source = Some("registry+https://mirror.example".to_string());
        mirrored.instance_id = Some(lpm_common::PackageInstanceId::derive(
            "libc-mirror-native",
            "1.0.0",
            "registry+https://mirror.example",
            "root/mirror",
        ));
        lockfile.root_resolutions.insert(
            "mirrored".to_string(),
            LockedRootResolution {
                instance_id: mirrored.instance_id,
                package: mirrored.name.clone(),
                version: mirrored.version.clone(),
                source: mirrored.source.clone(),
            },
        );
        lockfile.add_package(mirrored);
        lockfile
            .importers
            .get_mut(".")
            .unwrap()
            .dependencies
            .insert(
                "mirrored".to_string(),
                "npm:libc-mirror-native@1.0.0".to_string(),
            );
        let text = lockfile.to_toml().unwrap();
        verify("libc-mirror-native", &["musl"]);

        let parsed = Lockfile::from_toml(&text).unwrap();

        // Only npm's abbreviated packument drops libc, so the mirror's row is
        // never a candidate and keeps exactly what it recorded.
        assert!(parsed.libc_verification_candidates().is_empty());
        for package in parsed
            .packages
            .iter()
            .filter(|p| p.name == "libc-mirror-native")
        {
            let expected: &[&str] = if package.source.as_deref() == Some(NPM) {
                &["musl"]
            } else {
                &[]
            };
            assert_eq!(package.libc, expected);
        }
    }

    #[test]
    fn current_lockfile_has_no_libc_verification_candidates() {
        let mut lockfile = older_lockfile("libc-current-native", "libc-current-pure");
        lockfile.metadata.lockfile_version = LOCKFILE_VERSION_WITH_VERIFIED_LIBC;

        assert!(lockfile.libc_verification_candidates().is_empty());
    }

    #[test]
    fn parsing_an_older_lockfile_fills_in_the_recorded_libc() {
        let text = older_lockfile("libc-parse-native", "libc-parse-pure")
            .to_toml()
            .unwrap();
        verify("libc-parse-native", &["musl"]);

        let lockfile = Lockfile::from_toml(&text).unwrap();

        assert_eq!(row(&lockfile, "libc-parse-native").libc, ["musl"]);
        assert!(row(&lockfile, "libc-parse-pure").libc.is_empty());
        assert!(lockfile.libc_verification_candidates().is_empty());
    }

    #[test]
    fn writing_withholds_the_current_version_while_a_carried_over_row_is_unverified() {
        let text = older_lockfile("libc-withhold-native", "libc-withhold-pure")
            .to_toml()
            .unwrap();
        let mut lockfile = Lockfile::from_toml(&text).unwrap();
        lockfile.metadata.lockfile_version = LOCKFILE_VERSION;

        let written = Lockfile::from_toml(&lockfile.to_toml().unwrap()).unwrap();

        assert_eq!(
            written.metadata.lockfile_version,
            LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
        );
        assert!(row(&written, "libc-withhold-native").libc.is_empty());
    }

    #[test]
    fn writing_fills_in_libc_recorded_after_the_lockfile_was_parsed() {
        let text = older_lockfile("libc-late-native", "libc-late-pure")
            .to_toml()
            .unwrap();
        let mut lockfile = Lockfile::from_toml(&text).unwrap();
        verify("libc-late-native", &["musl"]);
        lockfile.metadata.lockfile_version = LOCKFILE_VERSION;

        let written = Lockfile::from_toml(&lockfile.to_toml().unwrap()).unwrap();

        assert_eq!(written.metadata.lockfile_version, LOCKFILE_VERSION);
        assert_eq!(row(&written, "libc-late-native").libc, ["musl"]);
    }

    #[test]
    fn a_row_verified_to_have_no_libc_is_written_unchanged_at_the_current_version() {
        let text = older_lockfile("libc-none-native", "libc-none-pure")
            .to_toml()
            .unwrap();
        let mut lockfile = Lockfile::from_toml(&text).unwrap();
        verify("libc-none-native", &[]);
        lockfile.metadata.lockfile_version = LOCKFILE_VERSION;

        let written = Lockfile::from_toml(&lockfile.to_toml().unwrap()).unwrap();

        assert_eq!(written.metadata.lockfile_version, LOCKFILE_VERSION);
        assert!(row(&written, "libc-none-native").libc.is_empty());
    }

    #[test]
    fn writing_a_union_parsed_before_the_answer_moves_the_filled_row_with_its_importers() {
        let mut union = Lockfile::new();
        union
            .absorb_importer(
                "packages/app",
                older_lockfile("libc-late-union-native", "libc-late-union-pure"),
            )
            .unwrap();
        let mut parsed = Lockfile::from_toml(&union.to_toml().unwrap()).unwrap();
        verify("libc-late-union-native", &["musl"]);
        parsed.metadata.lockfile_version = LOCKFILE_VERSION;

        let written = Lockfile::from_toml(&parsed.to_toml().unwrap()).unwrap();

        assert_eq!(written.metadata.lockfile_version, LOCKFILE_VERSION);
        let native = row(&written, "libc-late-union-native");
        assert_eq!(native.libc, ["musl"]);
        let id = workspace_package_id_for_version(native, written.metadata.lockfile_version);
        assert!(
            written.importers["packages/app"]
                .locked_packages
                .contains(&id)
        );
        assert_eq!(
            row(
                &written.project_importer("packages/app").unwrap(),
                "libc-late-union-native"
            )
            .libc,
            ["musl"]
        );
    }

    #[test]
    fn filling_a_workspace_row_moves_it_to_its_new_content_key_with_its_importers() {
        let mut union = Lockfile::new();
        union
            .absorb_importer(
                "packages/app",
                older_lockfile("libc-union-native", "libc-union-pure"),
            )
            .unwrap();
        assert_eq!(
            union.metadata.lockfile_version,
            LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
        );
        let text = union.to_toml().unwrap();
        verify("libc-union-native", &["musl"]);

        let parsed = Lockfile::from_toml(&text).unwrap();
        let reparsed = Lockfile::from_toml(&parsed.to_toml().unwrap()).unwrap();

        let native = row(&reparsed, "libc-union-native");
        assert_eq!(native.libc, ["musl"]);
        let id = workspace_package_id_for_version(native, reparsed.metadata.lockfile_version);
        assert!(reparsed.workspace_packages.contains_key(&id));
        assert!(
            reparsed.importers["packages/app"]
                .locked_packages
                .contains(&id)
        );
        let projection = reparsed.project_importer("packages/app").unwrap();
        assert_eq!(row(&projection, "libc-union-native").libc, ["musl"]);
    }
}
