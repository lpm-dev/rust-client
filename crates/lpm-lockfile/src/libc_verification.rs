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

use crate::error::LockfileError;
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
    /// The integrity of the artifact the answer describes, which the rows it
    /// fills must have locked.
    pub integrity: Option<String>,
    pub libc: Vec<String>,
}

#[derive(Default)]
struct Ledger {
    /// Registry answers by source, `name@version` and locked integrity.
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

pub fn libc_verification_generation() -> u64 {
    generation()
}

pub(crate) fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

/// Identifies the locked artifact an answer is for. A row without integrity
/// still names one artifact, since npm never republishes a version.
fn answer_key(source: Option<&str>, name: &str, version: &str, integrity: Option<&str>) -> String {
    let source = source.unwrap_or_default();
    let integrity = integrity.unwrap_or_default();
    let mut key =
        String::with_capacity(source.len() + name.len() + version.len() + integrity.len() + 3);
    key.push_str(source);
    key.push('\n');
    key.push_str(name);
    key.push('@');
    key.push_str(version);
    key.push('\n');
    key.push_str(integrity);
    key
}

fn row_key(package: &LockedPackage) -> String {
    answer_key(
        package.source.as_deref(),
        &package.name,
        &package.version,
        package.integrity.as_deref(),
    )
}

fn candidate_key(candidate: &LibcVerificationCandidate) -> String {
    answer_key(
        candidate.source.as_deref(),
        &candidate.name,
        &candidate.version,
        candidate.integrity.as_deref(),
    )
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
        // Lockfiles from before sources were recorded; `@lpm.dev` packages
        // come from the LPM registry and their names never go to npm.
        None => !package.name.starts_with("@lpm.dev/"),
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
            verification.integrity.as_deref(),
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

impl LibcVerificationCandidate {
    /// Identifies the locked artifact this row's answer is for.
    pub fn answer_key(&self) -> String {
        candidate_key(self)
    }
}

impl LibcVerification {
    /// Identifies the locked artifact this answer is for.
    pub fn answer_key(&self) -> String {
        answer_key(
            self.source.as_deref(),
            &self.name,
            &self.version,
            self.integrity.as_deref(),
        )
    }
}

/// Forget which rows a command asked about without an answer, so the next
/// command in a long-lived process asks again.
pub fn forget_libc_verification_attempts() {
    ledger().attempted.clear();
}

/// Note rows the registry was asked about without an answer, so this command
/// doesn't ask again; they stay unverified.
pub fn record_libc_verification_attempts(candidates: &[LibcVerificationCandidate]) {
    let mut ledger = ledger();
    for candidate in candidates {
        let key = candidate_key(candidate);
        if !ledger.verified.contains_key(&key) {
            ledger.attempted.insert(key);
        }
    }
}

impl Lockfile {
    /// Whether this is an older lockfile with rows whose `libc` a version-14
    /// write still has to record: rows still unverified, and rows this process
    /// filled in when parsing. Before any verification its tree may have been
    /// built from the unfilled rows, so it can't be treated as up to date;
    /// after verification, [`Self::libc_answers_key`] tells.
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

    /// What this process knows about the `libc` of an older lockfile's rows: a
    /// digest of every row that needs verifying, with its answer or with none
    /// yet. `None` for version 14 and later and for lockfiles without such
    /// rows. An install records it beside the tree it built, so a later install
    /// of the same lockfile can tell whether that tree used the same answers.
    pub fn libc_answers_key(&self) -> Option<String> {
        use sha2::Digest as _;

        if self.metadata.lockfile_version >= LOCKFILE_VERSION_WITH_VERIFIED_LIBC {
            return None;
        }
        let ledger = ledger();
        let mut rows: Vec<(String, Option<&Vec<String>>)> = self
            .packages
            .iter()
            .chain(self.workspace_packages.values())
            .filter(|package| is_npm_registry_row(package))
            .filter_map(|package| {
                let key = row_key(package);
                let answer = ledger.verified.get(&key);
                (answer.is_some() || row_needs_verification(package)).then_some((key, answer))
            })
            .collect();
        if rows.is_empty() {
            return None;
        }
        rows.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        rows.dedup_by(|left, right| left.0 == right.0);
        let mut hasher = sha2::Sha256::new();
        for (key, answer) in &rows {
            hasher.update(key.as_bytes());
            match answer {
                Some(libc) => {
                    hasher.update(b"\0=");
                    for value in libc.iter() {
                        hasher.update(value.as_bytes());
                        hasher.update(b",");
                    }
                }
                None => hasher.update(b"\0?"),
            }
            hasher.update(b"\n");
        }
        Some(hex::encode(&hasher.finalize()[..16]))
    }

    /// Whether `package`, a row of this lockfile, is a Linux native row an
    /// older release may have locked without its `libc` restriction, with no
    /// answer in this process to fill it in. An install that knew the answer
    /// may have left the row out, so readers of the installed tree treat such
    /// a row as one the platform may skip.
    pub fn libc_may_be_missing(&self, package: &LockedPackage) -> bool {
        self.metadata.lockfile_version < LOCKFILE_VERSION_WITH_VERIFIED_LIBC
            && row_needs_verification(package)
            && !ledger().verified.contains_key(&row_key(package))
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
        self.libc_verification_candidates_where(|_| true)
    }

    /// [`Self::libc_verification_candidates`] among the rows `include` accepts.
    pub fn libc_verification_candidates_where(
        &self,
        include: impl Fn(&LockedPackage) -> bool,
    ) -> Vec<LibcVerificationCandidate> {
        if self.metadata.lockfile_version >= LOCKFILE_VERSION_WITH_VERIFIED_LIBC {
            return Vec::new();
        }
        let ledger = ledger();
        let mut seen = HashSet::new();
        self.packages
            .iter()
            .chain(self.workspace_packages.values())
            .filter(|package| row_needs_verification(package) && include(package))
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

/// Whether every one of `rows` that may lack its `libc` has an answer in this
/// process.
pub(crate) fn rows_verified<'a>(rows: impl Iterator<Item = &'a LockedPackage>) -> bool {
    let mut rows = rows
        .filter(|package| row_needs_verification(package))
        .peekable();
    if rows.peek().is_none() {
        return true;
    }
    let ledger = ledger();
    rows.all(|package| ledger.verified.contains_key(&row_key(package)))
}

/// Fill recorded answers into a freshly parsed older lockfile and note the
/// rows no answer covers yet.
pub(crate) fn fill_after_parse(lockfile: &mut Lockfile) {
    if lockfile.metadata.lockfile_version >= LOCKFILE_VERSION_WITH_VERIFIED_LIBC {
        return;
    }
    let mut ledger = ledger();
    let prev_unverified = ledger.unverified.len();
    fill_rows(lockfile, &mut ledger, true);
    if ledger.unverified.len() != prev_unverified {
        GENERATION.fetch_add(1, Ordering::Relaxed);
    }
}

/// The lockfile to serialize: recorded answers filled into rows parsed before
/// they arrived, and version 14 withheld while a row carried over from an
/// older lockfile is still unverified.
pub(crate) fn lockfile_for_write(lockfile: &Lockfile) -> Result<Cow<'_, Lockfile>, LockfileError> {
    let mut ledger = ledger();
    if ledger.verified.is_empty() && ledger.unverified.is_empty() {
        return Ok(Cow::Borrowed(lockfile));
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
        return Ok(Cow::Borrowed(lockfile));
    }
    let mut lockfile = lockfile.clone();
    if withhold_version {
        lockfile.set_lockfile_version(LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES)?;
    }
    if fillable {
        fill_rows(&mut lockfile, &mut ledger, false);
    }
    Ok(Cow::Owned(lockfile))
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
        verify_artifact(name, None, libc);
    }

    fn verify_artifact(name: &str, integrity: Option<&str>, libc: &[&str]) {
        record_libc_verifications([LibcVerification {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            source: Some(NPM.to_string()),
            integrity: integrity.map(str::to_string),
            libc: libc.iter().map(|value| (*value).to_string()).collect(),
        }]);
    }

    fn with_native_integrity(mut lockfile: Lockfile, native: &str, integrity: &str) -> Lockfile {
        for package in &mut lockfile.packages {
            if package.name == native {
                package.integrity = Some(integrity.to_string());
            }
        }
        lockfile
    }

    #[test]
    fn a_source_less_lpm_dev_row_is_never_checked_against_npm() {
        let native = "@lpm.dev/acme.libc-native";
        let mut lockfile = older_lockfile(native, "libc-lpm-dev-pure");
        for package in &mut lockfile.packages {
            package.source = None;
        }

        assert!(
            lockfile.libc_verification_candidates().is_empty(),
            "a private package name must not reach the public registry"
        );
        assert!(!lockfile.libc_may_be_missing(row(&lockfile, native)));
    }

    #[test]
    fn a_native_row_may_be_missing_libc_only_in_an_older_lockfile_until_an_answer_covers_it() {
        let (native, pure) = ("libc-maybe-native", "libc-maybe-pure");
        let older = older_lockfile(native, pure);
        assert!(older.libc_may_be_missing(row(&older, native)));
        assert!(!older.libc_may_be_missing(row(&older, pure)));

        let mut current = older.clone();
        current.metadata.lockfile_version = LOCKFILE_VERSION;
        assert!(!current.libc_may_be_missing(row(&current, native)));

        // An answer that the package has no libc restriction leaves the row
        // unchanged, but it is no longer unknown.
        verify(native, &[]);
        assert!(!older.libc_may_be_missing(row(&older, native)));
    }

    #[test]
    fn libc_answers_key_changes_when_an_unanswered_row_gets_its_answer() {
        let native = "libc-key-native";
        let text = older_lockfile(native, "libc-key-pure").to_toml().unwrap();
        let unanswered = Lockfile::from_toml(&text).unwrap().libc_answers_key();
        assert!(unanswered.is_some());
        assert_eq!(
            Lockfile::from_toml(&text).unwrap().libc_answers_key(),
            unanswered,
            "the same knowledge gives the same key"
        );

        verify(native, &["musl"]);
        let answered = Lockfile::from_toml(&text).unwrap().libc_answers_key();

        assert!(answered.is_some());
        assert_ne!(answered, unanswered);
    }

    #[test]
    fn libc_answers_key_is_none_without_rows_to_verify() {
        let mut current = older_lockfile("libc-nokey-native", "libc-nokey-pure");
        current.metadata.lockfile_version = LOCKFILE_VERSION_WITH_VERIFIED_LIBC;
        assert_eq!(current.libc_answers_key(), None);

        let mut pure_only = older_lockfile("libc-nokey-other", "libc-nokey-pure-2");
        pure_only.packages.retain(|package| package.os.is_empty());
        assert_eq!(pure_only.libc_answers_key(), None);
    }

    #[test]
    fn an_answer_for_one_artifact_leaves_another_artifact_of_the_same_version_unverified() {
        let native = "libc-artifact-native";
        let answered_integrity = format!("sha512-{}==", "A".repeat(86));
        let other_integrity = format!("sha512-{}==", "Q".repeat(86));
        let answered = with_native_integrity(
            older_lockfile(native, "libc-artifact-pure"),
            native,
            &answered_integrity,
        );
        let other = with_native_integrity(
            older_lockfile(native, "libc-artifact-pure"),
            native,
            &other_integrity,
        );
        verify_artifact(native, Some(&answered_integrity), &["musl"]);

        let answered = Lockfile::from_toml(&answered.to_toml().unwrap()).unwrap();
        let other = Lockfile::from_toml(&other.to_toml().unwrap()).unwrap();

        assert_eq!(row(&answered, native).libc, ["musl"]);
        assert!(row(&other, native).libc.is_empty());
        assert_eq!(
            other
                .libc_verification_candidates()
                .iter()
                .map(|candidate| candidate.integrity.as_deref())
                .collect::<Vec<_>>(),
            [Some(other_integrity.as_str())]
        );
        assert!(!other.libc_verification_complete());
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
    fn withholding_the_version_readdresses_a_union_row_with_an_optional_peer_edge() {
        let (native, pure, consumer) = (
            "libc-optpeer-native",
            "libc-optpeer-pure",
            "libc-optpeer-consumer",
        );
        let text = older_lockfile(native, pure).to_toml().unwrap();
        let mut importer = Lockfile::from_toml(&text).unwrap();
        importer.metadata.lockfile_version = LOCKFILE_VERSION;
        importer.add_package(LockedPackage {
            instance_id: Some(instance(consumer)),
            name: consumer.to_string(),
            version: "1.0.0".to_string(),
            source: Some(NPM.to_string()),
            peer_edges: vec![lpm_common::PeerEdge::registry(pure, pure, "1.0.0").optional(true)],
            peer_targets: BTreeMap::from([(pure.to_string(), instance(pure))]),
            ..LockedPackage::default()
        });
        importer.root_resolutions.insert(
            consumer.to_string(),
            LockedRootResolution {
                instance_id: Some(instance(consumer)),
                package: consumer.to_string(),
                version: "1.0.0".to_string(),
                source: Some(NPM.to_string()),
            },
        );
        importer
            .importers
            .get_mut(".")
            .unwrap()
            .dependencies
            .insert(consumer.to_string(), "1.0.0".to_string());
        let mut union = Lockfile::new();
        union.absorb_importer("packages/app", importer).unwrap();
        assert_eq!(union.metadata.lockfile_version, LOCKFILE_VERSION);

        let written = union
            .to_toml()
            .expect("the union is written at the withheld version");
        let reread = crate::ValidatedLockfile::from_toml(&written)
            .expect("every row matches its version 13 address");

        assert_eq!(
            reread.as_lockfile().metadata.lockfile_version,
            LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
        );
        assert!(
            row(reread.as_lockfile(), consumer)
                .peer_edges
                .iter()
                .all(|edge| !edge.optional),
            "{written}"
        );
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
        parsed.set_lockfile_version(LOCKFILE_VERSION).unwrap();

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
