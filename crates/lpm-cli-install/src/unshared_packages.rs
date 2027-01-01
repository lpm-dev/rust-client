//! Packages a project's own tools write into.
//!
//! Projects that install a package with the same dependencies link to one
//! copy of it in the store. A tool that writes into that copy, or beside it,
//! changes it for all of them: `prisma generate` puts one project's client in
//! front of every other project's code, and a patch-package patch reaches
//! projects that don't have it. These packages get a copy per project
//! instead.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use lpm_common::{LpmError, LpmRoot};
use lpm_store::CopyOwners;
use lpm_workspace::PackageJson;
use sha2::{Digest, Sha256};

/// Packages whose generator writes its output into the installed package, or
/// into a folder beside it that the package loads by name.
const GENERATED_INTO: &[&str] = &[
    "@pothos/plugin-prisma",
    "@prisma/client",
    "@zenstackhq/runtime",
    "kysely-codegen",
    "nexus-prisma",
];

/// Tools that change files of other installed packages in place, and the
/// packages they change.
const REWRITERS: &[(&[&str], &[&str])] = &[
    (&["@effect/language-service", "ts-patch"], &["typescript"]),
    (
        &[
            "@electron-forge/cli",
            "@electron/rebuild",
            "electron-builder",
            "electron-rebuild",
        ],
        NATIVE_ADDONS,
    ),
];

/// Addons that load only in the runtime they were built for, which Electron's
/// tools build again for Electron.
const NATIVE_ADDONS: &[&str] = &[
    "@journeyapps/sqlcipher",
    "@serialport/bindings-cpp",
    "bcrypt",
    "better-sqlite3",
    "better-sqlite3-multiple-ciphers",
    "bufferutil",
    "canvas",
    "classic-level",
    "cpu-features",
    "ffi-napi",
    "iohook",
    "keytar",
    "leveldown",
    "lmdb",
    "native-keymap",
    "node-hid",
    "node-pty",
    "nodegit",
    "ref-napi",
    "registry-js",
    "robotjs",
    "rocksdb",
    "sqlite3",
    "uiohook-napi",
    "usb",
    "utf-8-validate",
    "zeromq",
];

const PATCH_PACKAGE: &str = "patch-package";
const DEFAULT_PATCH_DIR: &str = "patches";
const PATCH_FILE_SIZE_CAP_BYTES: u64 = 64 * 1024 * 1024;

/// Whose copies an install record describes: the project's own, or those of
/// the workspace it is a member of.
const OWNED_BY_PROJECT: &str = "project";
const OWNED_BY_WORKSPACE: &str = "workspace";
/// What it says of them when there are none.
const NOTHING_UNSHARED: &str = "none";

/// Which packages a project has its own copy of, by its manifest and its
/// workspace root's.
#[derive(Debug, Default)]
struct Rules {
    /// Names, or names with a trailing `*`.
    patterns: Vec<String>,
    /// Folders patch-package reads patches from.
    patch_dirs: Vec<PathBuf>,
}

impl Rules {
    fn add(&mut self, dir: &Path, manifest: &PackageJson) {
        if let Some(lpm) = &manifest.lpm {
            self.patterns.extend_from_slice(&lpm.unshared_packages);
        }
        for (tools, packages) in REWRITERS {
            if tools.iter().any(|tool| declares(manifest, tool)) {
                self.patterns
                    .extend(packages.iter().map(|package| (*package).to_string()));
            }
        }
        self.patch_dirs.extend(
            patch_package_dirs(manifest)
                .into_iter()
                .map(|patch_dir| dir.join(patch_dir)),
        );
        self.patterns.sort_unstable();
        self.patterns.dedup();
    }

    fn is_empty(&self) -> bool {
        self.patterns.is_empty() && self.patch_dirs.is_empty()
    }

    /// Changes with what the manifests ask for, and with the id of the owner.
    fn fingerprint(&self, owner: &Path) -> String {
        let id = recorded_id(owner).unwrap_or_default();
        let mut parts: Vec<&[u8]> = vec![id.as_bytes()];
        parts.extend(self.patterns.iter().map(String::as_bytes));
        parts.push(b"patches");
        // Relative to the owner, which may have moved.
        parts.extend(self.patch_dirs.iter().map(|dir| {
            dir.strip_prefix(owner)
                .unwrap_or(dir)
                .as_os_str()
                .as_encoded_bytes()
        }));
        digest_of(parts)
    }
}

/// The packages a project has its own copy of, and what those copies belong
/// to: the project, or the workspace it is a member of, whose members share
/// them.
#[derive(Debug)]
pub struct UnsharedPackages {
    owner: PathBuf,
    owner_id: OnceLock<Arc<str>>,
    patterns: Vec<String>,
    /// Packages patch-package patches, and a digest of their patches, so a
    /// patch that changes applies to a fresh copy.
    patched: BTreeMap<String, String>,
}

impl UnsharedPackages {
    /// Reads the project's manifest, and its workspace root's.
    pub fn for_project(project_dir: &Path) -> Self {
        let manifest = lpm_common::read_text_file_capped(
            &project_dir.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .ok()
        .and_then(|manifest| declaring_manifest(&manifest));
        let (owner, rules) = owner_and_rules(project_dir, manifest.as_ref());
        Self {
            owner,
            owner_id: OnceLock::new(),
            patched: patched_packages(&rules.patch_dirs),
            patterns: rules.patterns,
        }
    }

    /// The name of the copy of a package that belongs to this project, or
    /// `None` when the project links to the copy it shares. `names` are the
    /// ones the project may know the package by: its own, and those it is
    /// installed as.
    pub fn scope<'a>(
        &self,
        mut names: impl Iterator<Item = &'a str> + Clone,
    ) -> Result<Option<Arc<str>>, LpmError> {
        let mut patches: Vec<&str> = names
            .clone()
            .filter_map(|name| self.patched.get(name))
            .map(String::as_str)
            .collect();
        if patches.is_empty() && !names.any(|name| self.is_unshared(name)) {
            return Ok(None);
        }
        let id = self.owner_id()?;
        if patches.is_empty() {
            return Ok(Some(id));
        }
        patches.sort_unstable();
        patches.dedup();
        let parts = std::iter::once(&*id).chain(patches);
        Ok(Some(digest_of(parts.map(str::as_bytes)).into()))
    }

    /// Like [`Self::scope`], but read-only: never claims a new owner id in
    /// `copy-owners.json`. Returns `Some(None)` for shared packages,
    /// `Some(Some(scope))` for unshared packages whose owner already has an id,
    /// and `None` when an unshared package belongs to an unclaimed owner.
    pub fn scope_if_claimed<'a>(
        &self,
        mut names: impl Iterator<Item = &'a str> + Clone,
    ) -> Option<Option<Arc<str>>> {
        let mut patches: Vec<&str> = names
            .clone()
            .filter_map(|name| self.patched.get(name))
            .map(String::as_str)
            .collect();
        if patches.is_empty() && !names.any(|name| self.is_unshared(name)) {
            return Some(None);
        }
        let id: Arc<str> = if let Some(id) = self.owner_id.get() {
            Arc::clone(id)
        } else {
            let id = recorded_id(&self.owner)?;
            Arc::clone(self.owner_id.get_or_init(|| Arc::from(id)))
        };
        if patches.is_empty() {
            return Some(Some(id));
        }
        patches.sort_unstable();
        patches.dedup();
        let parts = std::iter::once(&*id).chain(patches);
        Some(Some(digest_of(parts.map(str::as_bytes)).into()))
    }

    /// Returns `true` when `package_name` is unshared SOLELY because it is a
    /// writes-beside generator (`@prisma/client`, which writes generated output
    /// into sibling `.prisma/client/` rather than mutating its own files) and
    /// none of `all_names` (its canonical name plus any aliases/root link names)
    /// is matched by `patch-package`, `REWRITERS`, `lpm.unsharedPackages`, or
    /// another `GENERATED_INTO` package that may write inside its own dir.
    ///
    /// Checking `package_name == "@prisma/client"` (rather than any alias in
    /// `all_names`) ensures a third-party fork aliased as `"@prisma/client":
    /// "npm:@fork/client"` is never hardlinked.
    pub fn writes_beside_only<'a>(
        &self,
        package_name: &str,
        all_names: impl Iterator<Item = &'a str>,
    ) -> bool {
        if package_name != "@prisma/client" {
            return false;
        }
        for name in all_names {
            if self.patched.contains_key(name)
                || self
                    .patterns
                    .iter()
                    .any(|pattern| crate::install::package_name_glob_matches(pattern, name))
            {
                return false;
            }
            if name != "@prisma/client" && GENERATED_INTO.contains(&name) {
                return false;
            }
        }
        true
    }

    fn is_unshared(&self, name: &str) -> bool {
        GENERATED_INTO.contains(&name)
            || self
                .patterns
                .iter()
                .any(|pattern| crate::install::package_name_glob_matches(pattern, name))
    }

    /// The id of the project the copies belong to, given now if it has none.
    pub fn owner_id(&self) -> Result<Arc<str>, LpmError> {
        if let Some(id) = self.owner_id.get() {
            return Ok(Arc::clone(id));
        }
        let id = CopyOwners::of(&LpmRoot::from_env()?)
            .claim(&self.owner)
            .map_err(|error| {
                LpmError::Store(format!(
                    "failed to record which project owns the package copies in {}: {error}",
                    self.owner.join("node_modules").display()
                ))
            })?;
        Ok(Arc::clone(self.owner_id.get_or_init(|| id)))
    }
}

/// Whether the packages a project links to that no other shares are its own. The
/// links of a copied project lead to the original's until it is installed, and
/// so do those of each member of a copied workspace. True for a project with a
/// store of its own, which a copy has too.
pub fn owns_linked_packages(project_dir: &Path) -> bool {
    lpm_linker::v2::ProjectOwnershipManifest::read_from(project_dir)
        .filter(lpm_linker::v2::ProjectOwnershipManifest::is_global_virtual_store)
        .filter(|manifest| !manifest.store_keys.is_empty())
        .is_none_or(|manifest| {
            manifest.packages_owner.is_some()
                && manifest.packages_owner
                    == recorded_id(&UnsharedPackages::for_project(project_dir).owner)
        })
}

fn canonical(dir: &Path) -> PathBuf {
    crate::workspace_discovery_cache::canonicalize_or_original(dir)
}

fn recorded_id(owner: &Path) -> Option<String> {
    CopyOwners::of(&LpmRoot::from_env().ok()?).id(owner)
}

/// The project whose copies `project_dir` uses, and which packages those are.
/// Only the root of a workspace and its members share copies.
fn owner_and_rules(project_dir: &Path, manifest: Option<&PackageJson>) -> (PathBuf, Rules) {
    let project = canonical(project_dir);
    let mut rules = Rules::default();
    let root = crate::workspace_discovery_cache::find_project_workspace(project_dir)
        .ok()
        .flatten()
        .filter(|workspace| workspace.declared)
        .map(|workspace| (canonical(&workspace.root), workspace.root))
        .filter(|(root, _)| *root != project);
    if let Some((root, as_found)) = &root
        && let Ok(manifest) =
            crate::workspace_discovery_cache::read_workspace_root_package(as_found)
    {
        rules.add(root, &manifest);
    }
    if let Some(manifest) = manifest {
        rules.add(&project, manifest);
    }
    (root.map_or(project, |(root, _)| root), rules)
}

/// What to remember of the copies a project was linked to, whose manifest
/// reads `manifest`.
pub fn install_record(project_dir: &Path, manifest: &str) -> String {
    let manifest = declaring_manifest(manifest);
    let (owner, rules) = owner_and_rules(project_dir, manifest.as_ref());
    let owned_by = if owner == canonical(project_dir) {
        OWNED_BY_PROJECT
    } else {
        OWNED_BY_WORKSPACE
    };
    // Linking gives an id to an owner whose tree has a package of its own,
    // however deep, whether a manifest names it or not.
    if rules.is_empty() && recorded_id(&owner).is_none() {
        return format!("{owned_by}:{NOTHING_UNSHARED}");
    }
    let patches = PatchFiles::list(&rules.patch_dirs);
    format!(
        "{owned_by}:{}:{}:{}",
        rules.fingerprint(&owner),
        patches.contents(),
        patches.stamps()
    )
}

/// Whether the project would be linked to the copies `recorded` describes. A
/// project that was no workspace member and still has a lockfile of its own
/// isn't one now, so no other manifest is looked for.
pub fn record_is_current(
    recorded: Option<&str>,
    project_dir: &Path,
    manifest: &str,
    has_own_lockfile: impl FnOnce() -> bool,
) -> bool {
    let Some(recorded) = recorded else {
        return false;
    };
    let manifest = declaring_manifest(manifest);
    let mut parts = recorded.split(':');
    let is_alone = parts.next() == Some(OWNED_BY_PROJECT) && has_own_lockfile();
    let Some(fingerprint) = parts.next() else {
        return false;
    };
    if is_alone && fingerprint == NOTHING_UNSHARED && manifest.is_none() {
        return true;
    }
    let (owner, rules) = if is_alone {
        let project = canonical(project_dir);
        let mut rules = Rules::default();
        if let Some(manifest) = &manifest {
            rules.add(&project, manifest);
        }
        (project, rules)
    } else {
        owner_and_rules(project_dir, manifest.as_ref())
    };
    if fingerprint == NOTHING_UNSHARED {
        return rules.is_empty();
    }
    let (Some(contents), Some(stamps)) = (parts.next(), parts.next()) else {
        return false;
    };
    if fingerprint != rules.fingerprint(&owner) {
        return false;
    }
    let patches = PatchFiles::list(&rules.patch_dirs);
    patches.stamps() == stamps || patches.contents() == contents
}

/// The manifest, parsed only when it may name a package or tool this module
/// knows.
fn declaring_manifest(manifest: &str) -> Option<PackageJson> {
    may_be_declared(manifest)
        .then(|| serde_json::from_str(lpm_common::strip_utf8_bom_str(manifest)).ok())
        .flatten()
}

/// What to remember of the copies all of a workspace was linked to.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WorkspaceRecord {
    /// [`Rules::fingerprint`] of the root's manifest. The members' manifests
    /// are watched on their own.
    fingerprint: String,
    /// The patch folders of the root and of every member, in the root.
    patch_dirs: Vec<PathBuf>,
    patch_stamps: String,
}

impl WorkspaceRecord {
    pub fn of(root: &Path, workspace: &lpm_workspace::Workspace) -> Self {
        let mut rules = Rules::default();
        rules.add(root, &workspace.root_package);
        let fingerprint = rules.fingerprint(root);
        for member in &workspace.members {
            let dir = member
                .path
                .strip_prefix(&workspace.root)
                .map_or_else(|_| member.path.clone(), |relative| root.join(relative));
            rules.add(&dir, &member.package);
        }
        Self {
            fingerprint,
            patch_stamps: PatchFiles::list(&rules.patch_dirs).stamps(),
            patch_dirs: rules
                .patch_dirs
                .iter()
                .map(|dir| dir.strip_prefix(root).unwrap_or(dir).to_path_buf())
                .collect(),
        }
    }

    /// Whether the workspace whose canonical root is `root` would be linked
    /// to the same copies, its members' manifests being the same.
    pub fn is_current(&self, root: &Path, root_manifest: &PackageJson) -> bool {
        let mut rules = Rules::default();
        rules.add(root, root_manifest);
        let patch_dirs: Vec<PathBuf> = self.patch_dirs.iter().map(|dir| root.join(dir)).collect();
        rules.fingerprint(root) == self.fingerprint
            && PatchFiles::list(&patch_dirs).stamps() == self.patch_stamps
    }
}

/// The patch-package patches in some folders, in order.
struct PatchFiles {
    /// Each file's path, and the package it patches.
    files: Vec<(PathBuf, String)>,
}

impl PatchFiles {
    fn list(patch_dirs: &[PathBuf]) -> Self {
        let mut files = Vec::new();
        for dir in patch_dirs {
            let start = files.len();
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            files.extend(entries.filter_map(|entry| {
                let file = entry.ok()?.file_name().into_string().ok()?;
                let package = patched_package(&file)?;
                Some((dir.join(file), package))
            }));
            files[start..].sort_unstable();
        }
        Self { files }
    }

    /// Changes whenever a patch is added, removed, renamed or written.
    fn stamps(&self) -> String {
        self.digest(|path| FileStamp::of(path).map_or_else(String::new, |stamp| stamp.to_string()))
    }

    fn contents(&self) -> String {
        self.digest(content_digest)
    }

    fn digest(&self, of_file: impl Fn(&Path) -> String) -> String {
        if self.files.is_empty() {
            return String::new();
        }
        let files: Vec<(String, String)> = self
            .files
            .iter()
            .map(|(path, _)| {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                (name.into_owned(), of_file(path))
            })
            .collect();
        digest_of(
            files
                .iter()
                .flat_map(|(name, value)| [name.as_bytes(), value.as_bytes()]),
        )
    }
}

fn patched_packages(patch_dirs: &[PathBuf]) -> BTreeMap<String, String> {
    let mut patched: BTreeMap<String, String> = BTreeMap::new();
    for (path, package) in PatchFiles::list(patch_dirs).files {
        let name = path.file_name().unwrap_or_default().as_encoded_bytes();
        let digest = patched.entry(package).or_default();
        *digest = digest_of([digest.as_bytes(), name, content_digest(&path).as_bytes()]);
    }
    patched
}

/// What changes when a file is written, without reading it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileStamp {
    size: u64,
    modified_nanos: u128,
    changed: (i64, i64),
}

impl std::fmt::Display for FileStamp {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (seconds, nanos) = self.changed;
        write!(
            formatter,
            "{} {} {seconds} {nanos}",
            self.size, self.modified_nanos
        )
    }
}

impl FileStamp {
    fn of(path: &Path) -> Option<Self> {
        let metadata = std::fs::metadata(path).ok()?;
        #[cfg(unix)]
        let changed = {
            use std::os::unix::fs::MetadataExt as _;
            (metadata.ctime(), metadata.ctime_nsec())
        };
        #[cfg(not(unix))]
        let changed = (0, 0);
        Some(Self {
            size: metadata.len(),
            modified_nanos: metadata
                .modified()
                .ok()?
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?
                .as_nanos(),
            changed,
        })
    }
}

/// A digest of a patch's text. An install asks for it several times, once per
/// workspace member at least, so it is kept for as long as the file isn't
/// written.
fn content_digest(path: &Path) -> String {
    static KNOWN: Mutex<Option<HashMap<PathBuf, (FileStamp, String)>>> = Mutex::new(None);
    let stamp = FileStamp::of(path);
    let mut known = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
    let known = known.get_or_insert_default();
    if let Some((recorded, digest)) = known.get(path)
        && Some(*recorded) == stamp
    {
        return digest.clone();
    }
    let content = lpm_common::read_file_capped(path, PATCH_FILE_SIZE_CAP_BYTES).unwrap_or_default();
    let digest = digest_of([&content[..]]);
    if let Some(stamp) = stamp {
        known.insert(path.to_path_buf(), (stamp, digest.clone()));
    }
    digest
}

/// Whether a manifest may name a package or tool this module knows. JSON can
/// spell a name with `\/` and `\u`.
fn may_be_declared(manifest: &str) -> bool {
    manifest.contains("\\/")
        || manifest.contains("\\u")
        || manifest.contains("unsharedPackages")
        || manifest.contains(PATCH_PACKAGE)
        || REWRITERS
            .iter()
            .flat_map(|(tools, _)| *tools)
            .any(|tool| manifest.contains(tool))
}

fn declares(manifest: &PackageJson, package: &str) -> bool {
    [
        &manifest.dependencies,
        &manifest.dev_dependencies,
        &manifest.optional_dependencies,
    ]
    .into_iter()
    .any(|dependencies| dependencies.contains_key(package))
}

/// The folders patch-package reads patches from in this manifest's project.
fn patch_package_dirs(manifest: &PackageJson) -> Vec<String> {
    let scripts: Vec<&String> = manifest
        .scripts
        .values()
        .filter(|script| script.contains(PATCH_PACKAGE))
        .collect();
    if scripts.is_empty() && !declares(manifest, PATCH_PACKAGE) {
        return Vec::new();
    }
    let mut dirs = vec![DEFAULT_PATCH_DIR.to_string()];
    for words in scripts
        .into_iter()
        .flat_map(|script| lpm_runner::shell_words::all_commands(script))
    {
        let mut words = words.into_iter();
        while let Some(word) = words.next() {
            match word.strip_prefix("--patch-dir") {
                Some("") => dirs.extend(words.next()),
                Some(rest) => dirs.extend(rest.strip_prefix('=').map(str::to_string)),
                None => {}
            }
        }
    }
    dirs.sort_unstable();
    dirs.dedup();
    dirs
}

/// The package a patch-package patch changes, by the patch's file name:
/// `name+1.0.0.patch`, `@scope+name+1.0.0+001+why.dev.patch`, or
/// `parent++name+1.0.0.patch` for a nested copy.
fn patched_package(file_name: &str) -> Option<String> {
    let patch = file_name.strip_suffix(".patch")?;
    let innermost = patch.rsplit("++").next()?;
    let mut parts = innermost.split('+');
    let first = parts.next()?;
    let name = if first.starts_with('@') {
        format!("{first}/{}", parts.next()?)
    } else {
        first.to_string()
    };
    let version = parts.next()?;
    (!name.is_empty() && version.starts_with(|c: char| c.is_ascii_digit())).then_some(name)
}

fn digest_of<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record_is_current(recorded: Option<&str>, project_dir: &Path, manifest: &str) -> bool {
        super::record_is_current(recorded, project_dir, manifest, || {
            project_dir.join(lpm_lockfile::LOCKFILE_NAME).exists()
        })
    }

    /// A project folder, and a store of its own.
    struct Project {
        dir: tempfile::TempDir,
        _store: tempfile::TempDir,
        _env: crate::test_env::ScopedEnv,
    }

    impl Project {
        fn path(&self) -> &Path {
            self.dir.path()
        }
    }

    /// A project whose manifest reads `json`.
    fn project(json: serde_json::Value) -> Project {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "package.json", &json.to_string());
        let store = tempfile::tempdir().unwrap();
        let home = store.path().as_os_str().to_owned();
        Project {
            dir,
            _store: store,
            _env: crate::test_env::ScopedEnv::update([("LPM_HOME", Some(home))]),
        }
    }

    fn write(dir: &Path, file: &str, content: &str) {
        let path = dir.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn scope(dir: &Path, name: &str) -> Option<Arc<str>> {
        UnsharedPackages::for_project(dir)
            .scope([name].into_iter())
            .unwrap()
    }

    #[test]
    fn a_patch_file_name_gives_the_package_it_changes() {
        for (file, package) in [
            ("react+18.2.0.patch", Some("react")),
            ("@acme+ui+1.0.0-beta.1.dev.patch", Some("@acme/ui")),
            ("@acme+ui+1.0.0+002+fix-types.patch", Some("@acme/ui")),
            ("parent++@acme+ui+1.0.0.patch", Some("@acme/ui")),
            ("left-pad@1.3.0.patch", None),
            ("react+18.2.0.patch.orig", None),
            ("README.md", None),
        ] {
            assert_eq!(patched_package(file).as_deref(), package, "{file}");
        }
    }

    #[test]
    fn a_project_that_names_no_tool_shares_all_but_generated_packages() {
        let dir = project(serde_json::json!({ "dependencies": { "react": "18.2.0" } }));
        write(dir.path(), "patches/react+18.2.0.patch", "x");

        assert_eq!(scope(dir.path(), "react"), None);
        assert!(
            !dir.path().join("node_modules").exists(),
            "a project without copies of its own needs no id"
        );
        assert!(scope(dir.path(), "@prisma/client").is_some());
    }

    #[test]
    fn a_patch_dir_option_names_where_patches_are_read_from() {
        for (script, folder) in [
            ("patch-package --patch-dir config/patches", "config/patches"),
            (
                "patch-package --patch-dir='config/patches' --error-on-fail",
                "config/patches",
            ),
            ("tsc && patch-package --patch-dir \"a b\"", "a b"),
            ("sh -c 'patch-package --patch-dir changes'", "changes"),
            (
                "concurrently \"patch-package --patch-dir=changes\" tsc",
                "changes",
            ),
        ] {
            let dir = project(serde_json::json!({ "scripts": { "postinstall": script } }));
            write(dir.path(), &format!("{folder}/react+18.2.0.patch"), "x");

            assert!(scope(dir.path(), "react").is_some(), "{script}");
        }
    }

    #[test]
    fn only_a_patched_packages_copy_changes_with_its_patch() {
        let dir = project(serde_json::json!({ "devDependencies": { "patch-package": "8.0.1" } }));
        write(dir.path(), "patches/react+18.2.0.patch", "one");
        write(dir.path(), "patches/vite+8.0.0.patch", "one");
        let before = [scope(dir.path(), "react"), scope(dir.path(), "vite")];

        write(dir.path(), "patches/react+18.2.0.patch", "other");

        assert_ne!(scope(dir.path(), "react"), before[0]);
        assert_eq!(scope(dir.path(), "vite"), before[1]);
    }

    #[test]
    fn a_package_is_unshared_under_any_name_it_is_installed_as() {
        let dir = project(serde_json::json!({ "lpm": { "unsharedPackages": ["custom"] } }));
        let unshared = UnsharedPackages::for_project(dir.path());

        assert!(
            unshared
                .scope(["lib", "custom"].into_iter())
                .unwrap()
                .is_some()
        );
        assert_eq!(unshared.scope(["lib", "other"].into_iter()).unwrap(), None);
    }

    #[test]
    fn a_record_is_current_until_the_manifests_the_patches_or_the_owner_change() {
        let patching = serde_json::json!({ "devDependencies": { "patch-package": "8.0.1" } });
        let dir = project(patching.clone());
        let manifest = patching.to_string();
        let current = |recorded: &str| record_is_current(Some(recorded), dir.path(), &manifest);
        write(dir.path(), "patches/react+18.2.0.patch", "one");
        scope(dir.path(), "react");
        let recorded = install_record(dir.path(), &manifest);
        assert!(current(&recorded));
        assert!(!record_is_current(None, dir.path(), &manifest));
        assert!(!current("project:none"));
        assert!(!record_is_current(
            Some(&recorded),
            dir.path(),
            r#"{"devDependencies":{"patch-package":"8.0.1"},"lpm":{"unsharedPackages":["x"]}}"#
        ));

        let patch = dir.path().join("patches/react+18.2.0.patch");
        std::fs::remove_file(&patch).unwrap();
        assert!(!current(&recorded), "a patch was removed");
        std::fs::write(&patch, "one").unwrap();
        assert!(current(&recorded), "a patch written again reads the same");
        std::fs::write(&patch, "changed").unwrap();
        assert!(!current(&recorded), "a patch changed");
        std::fs::write(&patch, "one").unwrap();

        std::fs::remove_dir_all(dir.path().join("node_modules")).unwrap();
        assert!(!current(&recorded), "the owner lost its id");
    }

    #[test]
    fn a_project_without_copies_of_its_own_is_recorded_as_such() {
        const MANIFEST: &str = r#"{"dependencies":{"wrapper":"1.0.0"}}"#;
        let dir = project(serde_json::from_str(MANIFEST).unwrap());

        let recorded = install_record(dir.path(), MANIFEST);
        assert_eq!(recorded, "project:none");
        assert!(record_is_current(Some(&recorded), dir.path(), MANIFEST));

        scope(dir.path(), "@prisma/client");
        let recorded = install_record(dir.path(), MANIFEST);
        assert_ne!(recorded, "project:none", "a dependency brought one");
        assert!(record_is_current(Some(&recorded), dir.path(), MANIFEST));
    }

    #[test]
    fn a_member_follows_its_root_even_beside_a_lockfile_of_its_own() {
        const MEMBER: &str = r#"{"name":"web","dependencies":{"react":"19.0.0"}}"#;
        let root = project(serde_json::json!({ "workspaces": ["packages/*"] }));
        let member = root.path().join("packages/web");
        write(&member, "package.json", MEMBER);
        write(&member, lpm_lockfile::LOCKFILE_NAME, "");
        let recorded = install_record(&member, MEMBER);
        assert!(record_is_current(Some(&recorded), &member, MEMBER));

        let manifest = serde_json::json!({
            "workspaces": ["packages/*"],
            "lpm": { "unsharedPackages": ["react"] },
        });
        write(root.path(), "package.json", &manifest.to_string());

        assert!(!record_is_current(Some(&recorded), &member, MEMBER));
        assert_eq!(scope(&member, "react"), scope(root.path(), "react"));
    }

    #[test]
    fn every_known_tool_is_found_in_a_manifest_that_declares_it() {
        let tools = REWRITERS.iter().flat_map(|(tools, _)| *tools);
        for name in tools.chain([&PATCH_PACKAGE]) {
            let json = serde_json::json!({ "devDependencies": { *name: "1.0.0" } });
            assert!(may_be_declared(&json.to_string()), "{name}");
        }
        assert!(!may_be_declared(r#"{"dependencies":{"react":"1"}}"#));
    }

    #[test]
    fn writes_beside_only_allows_plain_prisma_client_and_rejects_patched_or_overridden() {
        {
            let plain = project(serde_json::json!({
                "dependencies": { "@prisma/client": "^6.0.0" }
            }));
            let unshared = UnsharedPackages::for_project(plain.path());
            assert!(unshared.writes_beside_only("@prisma/client", ["@prisma/client"].into_iter()));
            assert!(
                unshared
                    .writes_beside_only("@prisma/client", ["@prisma/client", "my-db"].into_iter())
            );
            // A fork aliased as `@prisma/client` must NOT be treated as writes-beside.
            assert!(!unshared.writes_beside_only(
                "@fork/client",
                ["@fork/client", "@prisma/client"].into_iter()
            ));
            assert!(!unshared.writes_beside_only(
                "@pothos/plugin-prisma",
                ["@pothos/plugin-prisma"].into_iter()
            ));
            assert!(!unshared.writes_beside_only("lodash", ["lodash"].into_iter()));
        }

        // Explicit `lpm.unsharedPackages` must disable writes-beside hardlinking.
        {
            let explicit = project(serde_json::json!({
                "dependencies": { "@prisma/client": "^6.0.0" },
                "lpm": { "unsharedPackages": ["@prisma/*"] }
            }));
            let unshared_explicit = UnsharedPackages::for_project(explicit.path());
            assert!(
                !unshared_explicit
                    .writes_beside_only("@prisma/client", ["@prisma/client"].into_iter())
            );
        }

        // `patch-package` targeting `@prisma/client` must disable writes-beside hardlinking.
        {
            let patched = project(serde_json::json!({
                "dependencies": { "@prisma/client": "^6.0.0" },
                "devDependencies": { "patch-package": "^8.0.0" }
            }));
            write(
                patched.path(),
                "patches/@prisma+client+6.0.0.patch",
                "diff --git a/index.js b/index.js\n",
            );
            let unshared_patched = UnsharedPackages::for_project(patched.path());
            assert!(
                !unshared_patched
                    .writes_beside_only("@prisma/client", ["@prisma/client"].into_iter())
            );
        }

        // `REWRITERS` (`ts-patch` -> `typescript`) must stay false.
        {
            let rewriter = project(serde_json::json!({
                "devDependencies": { "ts-patch": "^3.0.0", "typescript": "^5.0.0" }
            }));
            let unshared_rewriter = UnsharedPackages::for_project(rewriter.path());
            assert!(
                !unshared_rewriter.writes_beside_only("typescript", ["typescript"].into_iter())
            );
        }
    }
}
