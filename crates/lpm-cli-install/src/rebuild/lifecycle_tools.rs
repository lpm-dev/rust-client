use lpm_linker::v2::{LifecycleBin, LifecycleBinProvider, create_lifecycle_bin_links};
use lpm_security::reach::{ReachFinding, ScriptReach};
use lpm_security::static_gate::{GREEN_TOOLS, GreenTool, green_tool, green_tools_in};
use lpm_store::v2::LinkMeta;
use lpm_store::v2::link_meta::LinkMetaDep;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use super::bundled_node_gyp::BundledNodeGyp;

const NODE_GYP: &str = "node-gyp";

/// What a failed build is told when [`LifecycleTools::lacks_node_gyp`].
pub(super) const NODE_GYP_MISSING: &str = "this build needs node-gyp and none was found: add node-gyp to the project's devDependencies, or put a Node on PATH that has npm installed beside it (a version manager's shim has none)";

/// The registry packages of an install, as its lockfile pins them. A
/// dependency reached through a tarball URL, a git repository or a directory
/// can carry any name, so only a member of this set is the package the
/// registry publishes under its name.
#[derive(Default)]
pub struct RegistryPackages(HashSet<(String, String, String)>);

impl RegistryPackages {
    pub fn of(lockfile: &lpm_lockfile::Lockfile) -> Self {
        Self::new(
            lockfile
                .packages
                .iter()
                // A row without a source is a registry package, as the
                // lockfile's own graph validation reads it.
                .filter(|package| {
                    matches!(
                        package.source_kind(),
                        None | Some(Ok(lpm_lockfile::Source::Registry { .. }))
                    )
                })
                .filter_map(|package| {
                    Some((
                        package.name.clone(),
                        package.version.clone(),
                        package.integrity.clone()?,
                    ))
                }),
        )
    }

    /// From `(name, version, integrity)` of each registry package.
    pub fn new(packages: impl IntoIterator<Item = (String, String, String)>) -> Self {
        Self(packages.into_iter().collect())
    }

    fn publishes(&self, package: &LinkMeta) -> bool {
        self.publishes_coords(&package.name, &package.version, &package.source_sri)
    }

    fn publishes_coords(&self, name: &str, version: &str, source_sri: &str) -> bool {
        self.0.contains(&(
            name.to_string(),
            version.to_string(),
            source_sri.to_string(),
        ))
    }
}

/// Whether the installed `package` is a registry package that publishes
/// `tool`. Without the install's registry packages, none is known to be.
fn publishes_tool(
    tool: &GreenTool,
    package: &LinkMeta,
    registry_packages: Option<&RegistryPackages>,
) -> bool {
    tool.providers.contains(&package.name.as_str())
        && registry_packages.is_some_and(|registry| registry.publishes(package))
}

/// The green commands a package of this name does not publish, which it
/// therefore may not supply even to a script that trusts its other commands.
fn green_commands_of_other_packages(package: &str) -> Vec<&'static str> {
    GREEN_TOOLS
        .iter()
        .filter(|tool| !tool.providers.contains(&package))
        .map(|tool| tool.command)
        .collect()
}

/// The project's own installs of the packages that publish green tools: for
/// each link directory, the tool publisher installed there. Taken from the
/// lockfile's root selections, so a compatibility copy under the project's
/// `node_modules` doesn't stand in for the store entry.
pub(super) fn project_tool_publishers(
    lockfile: &lpm_lockfile::Lockfile,
    package_dir_of: impl Fn(lpm_common::PackageInstanceId) -> Option<PathBuf>,
) -> Vec<PathBuf> {
    lockfile
        .root_resolutions
        .values()
        .filter(|root| {
            GREEN_TOOLS
                .iter()
                .any(|tool| tool.providers.contains(&root.package.as_str()))
        })
        .filter_map(|root| package_dir_of(root.instance_id?))
        .collect()
}

/// Which package commands a lifecycle script finds on its `PATH`.
pub(super) enum ToolScope<'a> {
    /// Every command the package's direct dependencies declare, then the
    /// project's own, as npm runs a lifecycle script. For a package the
    /// user approved.
    Dependencies,
    /// Only the commands of registry packages that publish a green tool:
    /// those among the package's direct dependencies, then the project's
    /// installs of the publishers of the tools `scripts` name. For a
    /// package that runs on its green tier alone, which says what the
    /// command's text is, not which package answers to its name. A green
    /// tool's name is taken only from its own publisher. No other
    /// package's command is linked, so none can stand in for the tool or
    /// for a program the tool starts.
    GreenTools {
        registry_packages: &'a RegistryPackages,
        project_publishers: &'a [PathBuf],
        scripts: &'a HashMap<String, String>,
    },
}

/// The folders a lifecycle dependency may link to that a script may read:
/// the workspace projects, by their canonical package and publish
/// directories, each to its canonical package directory (see
/// [`crate::commands::install::workspace_project_folders`]), and the
/// `link:` folders the project or a workspace project declares (see
/// [`Self::link_folder_access`]), each found when first asked for.
#[derive(Default)]
pub(super) struct WorkspaceFolders {
    /// The project whose scripts run, canonical.
    project_dir: Option<PathBuf>,
    folders: std::sync::OnceLock<HashMap<PathBuf, PathBuf>>,
    declared_links: std::sync::OnceLock<HashSet<PathBuf>>,
    /// The project tree's root, canonical: the workspace root when there is
    /// one, the project directory otherwise.
    tree_root: std::sync::OnceLock<Option<PathBuf>>,
    /// The home directory and LPM's own directory, canonical.
    home: Option<PathBuf>,
    lpm_home: Option<PathBuf>,
    places: std::sync::OnceLock<ProtectedPlaces>,
    /// The linked folders already reported as withheld in this run.
    reported: std::sync::Mutex<HashSet<PathBuf>>,
}

/// The places a linked folder may not be or hold, each as the identities
/// of the directory and its ancestors, nearest first (see
/// [`identity_chain`]); `None` when unknown or unreadable.
struct ProtectedPlaces {
    tree_root: Option<Vec<lpm_workspace::DirectoryIdentity>>,
    project_dir: Option<Vec<lpm_workspace::DirectoryIdentity>>,
    home: Option<Vec<lpm_workspace::DirectoryIdentity>>,
    lpm_home: Option<Vec<lpm_workspace::DirectoryIdentity>>,
}

/// The identities of the directory `path` and of each of its ancestors,
/// nearest first, so that a path is judged by where it is, whatever names
/// it: a link, a bind mount or the macOS data volume. `None` when one
/// can't be read.
fn identity_chain(path: &Path) -> Option<Vec<lpm_workspace::DirectoryIdentity>> {
    path.ancestors()
        .map(lpm_workspace::directory_identity)
        .collect()
}

/// Why a script may not read a linked folder.
pub(super) type WithheldReason = &'static str;

const NOT_DECLARED: WithheldReason = "not declared by the project";
const HOLDS_PROTECTED: WithheldReason =
    "it is, or holds, the project, the home directory or LPM's own directory";
const IN_LPM_HOME: WithheldReason = "inside LPM's own directory";
const UNAPPROVED: WithheldReason = "the script runs without an approval";
const UNCHECKABLE: WithheldReason = "where it lives can't be checked";
const INSIDE_SECRETS: WithheldReason = "inside the project in a folder that holds secrets";
const HOME_UNKNOWN: WithheldReason = "outside the project, and the home directory is unknown";
const OUTSIDE_PROTECTED: WithheldReason = "outside the project and in a protected place";
const OUTSIDE_NO_MANIFEST: WithheldReason = "outside the project and has no package.json";

impl WorkspaceFolders {
    /// The folders of the workspace `project_dir` belongs to, for a script
    /// run with `lpm_home` as LPM's own directory.
    pub(super) fn of_project(project_dir: &Path, lpm_home: &Path) -> Self {
        let canonical = |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.into());
        Self {
            project_dir: Some(canonical(project_dir)),
            home: dirs::home_dir().map(|home| canonical(&home)),
            lpm_home: Some(canonical(lpm_home)),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(super) fn from_folders(folders: HashMap<PathBuf, PathBuf>) -> Self {
        Self {
            folders: std::sync::OnceLock::from(folders),
            declared_links: std::sync::OnceLock::from(HashSet::new()),
            tree_root: std::sync::OnceLock::from(None),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(super) fn with_declared_links(
        folders: HashMap<PathBuf, PathBuf>,
        declared_links: HashSet<PathBuf>,
        project_dir: PathBuf,
        tree_root: PathBuf,
        home: Option<PathBuf>,
        lpm_home: PathBuf,
    ) -> Self {
        Self {
            project_dir: Some(project_dir),
            folders: std::sync::OnceLock::from(folders),
            declared_links: std::sync::OnceLock::from(declared_links),
            tree_root: std::sync::OnceLock::from(Some(tree_root)),
            home,
            lpm_home: Some(lpm_home),
            places: std::sync::OnceLock::new(),
            reported: std::sync::Mutex::default(),
        }
    }

    fn tree_root(&self) -> Option<&Path> {
        self.tree_root
            .get_or_init(|| {
                let project_dir = self.project_dir.as_deref()?;
                let root = crate::workspace_discovery_cache::discover_workspace(project_dir)
                    .ok()
                    .flatten()
                    .map_or_else(
                        || project_dir.to_path_buf(),
                        |workspace| workspace.root.clone(),
                    );
                Some(std::fs::canonicalize(&root).unwrap_or(root))
            })
            .as_deref()
    }

    fn places(&self) -> &ProtectedPlaces {
        self.places.get_or_init(|| ProtectedPlaces {
            tree_root: self.tree_root().and_then(identity_chain),
            project_dir: self.project_dir.as_deref().and_then(identity_chain),
            home: self.home.as_deref().and_then(identity_chain),
            lpm_home: self.lpm_home.as_deref().and_then(identity_chain),
        })
    }

    /// Whether a script may read the canonical `link:` folder `dir`, which
    /// is no workspace project's, and below which of its ancestors its path
    /// must hold no withheld name; or why not.
    ///
    /// The project or a workspace project must declare the link itself: a
    /// link only a copied folder declares grants nothing. No folder is, or
    /// holds, the project tree, the project, the home directory or LPM's
    /// own directory, or lies in LPM's own directory, and only a script run
    /// under an explicit approval (`approved`) reads one. Each place is
    /// judged by directory identity, so no other name of it gets through.
    ///
    /// Inside the project tree, the folder is judged by its path below the
    /// tree's root, and below the home directory when that lies inside the
    /// tree. Outside it, the folder must be a package (a folder with a
    /// `package.json`) that isn't in a dot-directory below the home, the
    /// home's `Library` or `AppData`, or a directory the sandbox withholds
    /// by name below the folder's common ancestor with the tree; a checkout
    /// two or more levels into the home reaches its siblings, judged below
    /// that common ancestor. Without a known home, nothing outside the tree
    /// is read.
    pub(super) fn link_folder_access(
        &self,
        dir: &Path,
        approved: bool,
    ) -> Result<PathBuf, WithheldReason> {
        let declared = self.declared_links.get_or_init(|| {
            self.project_dir
                .as_deref()
                .map(crate::commands::install::declared_link_folders)
                .unwrap_or_default()
                .iter()
                .map(|folder| without_data_volume_prefix(folder).into_owned())
                .collect()
        });
        if !declared.contains(dir) {
            return Err(NOT_DECLARED);
        }
        let places = self.places();
        let (Some(tree), Some(chain)) = (places.tree_root.as_deref(), identity_chain(dir)) else {
            return Err(UNCHECKABLE);
        };
        let holds = |place: Option<&Vec<lpm_workspace::DirectoryIdentity>>| {
            place.is_some_and(|place| place.contains(&chain[0]))
        };
        if [
            places.tree_root.as_ref(),
            places.project_dir.as_ref(),
            places.home.as_ref(),
            places.lpm_home.as_ref(),
        ]
        .into_iter()
        .any(holds)
        {
            return Err(HOLDS_PROTECTED);
        }
        // `chain[at]` is the identity of `ancestors[at]`.
        let ancestors: Vec<&Path> = dir.ancestors().collect();
        let position = |place: Option<&Vec<lpm_workspace::DirectoryIdentity>>| {
            let place = place?.first()?;
            chain.iter().position(|identity| identity == place)
        };
        if position(places.lpm_home.as_ref()).is_some() {
            return Err(IN_LPM_HOME);
        }
        if !approved {
            return Err(UNAPPROVED);
        }
        let home_at = position(places.home.as_ref());
        if let Some(tree_at) = position(places.tree_root.as_ref()) {
            let tree_root = ancestors[tree_at];
            if lpm_sandbox::read_root_is_withheld(dir, tree_root) {
                return Err(INSIDE_SECRETS);
            }
            // A home inside the tree keeps its hiding places.
            if let Some(home_at) = home_at.filter(|home_at| *home_at < tree_at)
                && in_home_hiding_place(dir, ancestors[home_at], true)
            {
                return Err(OUTSIDE_PROTECTED);
            }
            return Ok(tree_root.to_path_buf());
        }
        if places.home.is_none() {
            return Err(HOME_UNKNOWN);
        }
        // The deepest ancestor the folder shares with the tree; the root of
        // its path when it shares none.
        let common_at = chain
            .iter()
            .position(|identity| tree.contains(identity))
            .unwrap_or(ancestors.len() - 1);
        let common = ancestors[common_at];
        let hidden = home_at.is_some_and(|home_at| {
            if home_at >= common_at + 2 {
                in_home_hiding_place(dir, common, false)
            } else {
                in_home_hiding_place(dir, ancestors[home_at], true)
            }
        });
        if hidden || lpm_sandbox::read_root_is_withheld(dir, common) {
            return Err(OUTSIDE_PROTECTED);
        }
        if !dir.join("package.json").is_file() {
            return Err(OUTSIDE_NO_MANIFEST);
        }
        Ok(common.to_path_buf())
    }

    /// LPM's own directory, spelled below the granted folder `dir`, when it
    /// lies inside it: a script reads what it needs of LPM's store through
    /// grants of its own.
    fn lpm_home_inside(&self, dir: &Path) -> Option<PathBuf> {
        let lpm_home = self.lpm_home.as_deref()?;
        let lpm_home_chain = self.places().lpm_home.as_deref()?;
        let identity = lpm_workspace::directory_identity(dir)?;
        let at = lpm_home_chain
            .iter()
            .position(|ancestor| *ancestor == identity)?;
        let holder = lpm_home.ancestors().nth(at)?;
        Some(dir.join(lpm_home.strip_prefix(holder).ok()?))
    }

    /// Say once per run that scripts can't read the linked folder `dir`,
    /// and why.
    pub(super) fn report_withheld(&self, dir: &Path, reason: WithheldReason) {
        let first = self
            .reported
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(dir.to_path_buf());
        if first {
            crate::output::warn(&format!(
                "lifecycle scripts can't read the linked folder {}: {reason}",
                lpm_common::sanitize_terminal_inline(&dir.display().to_string())
            ));
        }
    }

    fn folders(&self) -> &HashMap<PathBuf, PathBuf> {
        self.folders.get_or_init(|| {
            self.project_dir
                .as_deref()
                .map(crate::commands::install::workspace_project_folders)
                .unwrap_or_default()
        })
    }

    /// The package directory of the project whose package or publish
    /// directory is the canonical `dir`.
    fn project_of(&self, dir: &Path) -> Option<&PathBuf> {
        self.folders().get(dir)
    }

    /// Whether a script may read the canonical linked folder `dir`: the
    /// project it resolves its dependencies in, and below which of its
    /// ancestors its path must hold no withheld name; or why not. A
    /// workspace project's folder is read as the project's; any other by
    /// [`Self::link_folder_access`].
    fn linked_folder_access(
        &self,
        dir: &Path,
        approved: bool,
    ) -> Result<(PathBuf, PathBuf), WithheldReason> {
        if let Some(project) = self.project_of(dir) {
            return Ok((project.clone(), dir.to_path_buf()));
        }
        self.link_folder_access(dir, approved)
            .map(|names_checked_below| (dir.to_path_buf(), names_checked_below))
    }

    /// The package directories of the projects nested in `folder`, sorted.
    fn nested_in(&self, folder: &Path) -> Vec<PathBuf> {
        let mut nested: Vec<PathBuf> = self
            .folders()
            .values()
            .filter(|project| project.starts_with(folder) && project.as_path() != folder)
            .cloned()
            .collect();
        nested.sort_unstable();
        nested.dedup();
        nested
    }
}

pub(super) struct LifecycleTools {
    pub(super) bin_dir: PathBuf,
    pub(super) bins: Vec<LifecycleBin>,
    pub(super) read_dirs: Vec<PathBuf>,
    /// The workspace folders the package's dependencies link to, which the
    /// sandbox lets the script read without their secret files or the
    /// projects nested in them.
    pub(super) workspace_read_dirs: Vec<lpm_sandbox::WorkspaceReadDir>,
    /// The `node_modules` of the package's own link entry, which holds the
    /// package and the links to its dependencies, once its graph checks out.
    /// Only a build under the cache's isolation reads it
    /// ([`Self::isolated_build_read_dirs`]). It holds the package's own build
    /// output, so unlike `read_dirs` it is no input to the build key.
    pub(super) link_entry_dir: Option<PathBuf>,
    pub(super) graph_identities: Vec<String>,
    pub(super) has_nested_dependency: bool,
    /// Whether the script's `PATH` is npm's: the project's
    /// `node_modules/.bin` and the caller's own entries follow `bin_dir`.
    /// Otherwise only the caller's entries outside any package follow it.
    pub(super) project_bins: bool,
    /// npm's own `node-gyp`, when the script may need one and no installed
    /// package supplies it.
    pub(super) node_gyp: Option<OfferedNodeGyp>,
    /// The linked folders the package's dependencies lead to that the script
    /// may not read, each with why.
    pub(super) withheld_links: Vec<(PathBuf, WithheldReason)>,
    /// The links the script resolves on its way to the dependencies it may
    /// read: each one's link in its dependent's store entry, and the link
    /// of a read linked folder's store entry, including one a linked
    /// folder's own install reaches another through. Node takes the real
    /// path of every module it loads, which reads each link on the way. A
    /// link to a folder the script may not read adds nothing.
    pub(super) dependency_links: Vec<PathBuf>,
}

/// npm's own `node-gyp` as a script gets it: a command in a directory of
/// its own, which goes on `PATH` after every command a package supplies.
pub(super) struct OfferedNodeGyp {
    pub(super) command_dir: PathBuf,
    /// What npm names to scripts as `npm_config_node_gyp`.
    pub(super) script: PathBuf,
    /// npm's modules, which hold the command's code and what it requires.
    pub(super) modules: PathBuf,
    /// What a sandboxed script must read to run the command.
    pub(super) read_dirs: Vec<PathBuf>,
}

struct Provider {
    name: String,
    directory: PathBuf,
    except: Vec<&'static str>,
}

/// Pre-parsed flat-hoisted manifest metadata built once per rebuild run from
/// the explicit `<project_dir>/.lpm/hoisted-v2.json` (never walking ancestors
/// inside `node_modules/`).
pub(super) struct FlatHoistedToolIndex {
    nm_root: PathBuf,
    meta_by_dir: HashMap<PathBuf, (String, String, String)>,
}

impl FlatHoistedToolIndex {
    pub(super) fn for_project(project_dir: &Path) -> Option<Self> {
        let manifest = lpm_linker::v2::HoistedV2Manifest::read_from(project_dir)?;
        let nm_root = project_dir.join("node_modules").canonicalize().ok()?;
        let mut meta_by_dir = HashMap::with_capacity(manifest.entries.len());
        for entry in manifest.entries {
            if entry.kind != "cas" || entry.source_sri.is_empty() {
                continue;
            }
            let mut dir = nm_root.clone();
            for seg in entry.rel_path.split('/') {
                dir.push(seg);
            }
            let key = dir.canonicalize().unwrap_or(dir);
            meta_by_dir.insert(key, (entry.name, entry.version, entry.source_sri));
        }
        Some(Self {
            nm_root,
            meta_by_dir,
        })
    }
}

impl LifecycleTools {
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn prepare(
        package_dir: &Path,
        graph_digest: Option<&str>,
        links_root: &Path,
        scratch: &Path,
        scope: ToolScope<'_>,
        host_tools: Option<&OsStr>,
        workspace_folders: &WorkspaceFolders,
        flat_index: Option<&FlatHoistedToolIndex>,
    ) -> Result<Self, String> {
        Self::prepare_with_lockfile(
            package_dir,
            graph_digest,
            links_root,
            scratch,
            scope,
            host_tools,
            workspace_folders,
            flat_index,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn prepare_with_lockfile(
        package_dir: &Path,
        graph_digest: Option<&str>,
        links_root: &Path,
        scratch: &Path,
        scope: ToolScope<'_>,
        host_tools: Option<&OsStr>,
        workspace_folders: &WorkspaceFolders,
        flat_index: Option<&FlatHoistedToolIndex>,
        lockfile: Option<&lpm_lockfile::Lockfile>,
    ) -> Result<Self, String> {
        let bin_dir = scratch
            .canonicalize()
            .map_err(|e| e.to_string())?
            .join("bin");
        let mut tools = Self {
            bin_dir,
            bins: Vec::new(),
            read_dirs: Vec::new(),
            workspace_read_dirs: Vec::new(),
            link_entry_dir: None,
            graph_identities: Vec::new(),
            has_nested_dependency: false,
            project_bins: matches!(scope, ToolScope::Dependencies),
            node_gyp: None,
            withheld_links: Vec::new(),
            dependency_links: Vec::new(),
        };
        // An approved script may start `node-gyp` from anywhere in what it
        // runs. A script that runs on its green tier starts only the tools
        // its commands name.
        let may_need_node_gyp = match &scope {
            ToolScope::Dependencies => true,
            ToolScope::GreenTools { scripts, .. } => tools_a_run_needs(scripts)
                .iter()
                .any(|tool| tool.command == NODE_GYP),
        };
        let Some(graph_digest) = graph_digest else {
            if let Some(flat_index) = flat_index {
                prepare_flat_hoisted_tools(
                    &mut tools,
                    package_dir,
                    flat_index,
                    &scope,
                    workspace_folders,
                )?;
            }
            tools.offer_node_gyp(may_need_node_gyp, host_tools)?;
            return Ok(tools);
        };
        let root = links_root.canonicalize().map_err(|e| e.to_string())?;
        let package_dir = package_dir.canonicalize().map_err(|e| e.to_string())?;
        let metadata = read_graph(&package_dir, &root)?;
        if metadata.graph_key_digest_hex != graph_digest {
            return Err("lifecycle package graph identity changed".into());
        }
        tools.link_entry_dir = Some(graph_node_modules(&package_dir)?.to_path_buf());
        tools.has_nested_dependency = metadata.deps.iter().any(|edge| edge.local == metadata.name);
        let mut providers = Vec::with_capacity(metadata.deps.len());
        let mut project_providers = Vec::new();
        let mut queue = vec![(package_dir.clone(), metadata, root.clone())];
        let mut visited = HashSet::new();
        visited.insert(package_dir.clone());
        // Each granted folder with the ancestor below which its path holds
        // no withheld name.
        let mut granted_folders: Vec<(PathBuf, PathBuf)> = Vec::new();
        // Each linked folder a read linked folder's install reaches through
        // a linked store entry, with the entry's link.
        let mut entries_between_folders: Vec<(PathBuf, PathBuf)> = Vec::new();
        let approved = matches!(scope, ToolScope::Dependencies);
        if let ToolScope::GreenTools {
            registry_packages,
            project_publishers,
            scripts,
        } = &scope
        {
            let needed = tools_a_run_needs(scripts);
            // Queued before the walk so the project's providers, and what
            // they depend on, are readable in the sandbox like the package's
            // own. An install that doesn't check out is left out.
            for directory in *project_publishers {
                let Ok(directory) = directory.canonicalize() else {
                    continue;
                };
                let Ok(provider) = read_graph(&directory, &root) else {
                    continue;
                };
                if !needed
                    .iter()
                    .any(|tool| publishes_tool(tool, &provider, Some(registry_packages)))
                {
                    continue;
                }
                project_providers.push(Provider {
                    except: green_commands_of_other_packages(&provider.name),
                    name: provider.name.clone(),
                    directory: directory.clone(),
                });
                if visited.insert(directory.clone()) {
                    tools.record_dependency(&directory, &provider);
                    queue.push((directory, provider, root.clone()));
                }
            }
        }
        while let Some((directory, mut metadata, entry_root)) = queue.pop() {
            metadata.deps.sort_unstable_by(|a, b| a.local.cmp(&b.local));
            for edge in &metadata.deps {
                let slot = dependency_slot(&directory, &metadata.name, edge)?;
                let matches_edge = |meta: &LinkMeta| {
                    meta.graph_key_digest_hex == edge.target_graph_key
                        && meta.name == edge.target_name
                        && meta.version == edge.target_version
                };
                let mismatch = || {
                    format!(
                        "lifecycle dependency {} does not match its installed graph",
                        edge.local
                    )
                };
                let mut entry_link = None;
                let mut slot_is_link = true;
                let (provider, provider_meta) = match linked_folder_provider(&slot, &entry_root)? {
                    LinkedProvider::Folder(folder, meta, link) => {
                        entry_link = Some(link);
                        (without_data_volume_prefix(&folder).into_owned(), meta)
                    }
                    // A link to a folder that doesn't exist yet: nothing to
                    // read and no command to run.
                    LinkedProvider::Missing(meta) => {
                        if !matches_edge(&meta) {
                            return Err(mismatch());
                        }
                        tools.record_identity(&slot, &meta);
                        continue;
                    }
                    LinkedProvider::Stored { link, entry } => {
                        slot_is_link = link;
                        let provider = match slot.canonicalize() {
                            Ok(provider) => provider,
                            Err(error)
                                if error.kind() == std::io::ErrorKind::NotFound
                                    && is_optional_dependency_slot(
                                        &directory,
                                        &metadata.name,
                                        &metadata.version,
                                        &edge.local,
                                        lockfile,
                                    ) =>
                            {
                                continue;
                            }
                            Err(error) => {
                                return Err(format!(
                                    "cannot resolve lifecycle dependency {}: {error}",
                                    edge.local
                                ));
                            }
                        };
                        let provider_meta = match entry {
                            Some((entry, meta)) if entry == provider => meta,
                            _ => read_graph(&provider, &entry_root)?,
                        };
                        (provider, provider_meta)
                    }
                };
                if !matches_edge(&provider_meta) {
                    return Err(mismatch());
                }
                // The project a linked folder resolves its dependencies in,
                // and below where its path holds no withheld name, when the
                // script may read it.
                let linked_project =
                    provider_meta.linked_directory.then(|| {
                        match workspace_folders.linked_folder_access(&provider, approved) {
                            Ok(access) => Some(access),
                            Err(reason) => {
                                tools.withheld_links.push((provider.clone(), reason));
                                None
                            }
                        }
                    });
                let unreadable_link = matches!(linked_project, Some(None));
                if !unreadable_link {
                    // A dependency named like its package is linked inside
                    // the package's own folder, whose grant reaches its links.
                    if edge.local != metadata.name && slot_is_link {
                        tools.dependency_links.push(slot.clone());
                    }
                    tools.dependency_links.extend(entry_link);
                }
                if directory == package_dir
                    && !unreadable_link
                    && (!provider_meta.linked_directory || provider.join("package.json").is_file())
                {
                    let except = match &scope {
                        ToolScope::Dependencies => Some(Vec::new()),
                        ToolScope::GreenTools {
                            registry_packages, ..
                        } => GREEN_TOOLS
                            .iter()
                            .any(|tool| {
                                publishes_tool(tool, &provider_meta, Some(registry_packages))
                            })
                            .then(|| green_commands_of_other_packages(&provider_meta.name)),
                    };
                    if let Some(except) = except {
                        providers.push(Provider {
                            name: provider_meta.name.clone(),
                            directory: provider.clone(),
                            except,
                        });
                    }
                }
                if !visited.insert(provider.clone()) {
                    continue;
                }
                let Some(linked_project) = linked_project else {
                    tools.record_dependency(&provider, &provider_meta);
                    queue.push((provider, provider_meta, entry_root.clone()));
                    continue;
                };
                tools.record_identity(&provider, &provider_meta);
                // A link the script may not read grants nothing; the script
                // still runs.
                let Some((project, names_checked_below)) = linked_project else {
                    continue;
                };
                granted_folders.push((provider.clone(), names_checked_below));
                // A linked folder's code reads what its own install linked
                // into its project's folder: store packages, the workspace
                // projects it links, and the folders it links through
                // linked store entries, each read or withheld as an edge to
                // it would be. Nothing else there is the install's, and it
                // stays unvisited for an edge that reaches it to decide.
                let mut projects = vec![(provider.clone(), project)];
                while let Some((folder, project)) = projects.pop() {
                    // Node finds a publish directory's dependencies in its
                    // project's `node_modules`, outside the folder.
                    if folder != project {
                        tools.read_dirs.push(project.join("node_modules"));
                    }
                    let project_links_root =
                        lpm_linker::v2::resolve_installed_virtual_store_root(&project)
                            .0
                            .canonicalize()
                            .ok();
                    for (installed, dependency) in installed_dependencies(&project) {
                        let dep_store_root = project_links_root
                            .as_deref()
                            .filter(|project_root| dependency.starts_with(project_root))
                            .or_else(|| dependency.starts_with(&root).then_some(root.as_path()));
                        if let Some(store_root) = dep_store_root {
                            if visited.insert(dependency.clone()) {
                                let dependency_meta = read_graph(&dependency, store_root)?;
                                tools.record_dependency(&dependency, &dependency_meta);
                                queue.push((dependency, dependency_meta, store_root.to_path_buf()));
                            }
                            continue;
                        }
                        let linked_folder = project_links_root
                            .as_deref()
                            .and_then(|project_root| {
                                match linked_folder_provider(&installed, project_root) {
                                    Ok(LinkedProvider::Folder(folder, meta, link)) => {
                                        Some((folder, meta, link))
                                    }
                                    _ => None,
                                }
                            })
                            .or_else(|| match linked_folder_provider(&installed, &root) {
                                Ok(LinkedProvider::Folder(folder, meta, link)) => {
                                    Some((folder, meta, link))
                                }
                                _ => None,
                            });
                        let (dependency, entry_meta) = match linked_folder {
                            Some((folder, meta, link)) => {
                                let folder = without_data_volume_prefix(&folder).into_owned();
                                entries_between_folders.push((folder.clone(), link));
                                (folder, Some(meta))
                            }
                            None if workspace_folders.project_of(&dependency).is_some() => {
                                (dependency, None)
                            }
                            None => continue,
                        };
                        if !visited.insert(dependency.clone()) {
                            continue;
                        }
                        if let Some(meta) = &entry_meta {
                            tools.record_identity(&dependency, meta);
                        }
                        match workspace_folders.linked_folder_access(&dependency, approved) {
                            Ok((linked, names_checked_below)) => {
                                granted_folders.push((dependency.clone(), names_checked_below));
                                projects.push((dependency, linked));
                            }
                            Err(reason) => tools.withheld_links.push((dependency, reason)),
                        }
                    }
                }
            }
        }
        // Bundled dependencies inside `<pkg>/node_modules/` answer first for
        // approved lifecycle scripts (matching npm's own `node_modules/.bin`
        // precedence), then the package's direct dependencies, then project
        // providers.
        if matches!(scope, ToolScope::Dependencies) {
            let mut bundled_providers = Vec::new();
            append_bundled_providers(&package_dir, &mut bundled_providers);
            if !bundled_providers.is_empty() {
                bundled_providers.append(&mut providers);
                providers = bundled_providers;
            }
        }
        providers.append(&mut project_providers);
        let provider_refs = providers
            .iter()
            .map(|provider| LifecycleBinProvider {
                name: &provider.name,
                directory: &provider.directory,
                except: &provider.except,
            })
            .collect::<Vec<_>>();
        tools.bins = create_lifecycle_bin_links(&tools.bin_dir, &provider_refs)
            .map_err(|e| e.to_string())?;
        tools.read_dirs.push(tools.bin_dir.clone());
        tools.read_dirs.sort_unstable();
        tools.read_dirs.dedup();
        granted_folders.sort_unstable();
        granted_folders.dedup_by(|left, right| left.0 == right.0);
        tools
            .dependency_links
            .extend(
                entries_between_folders
                    .into_iter()
                    .filter_map(|(folder, link)| {
                        granted_folders
                            .binary_search_by(|(granted, _)| granted.cmp(&folder))
                            .is_ok()
                            .then_some(link)
                    }),
            );
        tools.dependency_links.sort_unstable();
        tools.dependency_links.dedup();
        tools.withheld_links.sort_unstable();
        tools.withheld_links.dedup();
        // A project nested in a granted folder is withheld from it unless
        // it is granted itself, as its own folder with its own walk.
        tools.workspace_read_dirs = granted_folders
            .iter()
            .map(|(dir, names_checked_below)| lpm_sandbox::WorkspaceReadDir {
                excluded: workspace_folders
                    .nested_in(dir)
                    .into_iter()
                    .filter(|nested| {
                        granted_folders
                            .binary_search_by(|(granted, _)| granted.cmp(nested))
                            .is_err()
                    })
                    .chain(workspace_folders.lpm_home_inside(dir))
                    .collect(),
                dir: dir.clone(),
                names_checked_below: names_checked_below.clone(),
            })
            .collect();
        tools.graph_identities.sort_unstable();
        tools.offer_node_gyp(may_need_node_gyp, host_tools)?;
        Ok(tools)
    }

    /// Offers the `node-gyp` of the npm beside the host's `node`, as npm
    /// does for the scripts it runs, unless a dependency supplies one.
    /// `host_tools` is the caller's `PATH` without the entries that hold a
    /// package's commands.
    fn offer_node_gyp(&mut self, may_need: bool, host_tools: Option<&OsStr>) -> Result<(), String> {
        if !may_need || self.bins.iter().any(|bin| bin.name == NODE_GYP) {
            return Ok(());
        }
        let Some(bundled) = host_tools.and_then(BundledNodeGyp::beside_node_on) else {
            return Ok(());
        };
        let command_dir = self.bin_dir.with_file_name("node-gyp-bin");
        self.bins.push(
            bundled
                .write_command(&command_dir)
                .map_err(|error| format!("cannot offer npm's node-gyp: {error}"))?,
        );
        let mut read_dirs = vec![command_dir.clone()];
        // On Windows npm sits inside the directory that holds `node.exe`,
        // which a sandboxed script reads as a tool directory already.
        if !cfg!(windows) {
            read_dirs.push(bundled.modules.clone());
        }
        self.node_gyp = Some(OfferedNodeGyp {
            command_dir,
            script: bundled.script,
            modules: bundled.modules,
            read_dirs,
        });
        Ok(())
    }

    /// Whether `scripts` lead to `node-gyp` and nothing supplies it: no
    /// dependency, no npm beside `node`, and no command where the script
    /// looks, which for a script with npm's `PATH` includes the project's
    /// own commands.
    pub(super) fn lacks_node_gyp(
        &self,
        scripts: &HashMap<String, String>,
        project_dir: &Path,
        host_path: Option<&OsStr>,
    ) -> bool {
        let commands: &[&str] = if cfg!(windows) {
            &["node-gyp.cmd", "node-gyp.exe", "node-gyp.bat"]
        } else {
            &[NODE_GYP]
        };
        let project_bin = self
            .project_bins
            .then(|| project_dir.join("node_modules").join(".bin"));
        let mut searched = project_bin
            .into_iter()
            .chain(host_path.into_iter().flat_map(std::env::split_paths));
        tools_a_run_needs(scripts)
            .iter()
            .any(|tool| tool.command == NODE_GYP)
            && !self.bins.iter().any(|bin| bin.name == NODE_GYP)
            && !searched.any(|directory| {
                commands
                    .iter()
                    .any(|command| directory.join(command).is_file())
            })
    }

    /// Every directory a sandboxed script reads to run the commands it is
    /// given. It reaches its dependencies through the links to them, without
    /// reading the store directory that holds those links.
    pub(super) fn sandbox_read_dirs(&self) -> Vec<PathBuf> {
        self.read_dirs_with(None)
    }

    /// [`Self::sandbox_read_dirs`] for a build under the cache's isolation,
    /// which may also list its own link entry ([`Self::link_entry_dir`]),
    /// where its dependencies are linked. On Windows it resolves each link
    /// alone ([`Self::dependency_links`]).
    pub(super) fn isolated_build_read_dirs(&self) -> Vec<PathBuf> {
        let link_entry = if cfg!(windows) {
            None
        } else {
            self.link_entry_dir.as_ref()
        };
        self.read_dirs_with(link_entry)
    }

    fn read_dirs_with(&self, link_entry: Option<&PathBuf>) -> Vec<PathBuf> {
        let offered = self.node_gyp.iter().flat_map(|offered| &offered.read_dirs);
        let mut dirs: Vec<PathBuf> = self
            .read_dirs
            .iter()
            .chain(link_entry)
            .chain(offered)
            .cloned()
            .collect();
        dirs.sort_unstable();
        dirs.dedup();
        dirs
    }

    fn record_dependency(&mut self, directory: &Path, metadata: &LinkMeta) {
        self.record_identity(directory, metadata);
        self.read_dirs.push(directory.to_path_buf());
    }

    fn record_identity(&mut self, directory: &Path, metadata: &LinkMeta) {
        self.graph_identities.push(format!(
            "{}\0{}",
            directory.display(),
            metadata.graph_key_digest_hex
        ));
    }
}

/// The green tools the lifecycle commands of `scripts` name, and the green
/// tools those start.
fn tools_a_run_needs(scripts: &HashMap<String, String>) -> Vec<&'static GreenTool> {
    let mut tools = named_green_tools(scripts.values().map(String::as_str));
    let mut next = 0;
    while let Some(tool) = tools.get(next).copied() {
        for started in tool.starts.iter().filter_map(|command| green_tool(command)) {
            if !tools.contains(&started) {
                tools.push(started);
            }
        }
        next += 1;
    }
    tools
}

fn named_green_tools<'a>(scripts: impl Iterator<Item = &'a str>) -> Vec<&'static GreenTool> {
    let mut tools: Vec<&'static GreenTool> = Vec::new();
    for script in scripts {
        for tool in green_tools_in(script) {
            if !tools.contains(&tool) {
                tools.push(tool);
            }
        }
    }
    tools
}

/// Discover real directories bundled under `<package_dir>/node_modules/` so
/// approved lifecycle scripts can resolve bundled CLIs such as `node-pre-gyp`.
/// Symlinks are skipped to avoid following links outside the package directory.
fn append_bundled_providers(package_dir: &Path, providers: &mut Vec<Provider>) {
    let bundled_root = package_dir.join("node_modules");
    let Ok(entries) = std::fs::read_dir(&bundled_root) else {
        return;
    };
    let mut dirs: Vec<(String, PathBuf)> = Vec::new();
    let mut manifest_probe = PathBuf::with_capacity(bundled_root.as_os_str().len() + 64);
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if name.starts_with('@') {
            let Ok(scoped_entries) = std::fs::read_dir(&path) else {
                continue;
            };
            for scoped in scoped_entries.flatten() {
                let Ok(scoped_type) = scoped.file_type() else {
                    continue;
                };
                if !scoped_type.is_dir() {
                    continue;
                }
                let scoped_name = scoped.file_name().to_string_lossy().into_owned();
                if scoped_name.starts_with('.') {
                    continue;
                }
                let scoped_path = scoped.path();
                manifest_probe.clear();
                manifest_probe.push(&scoped_path);
                manifest_probe.push("package.json");
                if manifest_probe.is_file() {
                    dirs.push((format!("{name}/{scoped_name}"), scoped_path));
                }
            }
        } else {
            manifest_probe.clear();
            manifest_probe.push(&path);
            manifest_probe.push("package.json");
            if manifest_probe.is_file() {
                dirs.push((name, path));
            }
        }
    }
    dirs.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    providers.reserve(dirs.len());
    for (name, directory) in dirs {
        providers.push(Provider {
            name,
            directory,
            except: Vec::new(),
        });
    }
}

/// Where the dependency `edge` of the package `name` at `directory` is linked.
fn dependency_slot(directory: &Path, name: &str, edge: &LinkMetaDep) -> Result<PathBuf, String> {
    lpm_store::v2::link_meta::validate_name_for_path_join(&edge.local).map_err(str::to_string)?;
    Ok(if edge.local == name {
        directory.join("node_modules").join(&edge.local)
    } else {
        graph_node_modules(directory)?.join(&edge.local)
    })
}

/// What a package's install-time code reaches beyond the package: the scan
/// of its own files, and each green tool its lifecycle commands name that
/// one of its installed dependencies would supply without being the
/// registry package that publishes the tool.
///
/// `registry_packages` are the install's, by which a green run chooses its
/// tools too. Without them no dependency counts as a publisher, so every
/// dependency that declares the tool is reported.
pub fn script_reach(
    package_dir: &Path,
    phase_bodies: &[(String, String)],
    registry_packages: Option<&RegistryPackages>,
) -> ScriptReach {
    let mut reach = lpm_security::reach::analyze(package_dir, phase_bodies);
    let tools = named_green_tools(phase_bodies.iter().map(|(_, body)| body.as_str()));
    if !tools.is_empty() {
        reach.findings.extend(tools_from_other_packages(
            package_dir,
            &tools,
            registry_packages,
        ));
    }
    reach
}

fn tools_from_other_packages(
    package_dir: &Path,
    tools: &[&'static GreenTool],
    registry_packages: Option<&RegistryPackages>,
) -> Vec<ReachFinding> {
    // A package outside the virtual store has no dependency tool directory:
    // no dependency's command is put on its scripts' `PATH`.
    let Ok(package_dir) = package_dir.canonicalize() else {
        return Vec::new();
    };
    let Some(mut metadata) = read_link_meta(&package_dir) else {
        return Vec::new();
    };
    metadata.deps.sort_unstable_by(|a, b| a.local.cmp(&b.local));
    let mut findings: Vec<ReachFinding> = Vec::new();
    for edge in &metadata.deps {
        let Ok(slot) = dependency_slot(&package_dir, &metadata.name, edge) else {
            continue;
        };
        let Ok(content) = lpm_common::read_file_capped(
            &slot.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) else {
            continue;
        };
        let Ok((_, commands)) =
            lpm_workspace::parse_bin_entries_for_dir(&slot, &content, &edge.target_name)
        else {
            continue;
        };
        if commands.is_empty() {
            continue;
        }
        let provider = slot
            .canonicalize()
            .ok()
            .and_then(|directory| read_link_meta(&directory));
        for tool in tools {
            let reported = findings.iter().any(|finding| {
                matches!(
                    finding,
                    ReachFinding::RunsToolFromOtherPackage { command, .. }
                        if command == tool.command
                )
            });
            if reported
                || !commands.iter().any(|(name, _)| tool.is_named(name))
                || provider
                    .as_ref()
                    .is_some_and(|provider| publishes_tool(tool, provider, registry_packages))
            {
                continue;
            }
            findings.push(ReachFinding::RunsToolFromOtherPackage {
                command: tool.command.to_string(),
                provider: format!("{}@{}", edge.target_name, edge.target_version),
            });
        }
    }
    findings
}

fn is_optional_dependency_slot(
    pkg_dir: &Path,
    pkg_name: &str,
    pkg_version: &str,
    local_name: &str,
    lockfile: Option<&lpm_lockfile::Lockfile>,
) -> bool {
    let mut lockfile_authoritative = false;
    if let Some(lockfile) = lockfile {
        let lockfile_version = lockfile.metadata.lockfile_version;
        let matching_packages: Vec<&lpm_lockfile::LockedPackage> = lockfile
            .packages
            .iter()
            .filter(|lp| lp.name == pkg_name && lp.version == pkg_version)
            .collect();
        if !matching_packages.is_empty() {
            if matching_packages.iter().any(|lp| {
                (lockfile_version >= lpm_lockfile::LOCKFILE_VERSION_WITH_OPTIONAL_DEPENDENCY_EDGES
                    || (lockfile_version
                        >= lpm_lockfile::LOCKFILE_VERSION_FLAGGING_OPTIONAL_DEPENDENCY_EDGES
                        && !lp.optional_dependencies.is_empty()))
                    && lp.optional_dependencies.iter().any(|s| s == local_name)
            }) {
                return true;
            }
            if lockfile_version >= lpm_lockfile::LOCKFILE_VERSION_WITH_OPTIONAL_DEPENDENCY_EDGES {
                lockfile_authoritative = true;
            }
        }
    }
    let manifest_path = pkg_dir.join("package.json");
    let Ok(bytes) =
        lpm_common::read_file_capped(&manifest_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    else {
        return false;
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    if !lockfile_authoritative
        && val
            .get("optionalDependencies")
            .and_then(serde_json::Value::as_object)
            .is_some_and(|obj| obj.contains_key(local_name))
    {
        return true;
    }
    val.get("peerDependenciesMeta")
        .and_then(serde_json::Value::as_object)
        .and_then(|meta| meta.get(local_name))
        .and_then(serde_json::Value::as_object)
        .and_then(|entry| entry.get("optional"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

fn read_link_meta(package_dir: &Path) -> Option<LinkMeta> {
    let node_modules = graph_node_modules(package_dir).ok()?;
    let metadata = LinkMeta::read_from(node_modules.parent()?).ok()?;
    (node_modules.join(&metadata.name) == package_dir).then_some(metadata)
}

fn graph_node_modules(directory: &Path) -> Result<&Path, String> {
    directory
        .ancestors()
        .find(|p| p.file_name().is_some_and(|name| name == "node_modules"))
        .ok_or_else(|| "lifecycle package has no dependency directory".to_string())
}

/// Where a dependency `slot` leads.
enum LinkedProvider {
    /// To a package stored in the virtual store. `link` says whether the
    /// slot is a link, and `entry` is the store entry the link leads to,
    /// with its metadata, when the lookup read it.
    Stored {
        link: bool,
        entry: Option<(PathBuf, LinkMeta)>,
    },
    /// Through a linked store entry to this folder, with the entry's
    /// metadata and its link.
    Folder(PathBuf, LinkMeta, PathBuf),
    /// Through a linked store entry to a folder that doesn't exist yet.
    Missing(LinkMeta),
}

/// Where a dependency `slot` leads: through a linked store entry to the
/// folder it links (a workspace member's or a `link:` folder), or to a
/// package stored in the virtual store. The slot is read one link at a
/// time, so the only link followed out of the store is the entry's own.
fn linked_folder_provider(slot: &Path, links_root: &Path) -> Result<LinkedProvider, String> {
    let stored = |entry| LinkedProvider::Stored { link: true, entry };
    let Ok(target) = std::fs::read_link(slot) else {
        return Ok(LinkedProvider::Stored {
            link: false,
            entry: None,
        });
    };
    let target = if target.is_absolute() {
        target
    } else {
        match slot.parent() {
            Some(parent) => parent.join(target),
            None => return Ok(stored(None)),
        }
    };
    let (Some(parent), Some(leaf)) = (target.parent(), target.file_name()) else {
        return Ok(stored(None));
    };
    let Ok(link_holder) = parent.canonicalize() else {
        return Ok(stored(None));
    };
    let entry_package_dir = link_holder.join(leaf);
    if !entry_package_dir.starts_with(links_root) {
        return Ok(stored(None));
    }
    let meta = read_graph(&entry_package_dir, links_root)?;
    if !meta.linked_directory {
        return Ok(stored(Some((entry_package_dir, meta))));
    }
    let is_link = std::fs::symlink_metadata(&entry_package_dir)
        .is_ok_and(|metadata| lpm_common::is_symlink_or_junction(&metadata));
    if !is_link {
        return Err("a linked folder's store entry holds files instead of a link".into());
    }
    match entry_package_dir.canonicalize() {
        Ok(folder) => Ok(LinkedProvider::Folder(folder, meta, entry_package_dir)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(LinkedProvider::Missing(meta))
        }
        Err(error) => Err(format!(
            "cannot resolve the linked folder {} a lifecycle dependency leads to: {error}",
            meta.name
        )),
    }
}

/// `path` without the macOS data volume's own prefix when the shorter name
/// is the same directory, so a grant names a folder as the kernel checks
/// it.
fn without_data_volume_prefix(path: &Path) -> std::borrow::Cow<'_, Path> {
    #[cfg(target_os = "macos")]
    if let Ok(rest) = path.strip_prefix("/System/Volumes/Data") {
        let short = Path::new("/").join(rest);
        if lpm_workspace::is_same_directory(path, &short) {
            return std::borrow::Cow::Owned(short);
        }
    }
    std::borrow::Cow::Borrowed(path)
}

/// Whether `dir` lies in a hiding place of the home: a directory below
/// `from` whose name starts with a dot, or, when `from` is the home itself
/// (`from_home`), its `Library` or `AppData`.
fn in_home_hiding_place(dir: &Path, from: &Path, from_home: bool) -> bool {
    let Ok(rest) = dir.strip_prefix(from) else {
        return true;
    };
    let first_is_app_data = from_home
        && rest.components().next().is_some_and(|first| {
            ["Library", "AppData"]
                .iter()
                .any(|name| first.as_os_str().eq_ignore_ascii_case(name))
        });
    first_is_app_data
        || rest
            .components()
            .any(|component| component.as_os_str().as_encoded_bytes().first() == Some(&b'.'))
}

/// The packages a project's install linked into `project_dir/node_modules`:
/// each one's entry there, with its real directory.
fn installed_dependencies(project_dir: &Path) -> Vec<(PathBuf, PathBuf)> {
    let node_modules = project_dir.join("node_modules");
    let Ok(entries) = std::fs::read_dir(&node_modules) else {
        return Vec::new();
    };
    let with_real_dir = |path: PathBuf| {
        let dir = path.canonicalize().ok()?;
        Some((path, dir))
    };
    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if name.starts_with('@') {
            let Ok(scoped) = std::fs::read_dir(&path) else {
                continue;
            };
            dirs.extend(
                scoped
                    .flatten()
                    .filter_map(|entry| with_real_dir(entry.path())),
            );
        } else {
            dirs.extend(with_real_dir(path));
        }
    }
    dirs.retain(|(_, dir)| dir.is_dir());
    dirs
}

fn read_graph(directory: &Path, links_root: &Path) -> Result<LinkMeta, String> {
    let node_modules = graph_node_modules(directory)?;
    let link_dir = node_modules
        .parent()
        .ok_or_else(|| "lifecycle package has no link directory".to_string())?;
    if link_dir.parent() != Some(links_root) {
        return Err("lifecycle dependency is outside the selected virtual store".into());
    }
    let meta = LinkMeta::read_from(link_dir).map_err(|e| e.to_string())?;
    if node_modules.join(&meta.name) != directory
        || link_dir.file_name() != Some(std::ffi::OsStr::new(&meta.graph_key))
    {
        return Err("lifecycle dependency path does not match its graph metadata".into());
    }
    Ok(meta)
}

fn read_declared_dep_names(pkg_dir: &Path) -> Vec<String> {
    let Ok(raw) = lpm_common::read_text_file_capped_nofollow(
        &pkg_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&raw))
    else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for field in ["dependencies", "optionalDependencies", "peerDependencies"] {
        if let Some(obj) = val.get(field).and_then(|v| v.as_object()) {
            for key in obj.keys() {
                if lpm_common::is_safe_node_modules_entry_name(key) && !names.contains(key) {
                    names.push(key.clone());
                }
            }
        }
    }
    names.sort_unstable();
    names
}

fn read_package_name(pkg_dir: &Path, fallback: &str) -> String {
    lpm_common::read_text_file_capped_nofollow(
        &pkg_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .ok()
    .and_then(|raw| {
        serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&raw)).ok()
    })
    .and_then(|val| val.get("name").and_then(|v| v.as_str()).map(str::to_string))
    .unwrap_or_else(|| fallback.to_string())
}

fn resolve_flat_dep_dir(from_dir: &Path, nm_root: &Path, dep_name: &str) -> Option<PathBuf> {
    if !lpm_common::is_safe_node_modules_entry_name(dep_name) {
        return None;
    }
    if !from_dir.starts_with(nm_root) {
        let local = from_dir.join("node_modules").join(dep_name);
        if local.is_dir() {
            return local.canonicalize().ok();
        }
        let root_fallback = nm_root.join(dep_name);
        if root_fallback.is_dir() {
            return root_fallback.canonicalize().ok();
        }
        return None;
    }
    let mut cur = from_dir;
    loop {
        let candidate = if cur == nm_root {
            nm_root.join(dep_name)
        } else {
            cur.join("node_modules").join(dep_name)
        };
        if candidate.is_dir() {
            return candidate.canonicalize().ok();
        }
        if cur == nm_root {
            break;
        }
        cur = cur.parent()?;
        if !cur.starts_with(nm_root) {
            break;
        }
    }
    None
}

fn prepare_flat_hoisted_tools(
    tools: &mut LifecycleTools,
    package_dir: &Path,
    flat_index: &FlatHoistedToolIndex,
    scope: &ToolScope<'_>,
    workspace_folders: &WorkspaceFolders,
) -> Result<(), String> {
    let nm_root = &flat_index.nm_root;
    let canon_pkg = package_dir.canonicalize().map_err(|e| e.to_string())?;
    let approved = matches!(scope, ToolScope::Dependencies);

    let mut providers: Vec<Provider> = Vec::new();
    let mut project_providers: Vec<Provider> = Vec::new();
    let mut granted_folders: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    visited.insert(canon_pkg.clone());
    let mut queue: Vec<(PathBuf, bool)> = vec![(canon_pkg.clone(), true)];

    if let ToolScope::GreenTools {
        registry_packages,
        project_publishers,
        scripts,
    } = scope
    {
        let needed = tools_a_run_needs(scripts);
        for directory in *project_publishers {
            let Ok(directory) = directory.canonicalize() else {
                continue;
            };
            let Some((name, ver, sri)) = flat_index.meta_by_dir.get(&directory) else {
                continue;
            };
            if !needed.iter().any(|tool| {
                tool.providers.contains(&name.as_str())
                    && registry_packages.publishes_coords(name, ver, sri)
            }) {
                continue;
            }
            project_providers.push(Provider {
                except: green_commands_of_other_packages(name),
                name: name.clone(),
                directory: directory.clone(),
            });
            if directory.starts_with(nm_root) {
                tools.read_dirs.push(directory.clone());
            }
            if visited.insert(directory.clone()) {
                queue.push((directory, false));
            }
        }
    }

    while let Some((dir, is_direct)) = queue.pop() {
        for dep_name in read_declared_dep_names(&dir) {
            let Some(dep_dir) = resolve_flat_dep_dir(&dir, nm_root, &dep_name) else {
                continue;
            };
            let inside_nm = dep_dir.starts_with(nm_root);
            let mut unreadable = false;
            if inside_nm {
                tools.read_dirs.push(dep_dir.clone());
            } else {
                match workspace_folders.linked_folder_access(&dep_dir, approved) {
                    Ok((_, names_checked_below)) => {
                        granted_folders.push((dep_dir.clone(), names_checked_below));
                    }
                    Err(reason) => {
                        tools.withheld_links.push((dep_dir.clone(), reason));
                        unreadable = true;
                    }
                }
            }
            if unreadable {
                continue;
            }
            if is_direct {
                let pkg_name = read_package_name(&dep_dir, &dep_name);
                let except = match scope {
                    ToolScope::Dependencies => Some(Vec::new()),
                    ToolScope::GreenTools {
                        registry_packages, ..
                    } => flat_index
                        .meta_by_dir
                        .get(&dep_dir)
                        .is_some_and(|(name, ver, sri)| {
                            GREEN_TOOLS.iter().any(|tool| {
                                tool.providers.contains(&name.as_str())
                                    && registry_packages.publishes_coords(name, ver, sri)
                            })
                        })
                        .then(|| green_commands_of_other_packages(&pkg_name)),
                };
                if let Some(except) = except {
                    providers.push(Provider {
                        name: pkg_name,
                        directory: dep_dir.clone(),
                        except,
                    });
                }
            }
            if visited.insert(dep_dir.clone()) {
                queue.push((dep_dir, false));
            }
        }
    }

    if matches!(scope, ToolScope::Dependencies) {
        let mut bundled_providers = Vec::new();
        append_bundled_providers(&canon_pkg, &mut bundled_providers);
        if !bundled_providers.is_empty() {
            bundled_providers.append(&mut providers);
            providers = bundled_providers;
        }
    }
    providers.append(&mut project_providers);

    if !providers.is_empty() {
        let provider_refs = providers
            .iter()
            .map(|provider| LifecycleBinProvider {
                name: &provider.name,
                directory: &provider.directory,
                except: &provider.except,
            })
            .collect::<Vec<_>>();
        tools.bins = create_lifecycle_bin_links(&tools.bin_dir, &provider_refs)
            .map_err(|e| e.to_string())?;
        tools.read_dirs.push(tools.bin_dir.clone());
    }

    tools.read_dirs.sort_unstable();
    tools.read_dirs.dedup();
    granted_folders.sort_unstable();
    granted_folders.dedup_by(|left, right| left.0 == right.0);
    tools.withheld_links.sort_unstable();
    tools.withheld_links.dedup();
    tools.workspace_read_dirs = granted_folders
        .iter()
        .map(|(dir, names_checked_below)| lpm_sandbox::WorkspaceReadDir {
            excluded: workspace_folders
                .nested_in(dir)
                .into_iter()
                .filter(|nested| {
                    granted_folders
                        .binary_search_by(|(granted, _)| granted.cmp(nested))
                        .is_err()
                })
                .chain(workspace_folders.lpm_home_inside(dir))
                .collect(),
            dir: dir.clone(),
            names_checked_below: names_checked_below.clone(),
        })
        .collect();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A link entry in `links_root` for `name`, as the store lays it out,
    /// and the package's directory and graph digest.
    fn link_entry(links_root: &Path, name: &str) -> (PathBuf, String) {
        let key = lpm_store::v2::GraphKey::derive(&lpm_store::v2::GraphKeyInputs::new(
            name,
            "1.0.0",
            lpm_store::v2::PlatformTuple::current(),
            lpm_store::v2::LinkerModeTag::Isolated,
        ));
        let link_dir = links_root.join(key.dir_name());
        let package_dir = link_dir.join("node_modules").join(name);
        std::fs::create_dir_all(&package_dir).unwrap();
        let metadata = lpm_store::v2::LinkMeta::new(
            &key,
            "sha512-source",
            "objects/sha512-source",
            Vec::new(),
            std::sync::Arc::new(lpm_store::v2::LinkMetaPlatform {
                os: std::env::consts::OS.into(),
                cpu: std::env::consts::ARCH.into(),
                libc: None,
            }),
        );
        metadata.write_to(&link_dir).unwrap();
        (package_dir, metadata.graph_key_digest_hex)
    }

    #[test]
    fn only_an_isolated_build_reads_its_link_entry_and_no_build_is_keyed_on_it() {
        let root = tempfile::tempdir().unwrap();
        let links_root = root.path().join("links");
        let scratch = root.path().join("scratch");
        std::fs::create_dir_all(&scratch).unwrap();
        for name in ["native", "@scope/native"] {
            let (package_dir, digest) = link_entry(&links_root, name);
            let tools = LifecycleTools::prepare(
                &package_dir,
                Some(&digest),
                &links_root,
                &scratch,
                ToolScope::Dependencies,
                None,
                &Default::default(),
                None,
            )
            .unwrap();
            let link_entry_dir = graph_node_modules(&package_dir.canonicalize().unwrap())
                .unwrap()
                .to_path_buf();

            assert_eq!(
                tools.link_entry_dir.as_ref(),
                Some(&link_entry_dir),
                "{name}"
            );
            assert_eq!(
                tools.isolated_build_read_dirs().contains(&link_entry_dir),
                !cfg!(windows),
                "{name}"
            );
            assert!(
                !tools.sandbox_read_dirs().contains(&link_entry_dir),
                "{name}"
            );
            assert!(!tools.read_dirs.contains(&link_entry_dir), "{name}");
        }
    }

    #[test]
    fn a_package_without_a_graph_reads_no_directory_above_itself() {
        let root = tempfile::tempdir().unwrap();
        let package_dir = root.path().join("node_modules/native");
        std::fs::create_dir_all(&package_dir).unwrap();
        let tools = LifecycleTools::prepare(
            &package_dir,
            None,
            root.path(),
            root.path(),
            ToolScope::Dependencies,
            None,
            &Default::default(),
            None,
        )
        .unwrap();

        assert_eq!(tools.link_entry_dir, None);
        assert!(tools.sandbox_read_dirs().is_empty());
        assert!(tools.isolated_build_read_dirs().is_empty());
    }

    #[test]
    fn append_bundled_providers_discovers_scoped_and_unscoped_bundled_packages() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir.path().join("host");
        let unscoped = pkg_dir.join("node_modules/bundled-tool");
        let scoped = pkg_dir.join("node_modules/@scope/bundled-cli");
        let hidden = pkg_dir.join("node_modules/.bin");
        let no_manifest = pkg_dir.join("node_modules/incomplete");
        std::fs::create_dir_all(&unscoped).unwrap();
        std::fs::create_dir_all(&scoped).unwrap();
        std::fs::create_dir_all(&hidden).unwrap();
        std::fs::create_dir_all(&no_manifest).unwrap();
        std::fs::write(
            unscoped.join("package.json"),
            r#"{"name":"bundled-tool","version":"1.0.0","bin":"cli.js"}"#,
        )
        .unwrap();
        std::fs::write(
            scoped.join("package.json"),
            r#"{"name":"@scope/bundled-cli","version":"1.0.0","bin":"bin.js"}"#,
        )
        .unwrap();

        let mut providers = Vec::new();
        append_bundled_providers(&pkg_dir, &mut providers);

        let names: Vec<&str> = providers.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["@scope/bundled-cli", "bundled-tool"]);
    }

    #[test]
    fn append_bundled_providers_skips_symlinked_directories() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside-tool");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(
            outside.join("package.json"),
            r#"{"name":"outside-tool","version":"1.0.0","bin":"cli.js"}"#,
        )
        .unwrap();

        let pkg_dir = dir.path().join("host");
        let nm = pkg_dir.join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();
        lpm_common::create_dir_symlink_or_junction(&outside, &nm.join("linked-tool")).unwrap();
        let real = nm.join("real-bundled");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(
            real.join("package.json"),
            r#"{"name":"real-bundled","version":"1.0.0","bin":"cli.js"}"#,
        )
        .unwrap();

        let mut providers = Vec::new();
        append_bundled_providers(&pkg_dir, &mut providers);

        let names: Vec<&str> = providers.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["real-bundled"]);
    }

    #[test]
    fn flat_hoisted_tools_support_green_project_publishers_linked_fallback_and_ignore_spoofed_manifests()
     {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        let nm = project.join("node_modules");
        let pkg_dir = nm.join("consumer");
        let tool_dir = nm.join("node-gyp");
        let transitive_dir = nm.join("shared-helper");
        let linked_member = root.path().join("packages/linked-lib");
        let scratch = root.path().join("scratch");
        for dir in [
            &pkg_dir,
            &tool_dir,
            &transitive_dir,
            &linked_member,
            &scratch,
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(
            pkg_dir.join("package.json"),
            r#"{"name":"consumer","version":"1.0.0","dependencies":{"linked-lib":"1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            tool_dir.join("package.json"),
            r#"{"name":"node-gyp","version":"10.0.0","bin":{"node-gyp":"bin.js"}}"#,
        )
        .unwrap();
        std::fs::write(tool_dir.join("bin.js"), "#!/usr/bin/env node\n").unwrap();
        std::fs::write(
            transitive_dir.join("package.json"),
            r#"{"name":"shared-helper","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            linked_member.join("package.json"),
            r#"{"name":"linked-lib","version":"1.0.0","dependencies":{"shared-helper":"1.0.0"}}"#,
        )
        .unwrap();
        lpm_common::create_dir_symlink_or_junction(&linked_member, &nm.join("linked-lib")).unwrap();

        // Plant a spoofed `.lpm/hoisted-v2.json` inside `node_modules/consumer/`
        // that must never be trusted when no project-level flat index is provided.
        std::fs::create_dir_all(pkg_dir.join(".lpm")).unwrap();
        std::fs::write(
            pkg_dir.join(".lpm/hoisted-v2.json"),
            r#"{"schema_version":1,"generation_id":"spoof","entries":[]}"#,
        )
        .unwrap();
        let without_index = LifecycleTools::prepare(
            &pkg_dir,
            None,
            &project,
            &scratch,
            ToolScope::Dependencies,
            None,
            &Default::default(),
            None,
        )
        .unwrap();
        assert!(
            without_index.read_dirs.is_empty(),
            "missing explicit flat index must never walk ancestors for spoofed manifests"
        );

        let tool_sri = "sha512-node-gyp-sri";
        lpm_linker::v2::HoistedV2Manifest {
            schema_version: 1,
            generation_id: "g1".into(),
            entries: vec![
                lpm_linker::v2::HoistedV2Entry {
                    rel_path: "consumer".into(),
                    name: "consumer".into(),
                    version: "1.0.0".into(),
                    source_sri: "sha512-consumer".into(),
                    fingerprint: "fp1".into(),
                    kind: "cas".into(),
                    link_target: None,
                    detached: true,
                    patch_fingerprint: None,
                    instance_id: None,
                },
                lpm_linker::v2::HoistedV2Entry {
                    rel_path: "node-gyp".into(),
                    name: "node-gyp".into(),
                    version: "10.0.0".into(),
                    source_sri: tool_sri.into(),
                    fingerprint: "fp2".into(),
                    kind: "cas".into(),
                    link_target: None,
                    detached: true,
                    patch_fingerprint: None,
                    instance_id: None,
                },
                lpm_linker::v2::HoistedV2Entry {
                    rel_path: "shared-helper".into(),
                    name: "shared-helper".into(),
                    version: "1.0.0".into(),
                    source_sri: "sha512-helper".into(),
                    fingerprint: "fp3".into(),
                    kind: "cas".into(),
                    link_target: None,
                    detached: true,
                    patch_fingerprint: None,
                    instance_id: None,
                },
            ],
            bin_shims: Some(Vec::new()),
        }
        .write_atomic(&project)
        .unwrap();

        let flat_index = FlatHoistedToolIndex::for_project(&project).expect("flat index");

        // Linked folder outside `node_modules/` resolves its transitive dep from `nm_root`.
        let resolved = resolve_flat_dep_dir(
            &linked_member.canonicalize().unwrap(),
            &nm.canonicalize().unwrap(),
            "shared-helper",
        )
        .expect("linked folder must fall back to project node_modules root");
        assert_eq!(resolved, transitive_dir.canonicalize().unwrap());

        // `ToolScope::GreenTools` exposes matching `project_publishers` when
        // the script invokes that tool, and omits them when scripts don't need it.
        let registry_packages = RegistryPackages::new([(
            "node-gyp".to_string(),
            "10.0.0".to_string(),
            tool_sri.to_string(),
        )]);
        let need_gyp = HashMap::from([("install".into(), "node-gyp rebuild".into())]);
        let publishers = [tool_dir.clone()];
        let green_scratch = root.path().join("scratch-green");
        std::fs::create_dir_all(&green_scratch).unwrap();
        let green_tools = LifecycleTools::prepare(
            &pkg_dir,
            None,
            &project,
            &green_scratch,
            ToolScope::GreenTools {
                registry_packages: &registry_packages,
                project_publishers: &publishers,
                scripts: &need_gyp,
            },
            None,
            &Default::default(),
            Some(&flat_index),
        )
        .unwrap();
        let bin_names: Vec<&str> = green_tools.bins.iter().map(|b| b.name.as_str()).collect();
        assert!(
            bin_names.contains(&"node-gyp"),
            "flat GreenTools must expose matching project_publishers: {bin_names:?}"
        );
        assert!(
            green_tools
                .read_dirs
                .contains(&tool_dir.canonicalize().unwrap()),
            "flat GreenTools must grant read access to project publisher dir"
        );

        // A package's own direct green-tool dependency (`node-gyp`) must be
        // exposed under `ToolScope::GreenTools` even when its script invokes
        // `node install.js` rather than naming `node-gyp` on the command line.
        let direct_pkg = nm.join("direct-consumer");
        std::fs::create_dir_all(&direct_pkg).unwrap();
        std::fs::write(
            direct_pkg.join("package.json"),
            r#"{"name":"direct-consumer","version":"1.0.0","dependencies":{"node-gyp":"10.0.0"}}"#,
        )
        .unwrap();
        let node_install_script = HashMap::from([("install".into(), "node install.js".into())]);
        let direct_scratch = root.path().join("scratch-direct-green");
        std::fs::create_dir_all(&direct_scratch).unwrap();
        let direct_green = LifecycleTools::prepare(
            &direct_pkg,
            None,
            &project,
            &direct_scratch,
            ToolScope::GreenTools {
                registry_packages: &registry_packages,
                project_publishers: &[],
                scripts: &node_install_script,
            },
            None,
            &Default::default(),
            Some(&flat_index),
        )
        .unwrap();
        let direct_bins: Vec<&str> = direct_green.bins.iter().map(|b| b.name.as_str()).collect();
        assert!(
            direct_bins.contains(&"node-gyp"),
            "flat GreenTools must expose direct green-tool deps even for `node install.js`: {direct_bins:?}"
        );
    }

    #[test]
    fn optional_dependency_slot_consults_lockfile_before_package_json_for_package_extensions() {
        let dir = tempfile::tempdir().unwrap();
        // Package manifest itself does NOT list `ext-opt` in optionalDependencies
        // (it was added via packageExtensions and recorded in lpm.lock).
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"consumer","version":"1.0.0","dependencies":{"req-dep":"1.0.0"}}"#,
        )
        .unwrap();
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        lockfile.packages.push(lpm_lockfile::LockedPackage {
            name: "consumer".into(),
            version: "1.0.0".into(),
            optional_dependencies: vec!["ext-opt".into()],
            ..Default::default()
        });

        assert!(
            is_optional_dependency_slot(
                dir.path(),
                "consumer",
                "1.0.0",
                "ext-opt",
                Some(&lockfile)
            ),
            "optional dep recorded in lockfile (e.g. via packageExtensions) must be recognized"
        );
        assert!(
            !is_optional_dependency_slot(
                dir.path(),
                "consumer",
                "1.0.0",
                "req-dep",
                Some(&lockfile)
            ),
            "required dep missing from lockfile optional_dependencies must still fail closed"
        );
    }
}
