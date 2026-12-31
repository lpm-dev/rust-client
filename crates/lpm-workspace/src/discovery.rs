use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::error::WorkspaceError;
use crate::package_json::{LpmConfig, PackageJson, WorkspacesConfig, read_package_json};

/// A symlinked workspace member directory skipped during workspace discovery.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SkippedMemberSymlink {
    /// Path relative to the workspace root using forward slashes.
    pub path: String,
    /// Raw symlink target string.
    pub target: String,
}

#[derive(Debug, Clone)]
pub struct Workspace {
    /// Path to the workspace root (where the root package.json lives).
    pub root: PathBuf,
    /// Root package.json data.
    pub root_package: PackageJson,
    /// Discovered member packages.
    pub members: Vec<WorkspaceMember>,
    /// Symlinked directories matching workspace globs that were skipped.
    pub skipped_member_symlinks: Vec<SkippedMemberSymlink>,
}

/// A single workspace member package.
#[derive(Debug, Clone)]
pub struct WorkspaceMember {
    /// Path to the member's directory.
    pub path: PathBuf,
    /// Parsed package.json.
    pub package: PackageJson,
}

#[derive(Deserialize)]
struct WorkspacePackageName {
    name: Option<String>,
}

struct WorkspaceMemberScan {
    member_paths: Vec<PathBuf>,
    directory_paths: Vec<PathBuf>,
    absent_scan_roots: Vec<PathBuf>,
    dir_generations: HashMap<PathBuf, WorkspaceMetadataGeneration>,
    skipped_member_symlinks: Vec<SkippedMemberSymlink>,
}

/// Relative directories, discovered member paths, and absent glob scan roots
/// watched to detect workspace membership changes without re-scanning every manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceDiscoveryWatchTargets {
    pub existing_dirs: Vec<PathBuf>,
    pub absent_scan_roots: Vec<PathBuf>,
    pub member_paths: Vec<PathBuf>,
}

/// File or directory metadata stamp captured from an open handle during a single
/// workspace watch scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceWatchTimestamp {
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub ctime_sec: i64,
    pub ctime_nsec: u32,
}

/// A watched directory paired with the metadata stamp captured from its open
/// directory handle immediately before its entries were enumerated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceWatchedDir {
    pub rel_path: PathBuf,
    pub stamp: WorkspaceWatchTimestamp,
}

/// Single-pass workspace watch snapshot capturing the merged root manifest,
/// root config stamps, pre-enumeration directory stamps, absent scan roots, and
/// discovered member paths.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkspaceDiscoveryWatchSnapshot {
    pub root_package: PackageJson,
    pub root_package_json_stamp: WorkspaceWatchTimestamp,
    pub pnpm_workspace_yaml_stamp: Option<WorkspaceWatchTimestamp>,
    pub yarnrc_yml_stamp: Option<WorkspaceWatchTimestamp>,
    pub existing_dirs: Vec<WorkspaceWatchedDir>,
    pub absent_scan_roots: Vec<PathBuf>,
    pub member_paths: Vec<PathBuf>,
}

struct GenerationFileNode {
    name: std::ffi::OsString,
    relative_path: PathBuf,
    metadata: WorkspaceMetadataGeneration,
}

struct GenerationDirNode {
    name: std::ffi::OsString,
    relative_path: PathBuf,
    metadata: WorkspaceMetadataGeneration,
    files: Vec<GenerationFileNode>,
    children: Vec<GenerationDirNode>,
}

struct RootManifestGenerations {
    root_dir: WorkspaceMetadataGeneration,
    package_json: WorkspaceMetadataGeneration,
    pnpm_workspace: Option<WorkspaceMetadataGeneration>,
    yarnrc: Option<WorkspaceMetadataGeneration>,
}

#[derive(Clone, PartialEq, Eq)]
struct WorkspaceMetadataGeneration {
    len: u64,
    modified: cap_std::time::SystemTime,
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    #[cfg(unix)]
    modified_seconds: i64,
    #[cfg(unix)]
    modified_nanoseconds: i64,
    #[cfg(unix)]
    changed_seconds: i64,
    #[cfg(unix)]
    changed_nanoseconds: i64,
    #[cfg(windows)]
    creation_time: u64,
    #[cfg(windows)]
    attributes: u32,
}

impl WorkspaceMetadataGeneration {
    fn to_watch_timestamp(&self) -> Option<WorkspaceWatchTimestamp> {
        #[cfg(unix)]
        {
            Some(WorkspaceWatchTimestamp {
                size: self.len,
                mtime_sec: self.modified_seconds,
                mtime_nsec: u32::try_from(self.modified_nanoseconds).ok()?,
                ctime_sec: self.changed_seconds,
                ctime_nsec: u32::try_from(self.changed_nanoseconds).ok()?,
            })
        }
        #[cfg(not(unix))]
        {
            let dur = self
                .modified
                .duration_since(cap_std::time::SystemClock::UNIX_EPOCH)
                .ok()?;
            Some(WorkspaceWatchTimestamp {
                size: self.len,
                mtime_sec: i64::try_from(dur.as_secs()).ok()?,
                mtime_nsec: dur.subsec_nanos(),
                ctime_sec: 0,
                ctime_nsec: 0,
            })
        }
    }
}

/// An opaque filesystem generation captured for release-publish revalidation.
pub struct PublishWorkspaceGeneration {
    root_package: PackageJson,
    inclusions: Vec<WorkspaceGlob>,
    exclusions: Vec<WorkspaceGlob>,
    root: GenerationDirNode,
}

/// Cached workspace state used to construct one release-publish projection.
pub struct PublishProjectionContext<'a> {
    member_paths_by_name: &'a HashMap<String, PathBuf>,
    member_paths: &'a [PathBuf],
    generation: &'a PublishWorkspaceGeneration,
    validate_generation: bool,
}

impl<'a> PublishProjectionContext<'a> {
    pub fn new(
        member_paths_by_name: &'a HashMap<String, PathBuf>,
        member_paths: &'a [PathBuf],
        generation: &'a PublishWorkspaceGeneration,
        validate_generation: bool,
    ) -> Self {
        Self {
            member_paths_by_name,
            member_paths,
            generation,
            validate_generation,
        }
    }
}

pub struct OpenWorkspaceRoot {
    path: PathBuf,
    directory: cap_std::fs::Dir,
}

impl OpenWorkspaceRoot {
    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[inline]
    pub fn directory(&self) -> &cap_std::fs::Dir {
        &self.directory
    }

    pub fn into_parts(self) -> (PathBuf, cap_std::fs::Dir) {
        (self.path, self.directory)
    }
}

pub fn discover_workspace(start_dir: &Path) -> Result<Option<Workspace>, WorkspaceError> {
    let original_start = start_dir.to_path_buf();
    let mut current = start_dir.to_path_buf();

    loop {
        match read_workspace_root_unmerged(&current) {
            Ok((mut root_package, pnpm_workspace)) => {
                let globs = workspace_member_globs(&root_package, pnpm_workspace.as_ref());
                if !globs.is_empty() {
                    if let Some(config) = pnpm_workspace.as_ref() {
                        merge_pnpm_workspace_config(
                            &mut root_package,
                            config,
                            &current.join("pnpm-workspace.yaml"),
                        )?;
                    }
                    if let Some(yarnrc_catalogs) =
                        read_yarnrc_catalogs(&current.join(".yarnrc.yml"))?
                    {
                        merge_yarnrc_catalogs(&mut root_package, &yarnrc_catalogs);
                    }
                    let (members, skipped_member_symlinks) =
                        discover_members_with_skipped(&current, &globs)?;
                    warn_on_member_catalogs(&members);
                    let workspace = Workspace {
                        root: current.clone(),
                        root_package,
                        members,
                        skipped_member_symlinks,
                    };

                    let start_is_root = original_start == workspace.root;
                    let start_within_root = original_start.starts_with(&workspace.root);
                    let start_is_member = workspace
                        .members
                        .iter()
                        .any(|member| original_start.starts_with(&member.path));
                    let has_nested_non_member_package = start_within_root
                        && has_intermediate_non_member_package_json(
                            &original_start,
                            &workspace.root,
                            &workspace.members,
                        );

                    if start_is_root
                        || start_is_member
                        || (start_within_root && !has_nested_non_member_package)
                    {
                        return Ok(Some(workspace));
                    }
                }
            }
            Err(WorkspaceError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }

        // Walk up to parent
        if !current.pop() {
            break;
        }
    }

    Ok(None)
}

/// Lightweight workspace snapshot for transitive `envSchema` contract
/// composition. Unrelated sibling manifests that fail to read or parse are
/// captured in `unreadable_members` instead of aborting discovery.
#[derive(Debug, Clone)]
pub struct EnvContractWorkspace {
    pub workspace: Workspace,
    pub unreadable_members: std::collections::BTreeMap<PathBuf, String>,
    pub unreadable_member_names: std::collections::BTreeMap<String, Vec<PathBuf>>,
}

enum EnvContractMemberError {
    Fatal(WorkspaceError),
    Unreadable(WorkspaceError, Option<String>),
}

fn read_env_contract_member(
    root: &Path,
    open_root: Option<&cap_std::fs::Dir>,
    parent_cache: &mut OpenParentDirCache,
    canonical_root: &std::sync::OnceLock<PathBuf>,
    pkg_json_path: &Path,
    allow_symlink_in_root: bool,
) -> Result<Option<WorkspaceMember>, EnvContractMemberError> {
    let member_dir = pkg_json_path
        .parent()
        .expect("workspace manifest has a parent")
        .to_path_buf();
    let parse_with_fallback_name = |content: &str| {
        crate::package_json::parse_env_contract_package_json(content, pkg_json_path).map_err(
            |err| {
                EnvContractMemberError::Unreadable(
                    err,
                    crate::package_json::extract_lossy_package_name(content),
                )
            },
        )
    };
    if !allow_symlink_in_root
        && let Some(root_dir) = open_root
        && let Ok(relative_member_dir) = member_dir.strip_prefix(root)
    {
        match parent_cache.open_dir_strict_cached(root_dir, relative_member_dir) {
            Ok(directory) => {
                match read_text_from_open_dir_with_metadata(
                    &directory,
                    Path::new("package.json"),
                    pkg_json_path,
                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                    true,
                ) {
                    Ok(Some((content, _))) => {
                        let package = parse_with_fallback_name(&content)?;
                        return Ok(Some(WorkspaceMember {
                            path: member_dir,
                            package,
                        }));
                    }
                    Ok(None) => return Ok(None),
                    Err(WorkspaceError::Io(io_msg)) => {
                        match directory.symlink_metadata("package.json") {
                            Err(error) if is_missing_or_not_dir_error(&error) => {
                                return Ok(None);
                            }
                            Err(error) => {
                                return Err(EnvContractMemberError::Fatal(WorkspaceError::Io(
                                    format!(
                                        "failed to inspect {}: {error}",
                                        pkg_json_path.display()
                                    ),
                                )));
                            }
                            Ok(meta) if metadata_is_link_or_reparse(&meta) => {}
                            Ok(meta) if !meta.is_file() => return Ok(None),
                            Ok(_) => {
                                return Err(EnvContractMemberError::Unreadable(
                                    WorkspaceError::Io(io_msg),
                                    None,
                                ));
                            }
                        }
                    }
                    Err(error) => return Err(EnvContractMemberError::Unreadable(error, None)),
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error)
                if error.kind() == std::io::ErrorKind::NotADirectory
                    || relative_path_has_link_or_non_dir(root_dir, relative_member_dir) => {}
            Err(error) => match std::fs::symlink_metadata(pkg_json_path) {
                Ok(meta) if path_is_link_or_reparse(&meta) => {}
                Ok(meta) if meta.file_type().is_file() => {
                    return Err(EnvContractMemberError::Unreadable(
                        WorkspaceError::Io(format!(
                            "failed to open workspace directory {} safely: {error}",
                            relative_member_dir.display()
                        )),
                        None,
                    ));
                }
                Ok(_) => return Ok(None),
                Err(stat_err) if is_missing_or_not_dir_error(&stat_err) => return Ok(None),
                Err(stat_err) => {
                    return Err(EnvContractMemberError::Fatal(WorkspaceError::Io(format!(
                        "failed to inspect {}: {stat_err}",
                        pkg_json_path.display()
                    ))));
                }
            },
        }
        let root_canon = canonical_root
            .get_or_init(|| root.canonicalize().unwrap_or_else(|_| root.to_path_buf()));
        let canonical_match = match pkg_json_path.canonicalize() {
            Ok(canonical) => canonical,
            Err(error) if is_missing_or_not_dir_error(&error) => return Ok(None),
            Err(error) => {
                return Err(EnvContractMemberError::Fatal(WorkspaceError::Io(format!(
                    "failed to inspect {}: {error}",
                    pkg_json_path.display()
                ))));
            }
        };
        match std::fs::metadata(&canonical_match) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => return Ok(None),
            Err(error) if is_missing_or_not_dir_error(&error) => return Ok(None),
            Err(error) => {
                return Err(EnvContractMemberError::Fatal(WorkspaceError::Io(format!(
                    "failed to inspect {}: {error}",
                    pkg_json_path.display()
                ))));
            }
        }
        let Ok(canonical_rel) = canonical_match.strip_prefix(root_canon) else {
            return Ok(None);
        };
        let Some(canonical_file) = canonical_rel.file_name() else {
            return Ok(None);
        };
        let canonical_parent = canonical_rel.parent().unwrap_or(Path::new(""));
        let Some(directory) = open_relative_directory(root_dir, canonical_parent)
            .map_err(|e| EnvContractMemberError::Unreadable(e, None))?
        else {
            return Ok(None);
        };
        let Some((content, _)) = read_text_from_open_dir_with_metadata(
            &directory,
            Path::new(canonical_file),
            pkg_json_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            true,
        )
        .map_err(|e| EnvContractMemberError::Unreadable(e, None))?
        else {
            return Ok(None);
        };
        let package = parse_with_fallback_name(&content)?;
        return Ok(Some(WorkspaceMember {
            path: member_dir,
            package,
        }));
    }
    let content =
        lpm_common::read_text_file_capped(pkg_json_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .map_err(|error| {
                EnvContractMemberError::Unreadable(
                    match error {
                        lpm_common::BoundedReadError::NotFound { .. } => {
                            WorkspaceError::NotFound(pkg_json_path.display().to_string())
                        }
                        other => WorkspaceError::Io(format!(
                            "failed to read {}: {other}",
                            pkg_json_path.display()
                        )),
                    },
                    None,
                )
            })?;
    let package = parse_with_fallback_name(&content)?;
    Ok(Some(WorkspaceMember {
        path: member_dir,
        package,
    }))
}

/// Discover workspace membership for transitive `envSchema` composition.
///
/// Parses only dependency-edge fields (`name`, `version`, `dependencies`,
/// `optionalDependencies`, `peerDependencies`, `peerDependenciesMeta`) and
/// records unreadable/malformed unrelated siblings instead of failing the
/// caller immediately.
pub fn discover_workspace_for_env_contracts(
    start_dir: &Path,
) -> Result<Option<EnvContractWorkspace>, WorkspaceError> {
    let Some((location, root_package)) = locate_workspace(start_dir)? else {
        return Ok(None);
    };
    if location.undeclared_project.is_some() {
        return Ok(None);
    }
    let root = location.root;
    let (_, pnpm_workspace) = read_workspace_root_unmerged(&root)?;
    let globs = workspace_member_globs(&root_package, pnpm_workspace.as_ref());
    if globs.is_empty() {
        return Ok(None);
    }
    let (inclusions, exclusions) = compile_workspace_globs(&root, &globs)?;
    let mut matched_manifests =
        collect_member_manifest_paths_with_stat(&root, &inclusions, &exclusions, false)?;
    matched_manifests.sort_by(|left, right| left.0.cmp(&right.0));
    matched_manifests.dedup_by(|right, left| {
        if left.0 == right.0 {
            left.1 |= right.1;
            true
        } else {
            false
        }
    });

    let canonical_root = std::sync::OnceLock::<PathBuf>::new();
    let root_canon = || {
        canonical_root
            .get_or_init(|| root.canonicalize().unwrap_or_else(|_| root.to_path_buf()))
            .as_path()
    };
    let open_root = open_directory_nofollow(&root)
        .or_else(|_| open_directory_nofollow(root_canon()))
        .ok();

    type UnreadableEntry = (PathBuf, WorkspaceError, Option<String>);
    type ChunkOutcome = Result<(Vec<WorkspaceMember>, Vec<UnreadableEntry>), WorkspaceError>;
    let process_chunk = |chunk: &[(PathBuf, bool)]| -> ChunkOutcome {
        let mut chunk_members = Vec::with_capacity(chunk.len());
        let mut chunk_errors = Vec::new();
        let mut parent_cache = OpenParentDirCache::default();
        for (pkg_json_path, needs_canonical) in chunk {
            let member_dir = pkg_json_path
                .parent()
                .expect("workspace manifest has a parent")
                .to_path_buf();
            let must_canonicalize = *needs_canonical || open_root.is_none();
            if must_canonicalize {
                match std::fs::symlink_metadata(pkg_json_path) {
                    Ok(meta) if path_is_link_or_reparse(&meta) => {
                        match std::fs::metadata(pkg_json_path) {
                            Ok(target) if target.is_file() => {}
                            Ok(_) => continue,
                            Err(error) if is_missing_or_not_dir_error(&error) => continue,
                            Err(error) => {
                                return Err(WorkspaceError::Io(format!(
                                    "failed to inspect {}: {error}",
                                    pkg_json_path.display()
                                )));
                            }
                        }
                    }
                    Ok(meta) if meta.file_type().is_file() => {}
                    Ok(_) => continue,
                    Err(error) if is_missing_or_not_dir_error(&error) => continue,
                    Err(error) => {
                        return Err(WorkspaceError::Io(format!(
                            "failed to inspect {}: {error}",
                            pkg_json_path.display()
                        )));
                    }
                }
                let canonical_match = pkg_json_path
                    .canonicalize()
                    .unwrap_or_else(|_| pkg_json_path.clone());
                if !canonical_match.starts_with(root_canon()) {
                    continue;
                }
            }
            match read_env_contract_member(
                &root,
                open_root.as_ref(),
                &mut parent_cache,
                &canonical_root,
                pkg_json_path,
                must_canonicalize,
            ) {
                Ok(Some(member)) => chunk_members.push(member),
                Ok(None) => {}
                Err(EnvContractMemberError::Fatal(error)) => return Err(error),
                Err(EnvContractMemberError::Unreadable(error, recovered_name)) => {
                    chunk_errors.push((member_dir, error, recovered_name));
                }
            }
        }
        Ok((chunk_members, chunk_errors))
    };

    let worker_count = if matched_manifests.len() >= 32 {
        std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(8)
    } else {
        1
    };

    let mut members = Vec::with_capacity(matched_manifests.len());
    let mut unreadable_members = std::collections::BTreeMap::new();
    let mut unreadable_member_names: std::collections::BTreeMap<String, Vec<PathBuf>> =
        std::collections::BTreeMap::new();

    let chunk_outputs: Vec<ChunkOutcome> = if worker_count > 1 {
        let chunk_size = matched_manifests.len().div_ceil(worker_count);
        let mut collected = Vec::with_capacity(worker_count);
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(worker_count);
            for chunk in matched_manifests.chunks(chunk_size) {
                handles.push(scope.spawn(move || process_chunk(chunk)));
            }
            for handle in handles {
                collected.push(handle.join().expect("env contract member reader panicked"));
            }
        });
        collected
    } else {
        vec![process_chunk(&matched_manifests)]
    };

    for chunk_output in chunk_outputs {
        let (chunk_members, chunk_errors) = chunk_output?;
        members.extend(chunk_members);
        for (member_dir, error, recovered_name) in chunk_errors {
            if is_same_directory(&member_dir, start_dir) {
                return Err(error);
            }
            if let Some(name) = recovered_name {
                unreadable_member_names
                    .entry(name)
                    .or_default()
                    .push(member_dir.clone());
            }
            unreadable_members.insert(member_dir, error.to_string());
        }
    }

    Ok(Some(EnvContractWorkspace {
        workspace: Workspace {
            root,
            root_package,
            members,
            skipped_member_symlinks: Vec::new(),
        },
        unreadable_members,
        unreadable_member_names,
    }))
}

/// Discover one already-selected workspace without reopening its root by name.
pub fn discover_workspace_from_open_root(
    root_path: &Path,
    root_dir: &cap_std::fs::Dir,
    start_dir: &Path,
) -> Result<Option<Workspace>, WorkspaceError> {
    discover_workspace_with_member_reader(
        root_path,
        root_dir,
        start_dir,
        read_package_json_from_open_dir,
        false,
    )
}

/// Discover release names, versions, dependency edges and publication configuration without retaining unrelated member fields.
pub fn discover_release_workspace_from_open_root(
    root_path: &Path,
    root_dir: &cap_std::fs::Dir,
    start_dir: &Path,
) -> Result<Option<Workspace>, WorkspaceError> {
    discover_workspace_with_member_reader(
        root_path,
        root_dir,
        start_dir,
        read_release_member_from_open_dir,
        true,
    )
}

/// Discover a release workspace and capture its [`PublishWorkspaceGeneration`]
/// in a single scan without re-reading every member manifest a second time.
pub fn discover_release_workspace_with_generation_from_open_root(
    root_path: &Path,
    root_dir: &cap_std::fs::Dir,
    start_dir: &Path,
) -> Result<Option<(Workspace, PublishWorkspaceGeneration)>, WorkspaceError> {
    let Some(discovered) = discover_workspace_inner(
        root_path,
        root_dir,
        start_dir,
        |dir, rel, display| {
            read_release_member_from_open_dir_with_generation(dir, rel, display)
                .map(|(pkg, generation)| (pkg, Some(generation)))
        },
        true,
        true,
    )?
    else {
        return Ok(None);
    };
    let root_generations = discovered.root_generations.ok_or_else(|| {
        WorkspaceError::Io("missing captured root workspace generations".to_string())
    })?;
    let root = build_generation_tree_from_captured(
        root_generations,
        discovered.member_scan.directory_paths,
        discovered.member_scan.dir_generations,
        discovered.member_scan.member_paths,
        discovered.member_file_generations,
    )?;
    let root_package = discovered.workspace.root_package.clone();
    Ok(Some((
        discovered.workspace,
        PublishWorkspaceGeneration {
            root_package,
            inclusions: discovered.inclusions,
            exclusions: discovered.exclusions,
            root,
        },
    )))
}

struct DiscoveredWorkspaceInner {
    workspace: Workspace,
    inclusions: Vec<WorkspaceGlob>,
    exclusions: Vec<WorkspaceGlob>,
    root_generations: Option<RootManifestGenerations>,
    member_scan: WorkspaceMemberScan,
    member_file_generations: HashMap<PathBuf, WorkspaceMetadataGeneration>,
}

fn discover_workspace_inner<F>(
    root_path: &Path,
    root_dir: &cap_std::fs::Dir,
    start_dir: &Path,
    read_member: F,
    require_unique_names: bool,
    capture_generations: bool,
) -> Result<Option<DiscoveredWorkspaceInner>, WorkspaceError>
where
    F: Fn(
        &cap_std::fs::Dir,
        &Path,
        &Path,
    ) -> Result<(PackageJson, Option<WorkspaceMetadataGeneration>), WorkspaceError>,
{
    let (root_package, pnpm_workspace, root_generations) =
        read_workspace_root_from_open_dir_with_generation(
            root_path,
            root_dir,
            capture_generations,
        )?;
    let globs = workspace_member_globs(&root_package, pnpm_workspace.as_ref());
    if globs.is_empty() {
        return Ok(None);
    }
    let (inclusions, exclusions) = compile_workspace_globs(root_path, &globs)?;
    let member_scan = discover_member_paths_from_open_root_with_options(
        root_path,
        root_dir,
        &inclusions,
        &exclusions,
        capture_generations,
    )?;
    let mut members = Vec::with_capacity(member_scan.member_paths.len());
    let mut member_file_generations = if capture_generations {
        HashMap::with_capacity(member_scan.member_paths.len())
    } else {
        HashMap::new()
    };
    let mut parent_cache = OpenParentDirCache::default();
    for relative in &member_scan.member_paths {
        let directory = parent_cache
            .open_dir_cached(root_dir, relative)?
            .ok_or_else(|| {
                WorkspaceError::NotFound(root_path.join(relative).display().to_string())
            })?;
        let display_path = root_path.join(relative).join("package.json");
        let (package, manifest_gen) =
            read_member(&directory, Path::new("package.json"), &display_path)?;
        if capture_generations {
            let manifest_gen = manifest_gen.ok_or_else(|| {
                WorkspaceError::Io(format!(
                    "missing captured manifest generation for {}",
                    relative.display()
                ))
            })?;
            member_file_generations.insert(relative.clone(), manifest_gen);
        }
        members.push(WorkspaceMember {
            path: root_path.join(relative),
            package,
        });
    }
    if require_unique_names {
        validate_unique_package_names(root_path, &root_package, &members)?;
    }
    warn_on_member_catalogs(&members);
    let workspace = Workspace {
        root: root_path.to_path_buf(),
        root_package,
        members,
        skipped_member_symlinks: member_scan.skipped_member_symlinks.clone(),
    };
    let start_is_root = start_dir == root_path;
    let start_is_member = workspace
        .members
        .iter()
        .any(|member| start_dir.starts_with(&member.path));
    if !start_is_root && !start_is_member {
        return Ok(None);
    }
    Ok(Some(DiscoveredWorkspaceInner {
        workspace,
        inclusions,
        exclusions,
        root_generations,
        member_scan,
        member_file_generations,
    }))
}

fn discover_workspace_with_member_reader(
    root_path: &Path,
    root_dir: &cap_std::fs::Dir,
    start_dir: &Path,
    read_member: fn(&cap_std::fs::Dir, &Path, &Path) -> Result<PackageJson, WorkspaceError>,
    require_unique_names: bool,
) -> Result<Option<Workspace>, WorkspaceError> {
    Ok(discover_workspace_inner(
        root_path,
        root_dir,
        start_dir,
        |dir, rel, display| read_member(dir, rel, display).map(|pkg| (pkg, None)),
        require_unique_names,
        false,
    )?
    .map(|discovered| discovered.workspace))
}

/// List workspace manifests without reading or retaining member package contents.
/// Includes the root manifest for transaction recovery.
pub fn workspace_manifest_paths_from_open_root(
    root_path: &Path,
    root_dir: &cap_std::fs::Dir,
) -> Result<Vec<PathBuf>, WorkspaceError> {
    let (root_package, pnpm_workspace) = read_workspace_root_from_open_dir(root_path, root_dir)?;
    let globs = workspace_member_globs(&root_package, pnpm_workspace.as_ref());
    let (inclusions, exclusions) = compile_workspace_globs(root_path, &globs)?;
    let scan = discover_member_paths_from_open_root(root_path, root_dir, &inclusions, &exclusions)?;
    let mut manifests = Vec::with_capacity(scan.member_paths.len() + 1);
    manifests.push(root_path.join("package.json"));
    for relative in scan.member_paths {
        let mut manifest = root_path.join(relative);
        manifest.push("package.json");
        manifests.push(manifest);
    }
    manifests.sort();
    manifests.dedup();
    Ok(manifests)
}

/// Perform a single-pass workspace discovery scan that captures the merged root
/// manifest, root config stamps, and each traversed directory's stamp from its
/// open directory handle immediately before enumerating its entries.
pub fn workspace_discovery_watch_snapshot(
    root_path: &Path,
) -> Result<WorkspaceDiscoveryWatchSnapshot, WorkspaceError> {
    let canonical_root =
        std::fs::canonicalize(root_path).map_err(|error| WorkspaceError::Io(error.to_string()))?;
    let root_dir = open_directory_nofollow(&canonical_root)
        .map_err(|error| WorkspaceError::Io(error.to_string()))?;
    let (root_package, pnpm_workspace, root_generations) =
        read_workspace_root_from_open_dir_with_generation(&canonical_root, &root_dir, true)?;
    let root_generations = root_generations
        .ok_or_else(|| WorkspaceError::Io("missing root workspace generations".into()))?;
    let root_package_json_stamp = root_generations
        .package_json
        .to_watch_timestamp()
        .ok_or_else(|| WorkspaceError::Io("invalid root package.json timestamp".into()))?;
    let pnpm_workspace_yaml_stamp = root_generations
        .pnpm_workspace
        .map(|generation| {
            generation
                .to_watch_timestamp()
                .ok_or_else(|| WorkspaceError::Io("invalid pnpm-workspace.yaml timestamp".into()))
        })
        .transpose()?;
    let yarnrc_yml_stamp = root_generations
        .yarnrc
        .map(|generation| {
            generation
                .to_watch_timestamp()
                .ok_or_else(|| WorkspaceError::Io("invalid .yarnrc.yml timestamp".into()))
        })
        .transpose()?;
    let globs = workspace_member_globs(&root_package, pnpm_workspace.as_ref());
    let (inclusions, exclusions) = compile_workspace_globs(&canonical_root, &globs)?;
    let scan = discover_member_paths_from_open_root_with_options(
        &canonical_root,
        &root_dir,
        &inclusions,
        &exclusions,
        true,
    )?;
    let mut existing_dir_paths = scan.directory_paths;
    existing_dir_paths.sort_unstable();
    existing_dir_paths.dedup();
    let mut existing_dirs = Vec::with_capacity(existing_dir_paths.len());
    for rel_path in existing_dir_paths {
        let stamp = scan
            .dir_generations
            .get(&rel_path)
            .and_then(WorkspaceMetadataGeneration::to_watch_timestamp)
            .ok_or_else(|| {
                WorkspaceError::Io(format!(
                    "missing captured directory timestamp for {}",
                    rel_path.display()
                ))
            })?;
        existing_dirs.push(WorkspaceWatchedDir { rel_path, stamp });
    }
    let mut absent_scan_roots = scan.absent_scan_roots;
    absent_scan_roots.sort_unstable();
    absent_scan_roots.dedup();
    let mut member_paths = scan.member_paths;
    member_paths.sort_unstable();
    member_paths.dedup();
    Ok(WorkspaceDiscoveryWatchSnapshot {
        root_package,
        root_package_json_stamp,
        pnpm_workspace_yaml_stamp,
        yarnrc_yml_stamp,
        existing_dirs,
        absent_scan_roots,
        member_paths,
    })
}

/// Return every relative directory traversed when discovering workspace members
/// under `root_path` plus every declared glob scan root that does not currently
/// exist. A metadata change to any existing directory or the creation of any
/// absent scan root invalidates cached member discovery.
pub fn workspace_discovery_watch_targets(
    root_path: &Path,
) -> Result<WorkspaceDiscoveryWatchTargets, WorkspaceError> {
    let canonical_root =
        std::fs::canonicalize(root_path).map_err(|error| WorkspaceError::Io(error.to_string()))?;
    let root_dir = open_directory_nofollow(&canonical_root)
        .map_err(|error| WorkspaceError::Io(error.to_string()))?;
    let (root_package, pnpm_workspace) =
        read_workspace_root_from_open_dir(&canonical_root, &root_dir)?;
    let globs = workspace_member_globs(&root_package, pnpm_workspace.as_ref());
    let (inclusions, exclusions) = compile_workspace_globs(&canonical_root, &globs)?;
    let scan =
        discover_member_paths_from_open_root(&canonical_root, &root_dir, &inclusions, &exclusions)?;
    let mut existing_dirs = scan.directory_paths;
    existing_dirs.sort_unstable();
    existing_dirs.dedup();
    let mut absent_scan_roots = scan.absent_scan_roots;
    absent_scan_roots.sort_unstable();
    absent_scan_roots.dedup();
    let mut member_paths = scan.member_paths;
    member_paths.sort_unstable();
    member_paths.dedup();
    Ok(WorkspaceDiscoveryWatchTargets {
        existing_dirs,
        absent_scan_roots,
        member_paths,
    })
}

/// Return every relative directory traversed when discovering workspace members
/// under `root_path` (including `""` for the workspace root itself). A change to
/// any returned directory's metadata invalidates cached member discovery.
pub fn workspace_discovery_watch_dirs(root_path: &Path) -> Result<Vec<PathBuf>, WorkspaceError> {
    Ok(workspace_discovery_watch_targets(root_path)?.existing_dirs)
}

pub fn read_publish_projection_from_open_root(
    root_path: &Path,
    root_dir: &cap_std::fs::Dir,
    project_path: &Path,
    project_package_json: &str,
    context: &PublishProjectionContext<'_>,
) -> Result<Workspace, WorkspaceError> {
    let refreshed_root;
    let refreshed_globs;
    let (root_package, inclusions, exclusions) =
        if !context.validate_generation || context.generation.is_current(root_dir)? {
            (
                &context.generation.root_package,
                context.generation.inclusions.as_slice(),
                context.generation.exclusions.as_slice(),
            )
        } else {
            let (root_package, pnpm_workspace) =
                read_workspace_root_from_open_dir(root_path, root_dir)?;
            let globs = workspace_member_globs(&root_package, pnpm_workspace.as_ref());
            refreshed_root = root_package;
            refreshed_globs = compile_workspace_globs(root_path, &globs)?;
            let current_member_scan = discover_member_paths_from_open_root(
                root_path,
                root_dir,
                &refreshed_globs.0,
                &refreshed_globs.1,
            )?;
            let _ = validate_publish_workspace_names_from_open_root(
                root_path,
                root_dir,
                &refreshed_root,
                &current_member_scan.member_paths,
                Some((project_path, project_package_json)),
                context.member_paths_by_name,
                context.member_paths,
            )?;
            (
                &refreshed_root,
                refreshed_globs.0.as_slice(),
                refreshed_globs.1.as_slice(),
            )
        };
    if inclusions.is_empty()
        || !compiled_workspace_globs_include_project(
            project_path,
            root_path,
            inclusions,
            exclusions,
        )?
    {
        return Err(WorkspaceError::Parse(format!(
            "workspace member {} is no longer selected by {}",
            project_path.display(),
            root_path.display()
        )));
    }
    let project_package =
        serde_json::from_str::<PackageJson>(lpm_common::strip_utf8_bom_str(project_package_json))
            .map_err(|error| {
            WorkspaceError::Parse(format!(
                "failed to parse {}: {error}",
                project_path.join("package.json").display()
            ))
        })?;
    let dependency_sections = [
        &project_package.dependencies,
        &project_package.dev_dependencies,
        &project_package.peer_dependencies,
        &project_package.optional_dependencies,
    ];
    let mut referenced_paths: Vec<PathBuf> = Vec::new();
    for dependencies in dependency_sections {
        for (name, spec) in dependencies {
            if let Some(target_path) = context.member_paths_by_name.get(name) {
                referenced_paths.push(target_path.clone());
            }
            if let Some((target_name, _)) = crate::protocols::parse_workspace_protocol(name, spec)
                && let Some(target_path) = context.member_paths_by_name.get(target_name)
            {
                referenced_paths.push(target_path.clone());
            }
            if let Some(rel) = crate::protocols::workspace_relative_path(spec) {
                let mut candidate = project_path.to_path_buf();
                let mut valid = true;
                for component in Path::new(rel).components() {
                    match component {
                        std::path::Component::CurDir => {}
                        std::path::Component::ParentDir => {
                            if !candidate.pop() {
                                valid = false;
                                break;
                            }
                        }
                        std::path::Component::Normal(seg) => candidate.push(seg),
                        std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                            valid = false;
                            break;
                        }
                    }
                }
                if valid
                    && let Some(matched) = context
                        .member_paths
                        .iter()
                        .find(|member_path| **member_path == candidate)
                {
                    referenced_paths.push(matched.clone());
                }
            }
        }
    }
    let mut seen_paths = HashSet::with_capacity(context.member_paths_by_name.len().min(8));
    seen_paths.insert(project_path.to_path_buf());
    let mut members = Vec::with_capacity(1 + referenced_paths.len());
    for member_path in referenced_paths {
        if !seen_paths.insert(member_path.clone()) {
            continue;
        }
        if !compiled_workspace_globs_include_project(
            &member_path,
            root_path,
            inclusions,
            exclusions,
        )? {
            return Err(WorkspaceError::Parse(format!(
                "workspace dependency {} is no longer selected by {}",
                member_path.display(),
                root_path.display()
            )));
        }
        let relative = member_path.strip_prefix(root_path).map_err(|_| {
            WorkspaceError::Parse(format!(
                "workspace dependency {} is outside {}",
                member_path.display(),
                root_path.display()
            ))
        })?;
        let directory = open_relative_directory(root_dir, relative)?.ok_or_else(|| {
            WorkspaceError::NotFound(member_path.join("package.json").display().to_string())
        })?;
        let package = read_package_json_from_open_dir(
            &directory,
            Path::new("package.json"),
            &member_path.join("package.json"),
        )?;
        members.push(WorkspaceMember {
            path: member_path,
            package,
        });
    }
    members.push(WorkspaceMember {
        path: project_path.to_path_buf(),
        package: project_package,
    });

    Ok(Workspace {
        root: root_path.to_path_buf(),
        root_package: root_package.clone(),
        members,
        skipped_member_symlinks: Vec::new(),
    })
}

/// Capture the workspace member and configuration generation used by release publishing.
pub fn capture_publish_workspace_generation_from_open_root(
    root_path: &Path,
    root_dir: &cap_std::fs::Dir,
    expected_paths_by_name: &HashMap<String, PathBuf>,
    expected_member_paths: &[PathBuf],
) -> Result<PublishWorkspaceGeneration, WorkspaceError> {
    let (root_package, pnpm_workspace, root_generations) =
        read_workspace_root_from_open_dir_with_generation(root_path, root_dir, true)?;
    let root_generations = root_generations.ok_or_else(|| {
        WorkspaceError::Io("missing captured root workspace generations".to_string())
    })?;
    let globs = workspace_member_globs(&root_package, pnpm_workspace.as_ref());
    let (inclusions, exclusions) = compile_workspace_globs(root_path, &globs)?;
    let member_scan = discover_member_paths_from_open_root_with_options(
        root_path,
        root_dir,
        &inclusions,
        &exclusions,
        true,
    )?;
    let member_file_generations = validate_publish_workspace_names_from_open_root(
        root_path,
        root_dir,
        &root_package,
        &member_scan.member_paths,
        None,
        expected_paths_by_name,
        expected_member_paths,
    )?;

    let root = build_generation_tree_from_captured(
        root_generations,
        member_scan.directory_paths,
        member_scan.dir_generations,
        member_scan.member_paths,
        member_file_generations,
    )?;
    Ok(PublishWorkspaceGeneration {
        root_package,
        inclusions,
        exclusions,
        root,
    })
}

impl PublishWorkspaceGeneration {
    /// Refresh after a manifest edit only after checking the complete member set and names.
    pub fn refresh_if_changed_from_open_root(
        &mut self,
        root_path: &Path,
        root_dir: &cap_std::fs::Dir,
        expected_paths_by_name: &HashMap<String, PathBuf>,
        expected_member_paths: &[PathBuf],
    ) -> Result<(), WorkspaceError> {
        if !self.is_current(root_dir)? {
            *self = capture_publish_workspace_generation_from_open_root(
                root_path,
                root_dir,
                expected_paths_by_name,
                expected_member_paths,
            )?;
        }
        Ok(())
    }

    fn is_current(&self, root_dir: &cap_std::fs::Dir) -> Result<bool, WorkspaceError> {
        check_generation_root(root_dir, &self.root)
    }
}

const MAX_CACHED_PARENT_DIRS: usize = 8;

#[derive(Default)]
struct OpenParentDirCache {
    entries: Vec<(PathBuf, cap_std::fs::Dir)>,
}

impl OpenParentDirCache {
    fn open_dir_cached(
        &mut self,
        root_dir: &cap_std::fs::Dir,
        relative: &Path,
    ) -> Result<Option<cap_std::fs::Dir>, WorkspaceError> {
        use cap_fs_ext::DirExt as _;

        if relative.as_os_str().is_empty() {
            return root_dir.try_clone().map(Some).map_err(|error| {
                WorkspaceError::Io(format!("failed to clone workspace root handle: {error}"))
            });
        }
        let parent_path = relative.parent().unwrap_or_else(|| Path::new(""));
        let Some(leaf) = relative.file_name() else {
            return open_relative_directory(root_dir, relative);
        };
        if parent_path.as_os_str().is_empty() {
            return match root_dir.open_dir_nofollow(leaf) {
                Ok(child) => Ok(Some(child)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(WorkspaceError::Io(format!(
                    "failed to open workspace directory {} safely: {error}",
                    relative.display()
                ))),
            };
        }
        let pos = self
            .entries
            .iter()
            .position(|(cached, _)| cached == parent_path);
        let parent_idx = if let Some(idx) = pos {
            self.entries[idx..].rotate_left(1);
            self.entries.len() - 1
        } else {
            let Some(parent_dir) = open_relative_directory(root_dir, parent_path)? else {
                return Ok(None);
            };
            if self.entries.len() >= MAX_CACHED_PARENT_DIRS {
                self.entries.remove(0);
            }
            self.entries.push((parent_path.to_path_buf(), parent_dir));
            self.entries.len() - 1
        };
        let (_, parent_dir) = &self.entries[parent_idx];
        match parent_dir.open_dir_nofollow(leaf) {
            Ok(child) => Ok(Some(child)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(WorkspaceError::Io(format!(
                "failed to open workspace directory {} safely: {error}",
                relative.display()
            ))),
        }
    }

    fn open_dir_strict_cached(
        &mut self,
        root_dir: &cap_std::fs::Dir,
        relative: &Path,
    ) -> Result<cap_std::fs::Dir, std::io::Error> {
        use cap_fs_ext::DirExt as _;

        if relative.as_os_str().is_empty() {
            return root_dir.try_clone();
        }
        let parent_path = relative.parent().unwrap_or_else(|| Path::new(""));
        let Some(leaf) = relative.file_name() else {
            return open_relative_directory_strict(root_dir, relative);
        };
        if parent_path.as_os_str().is_empty() {
            return root_dir.open_dir_nofollow(leaf);
        }
        let pos = self
            .entries
            .iter()
            .position(|(cached, _)| cached == parent_path);
        let parent_idx = if let Some(idx) = pos {
            self.entries[idx..].rotate_left(1);
            self.entries.len() - 1
        } else {
            let parent_dir = open_relative_directory_strict(root_dir, parent_path)?;
            if self.entries.len() >= MAX_CACHED_PARENT_DIRS {
                self.entries.remove(0);
            }
            self.entries.push((parent_path.to_path_buf(), parent_dir));
            self.entries.len() - 1
        };
        let (_, parent_dir) = &self.entries[parent_idx];
        parent_dir.open_dir_nofollow(leaf)
    }
}

struct GenerationDirPlan {
    name: std::ffi::OsString,
    relative_path: PathBuf,
    files: Vec<(std::ffi::OsString, WorkspaceMetadataGeneration)>,
    children: Vec<GenerationDirPlan>,
    child_indices: HashMap<std::ffi::OsString, usize>,
}

impl GenerationDirPlan {
    fn new(name: std::ffi::OsString, relative_path: PathBuf) -> Self {
        Self {
            name,
            relative_path,
            files: Vec::new(),
            children: Vec::new(),
            child_indices: HashMap::new(),
        }
    }

    fn get_or_insert_dir(&mut self, relative_dir: &Path) -> &mut Self {
        let mut current = self;
        for component in relative_dir.components() {
            let std::path::Component::Normal(segment) = component else {
                continue;
            };
            let next_idx = if let Some(&idx) = current.child_indices.get(segment) {
                idx
            } else {
                let idx = current.children.len();
                let child_path = current.relative_path.join(segment);
                current
                    .children
                    .push(GenerationDirPlan::new(segment.to_os_string(), child_path));
                current.child_indices.insert(segment.to_os_string(), idx);
                idx
            };
            current = &mut current.children[next_idx];
        }
        current
    }

    fn add_file(&mut self, file_name: &std::ffi::OsStr, metadata: WorkspaceMetadataGeneration) {
        if !self
            .files
            .iter()
            .any(|(existing, _)| existing.as_os_str() == file_name)
        {
            self.files.push((file_name.to_os_string(), metadata));
        }
    }
}

fn capture_open_dir_generation(
    dir: &cap_std::fs::Dir,
    relative_path: &Path,
) -> Result<WorkspaceMetadataGeneration, WorkspaceError> {
    let meta = dir.dir_metadata().map_err(|error| {
        WorkspaceError::Io(format!(
            "failed to inspect workspace generation path {}: {error}",
            relative_path.display()
        ))
    })?;
    if !meta.is_dir() || metadata_is_link_or_reparse(&meta) {
        return Err(WorkspaceError::Io(format!(
            "workspace generation path {} changed type",
            relative_path.display()
        )));
    }
    workspace_metadata_generation(&meta, relative_path)
}

fn build_generation_tree_from_captured(
    root_generations: RootManifestGenerations,
    directory_paths: Vec<PathBuf>,
    mut dir_generations: HashMap<PathBuf, WorkspaceMetadataGeneration>,
    member_paths: Vec<PathBuf>,
    mut member_file_generations: HashMap<PathBuf, WorkspaceMetadataGeneration>,
) -> Result<GenerationDirNode, WorkspaceError> {
    let mut plan = GenerationDirPlan::new(std::ffi::OsString::new(), PathBuf::new());
    dir_generations.insert(PathBuf::new(), root_generations.root_dir);
    for dir_path in directory_paths {
        plan.get_or_insert_dir(&dir_path);
    }
    for dir_path in dir_generations.keys() {
        if !dir_path.as_os_str().is_empty() {
            plan.get_or_insert_dir(dir_path);
        }
    }
    plan.add_file(
        std::ffi::OsStr::new("package.json"),
        root_generations.package_json,
    );
    if let Some(pnpm_gen) = root_generations.pnpm_workspace {
        plan.add_file(std::ffi::OsStr::new("pnpm-workspace.yaml"), pnpm_gen);
    }
    if let Some(yarnrc_gen) = root_generations.yarnrc {
        plan.add_file(std::ffi::OsStr::new(".yarnrc.yml"), yarnrc_gen);
    }
    for member_path in member_paths {
        let manifest_gen = member_file_generations
            .remove(&member_path)
            .ok_or_else(|| {
                WorkspaceError::Io(format!(
                    "missing captured manifest generation for {}",
                    member_path.display()
                ))
            })?;
        plan.get_or_insert_dir(&member_path)
            .add_file(std::ffi::OsStr::new("package.json"), manifest_gen);
    }
    finalize_generation_dir_node(plan, &mut dir_generations)
}

fn finalize_generation_dir_node(
    plan: GenerationDirPlan,
    dir_generations: &mut HashMap<PathBuf, WorkspaceMetadataGeneration>,
) -> Result<GenerationDirNode, WorkspaceError> {
    let metadata = dir_generations.remove(&plan.relative_path).ok_or_else(|| {
        WorkspaceError::Io(format!(
            "missing captured directory generation for {}",
            plan.relative_path.display()
        ))
    })?;
    let files = plan
        .files
        .into_iter()
        .map(|(name, file_meta)| {
            let relative_path = plan.relative_path.join(&name);
            GenerationFileNode {
                name,
                relative_path,
                metadata: file_meta,
            }
        })
        .collect();
    let mut children = Vec::with_capacity(plan.children.len());
    for child_plan in plan.children {
        children.push(finalize_generation_dir_node(child_plan, dir_generations)?);
    }
    Ok(GenerationDirNode {
        name: plan.name,
        relative_path: plan.relative_path,
        metadata,
        files,
        children,
    })
}

fn is_directory_type_or_link_error(error: &std::io::Error) -> bool {
    if matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    ) {
        return true;
    }
    // Windows ERROR_STOPPED_ON_SYMLINK (681), ERROR_TOO_MANY_LINKS (1142),
    // and ERROR_DIRECTORY (267).
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(681 | 1142 | 267)) {
        return true;
    }
    false
}

fn check_generation_leaf_dir(
    parent_dir: &cap_std::fs::Dir,
    child: &GenerationDirNode,
) -> Result<bool, WorkspaceError> {
    let meta = match parent_dir.symlink_metadata(&child.name) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(WorkspaceError::Io(format!(
                "failed to inspect workspace generation path {}: {error}",
                child.relative_path.display()
            )));
        }
    };
    if !meta.is_dir()
        || metadata_is_link_or_reparse(&meta)
        || workspace_metadata_generation(&meta, &child.relative_path)? != child.metadata
    {
        return Ok(false);
    }
    Ok(true)
}

fn open_generation_child_dir(
    parent_dir: &cap_std::fs::Dir,
    child: &GenerationDirNode,
) -> Result<Option<cap_std::fs::Dir>, WorkspaceError> {
    use cap_fs_ext::DirExt as _;

    match parent_dir.open_dir_nofollow(&child.name) {
        Ok(child_dir) => Ok(Some(child_dir)),
        Err(error) if is_directory_type_or_link_error(&error) => Ok(None),
        Err(error) => match parent_dir.symlink_metadata(&child.name) {
            Ok(meta) if !meta.is_dir() || metadata_is_link_or_reparse(&meta) => Ok(None),
            Err(meta_err) if meta_err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            _ => Err(WorkspaceError::Io(format!(
                "failed to inspect workspace generation path {}: {error}",
                child.relative_path.display()
            ))),
        },
    }
}

fn check_generation_dir_and_files(
    dir: &cap_std::fs::Dir,
    node: &GenerationDirNode,
) -> Result<bool, WorkspaceError> {
    let meta = dir.dir_metadata().map_err(|error| {
        WorkspaceError::Io(format!(
            "failed to inspect workspace generation path {}: {error}",
            node.relative_path.display()
        ))
    })?;
    if !meta.is_dir()
        || metadata_is_link_or_reparse(&meta)
        || workspace_metadata_generation(&meta, &node.relative_path)? != node.metadata
    {
        return Ok(false);
    }

    for file in &node.files {
        let meta = match dir.symlink_metadata(&file.name) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => {
                return Err(WorkspaceError::Io(format!(
                    "failed to inspect workspace generation path {}: {error}",
                    file.relative_path.display()
                )));
            }
        };
        if !meta.is_file()
            || metadata_is_link_or_reparse(&meta)
            || workspace_metadata_generation(&meta, &file.relative_path)? != file.metadata
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn check_generation_child(
    parent_dir: &cap_std::fs::Dir,
    child: &GenerationDirNode,
) -> Result<bool, WorkspaceError> {
    if child.files.is_empty() && child.children.is_empty() {
        return check_generation_leaf_dir(parent_dir, child);
    }
    let Some(child_dir) = open_generation_child_dir(parent_dir, child)? else {
        return Ok(false);
    };
    check_generation_owned_dir(child_dir, child)
}

fn check_generation_root(
    root_dir: &cap_std::fs::Dir,
    node: &GenerationDirNode,
) -> Result<bool, WorkspaceError> {
    if !check_generation_dir_and_files(root_dir, node)? {
        return Ok(false);
    }
    for child in &node.children {
        if !check_generation_child(root_dir, child)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn check_generation_owned_dir(
    mut dir: cap_std::fs::Dir,
    mut node: &GenerationDirNode,
) -> Result<bool, WorkspaceError> {
    // Drop the parent handle before descending into the final (or sole) child
    // so deep directory chains stay in O(1) open descriptors.
    loop {
        if !check_generation_dir_and_files(&dir, node)? {
            return Ok(false);
        }
        let Some((last, rest)) = node.children.split_last() else {
            return Ok(true);
        };
        for child in rest {
            if !check_generation_child(&dir, child)? {
                return Ok(false);
            }
        }
        if last.files.is_empty() && last.children.is_empty() {
            return check_generation_leaf_dir(&dir, last);
        }
        let Some(next_dir) = open_generation_child_dir(&dir, last)? else {
            return Ok(false);
        };
        drop(dir);
        dir = next_dir;
        node = last;
    }
}

fn workspace_metadata_generation(
    metadata: &cap_std::fs::Metadata,
    relative_path: &Path,
) -> Result<WorkspaceMetadataGeneration, WorkspaceError> {
    let modified = metadata.modified().map_err(|error| {
        WorkspaceError::Io(format!(
            "failed to inspect workspace generation for {}: {error}",
            relative_path.display()
        ))
    })?;
    #[cfg(unix)]
    use cap_std::fs::MetadataExt as _;
    #[cfg(windows)]
    use cap_std::fs::MetadataExt as _;
    Ok(WorkspaceMetadataGeneration {
        len: metadata.len(),
        modified,
        #[cfg(unix)]
        device: metadata.dev(),
        #[cfg(unix)]
        inode: metadata.ino(),
        #[cfg(unix)]
        modified_seconds: metadata.mtime(),
        #[cfg(unix)]
        modified_nanoseconds: metadata.mtime_nsec(),
        #[cfg(unix)]
        changed_seconds: metadata.ctime(),
        #[cfg(unix)]
        changed_nanoseconds: metadata.ctime_nsec(),
        #[cfg(windows)]
        creation_time: metadata.creation_time(),
        #[cfg(windows)]
        attributes: metadata.file_attributes(),
    })
}

/// Find the applicable workspace root without reading or retaining member manifests.
pub fn find_workspace_root(start_dir: &Path) -> Result<Option<PathBuf>, WorkspaceError> {
    Ok(find_workspace_root_package(start_dir)?.map(|(root, _)| root))
}

/// [`find_workspace_root`] together with the root's `package.json`, read once.
///
/// Unlike [`discover_workspace`], this reads no member manifests, so a caller
/// that needs only the root's own fields neither pays for a scan of every
/// member nor fails on a sibling member's broken manifest.
pub fn find_workspace_root_package(
    start_dir: &Path,
) -> Result<Option<(PathBuf, PackageJson)>, WorkspaceError> {
    Ok(locate_workspace(start_dir)?.map(|(location, package)| (location.root, package)))
}

/// The root and the deepest declared member that contains the starting directory.
pub struct WorkspaceLocation<'a> {
    pub root: PathBuf,
    pub member: Option<&'a Path>,
    /// Nearest package below the selected member that the workspace does not declare.
    pub undeclared_project: Option<&'a Path>,
}

/// Locate a project without enumerating sibling packages.
pub fn find_workspace_location(
    start_dir: &Path,
) -> Result<Option<WorkspaceLocation<'_>>, WorkspaceError> {
    Ok(locate_workspace(start_dir)?.map(|(location, _)| location))
}

/// Locate a project together with its owning workspace root's `package.json`
/// (with `pnpm-workspace.yaml` fields merged), without enumerating siblings.
pub fn find_workspace_location_with_package(
    start_dir: &Path,
) -> Result<Option<(WorkspaceLocation<'_>, PackageJson)>, WorkspaceError> {
    locate_workspace(start_dir)
}

fn locate_workspace(
    start_dir: &Path,
) -> Result<Option<(WorkspaceLocation<'_>, PackageJson)>, WorkspaceError> {
    for current in start_dir.ancestors() {
        match read_workspace_root_unmerged(current) {
            Ok((mut root_package, pnpm_workspace)) => {
                let globs = workspace_member_globs(&root_package, pnpm_workspace.as_ref());
                if !globs.is_empty()
                    && let Some(location) = locate_in_workspace(start_dir, current, &globs)?
                {
                    if let Some(config) = pnpm_workspace.as_ref() {
                        merge_pnpm_workspace_config(
                            &mut root_package,
                            config,
                            &current.join("pnpm-workspace.yaml"),
                        )?;
                    }
                    if let Some(yarnrc_catalogs) =
                        read_yarnrc_catalogs(&current.join(".yarnrc.yml"))?
                    {
                        merge_yarnrc_catalogs(&mut root_package, &yarnrc_catalogs);
                    }
                    return Ok(Some((location, root_package)));
                }
            }
            Err(WorkspaceError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

/// Compiled workspace member glob matcher bound to a single workspace root.
///
/// Reuses the parsed root manifests and compiled globs across many membership
/// checks instead of re-reading `package.json` / `pnpm-workspace.yaml` per path.
pub struct WorkspaceMemberMatcher {
    root: PathBuf,
    inclusions: Vec<WorkspaceGlob>,
    exclusions: Vec<WorkspaceGlob>,
    root_canon: std::sync::OnceLock<PathBuf>,
}

impl WorkspaceMemberMatcher {
    /// Load and compile workspace patterns for `root`. Returns `Ok(None)` when
    /// `root` does not have a workspace root manifest.
    pub fn from_root(root: &Path) -> Result<Option<Self>, WorkspaceError> {
        let (root_package, pnpm_workspace) = match read_workspace_root_unmerged(root) {
            Ok(declarations) => declarations,
            Err(WorkspaceError::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let globs = workspace_member_globs(&root_package, pnpm_workspace.as_ref());
        Self::from_patterns(root, &globs).map(Some)
    }

    /// Compile a workspace member glob matcher directly from raw workspace
    /// inclusion/exclusion patterns (such as those extracted from a git commit).
    pub fn from_patterns(root: &Path, patterns: &[String]) -> Result<Self, WorkspaceError> {
        let (inclusions, exclusions) = compile_workspace_globs(root, patterns)?;
        Ok(Self {
            root: root.to_path_buf(),
            inclusions,
            exclusions,
            root_canon: std::sync::OnceLock::new(),
        })
    }

    /// Pure-lexical check of whether a workspace-relative POSIX directory path
    /// (e.g. `"packages/core"`) matches these workspace globs, using the exact
    /// same rules as live workspace discovery (never matches root `"."` or any
    /// directory inside `node_modules`).
    pub fn matches_relative_dir(&self, rel_dir: &str) -> bool {
        let trimmed = rel_dir.trim_matches('/');
        if trimmed.is_empty() || trimmed == "." {
            return false;
        }
        let rel_path = Path::new(trimmed);
        if path_contains_node_modules(rel_path) {
            return false;
        }
        let included = self
            .inclusions
            .iter()
            .any(|g| g.matches_relative_directory(rel_path));
        if !included {
            return false;
        }
        !self
            .exclusions
            .iter()
            .any(|g| g.matches_relative_directory(rel_path))
    }

    /// Check whether `project` matches this workspace's compiled member globs
    /// and has a valid `package.json` inside `root`.
    pub fn declares_member(&self, project: &Path) -> Result<bool, WorkspaceError> {
        if project == self.root || !project.starts_with(&self.root) {
            return Ok(false);
        }
        let Some(dir_has_symlink) = directory_reachable_under_workspace_globs(
            project,
            &self.root,
            &self.inclusions,
            &self.exclusions,
        )?
        else {
            return Ok(false);
        };
        let manifest = project.join("package.json");
        match std::fs::symlink_metadata(&manifest) {
            Ok(metadata) => {
                let needs_canonical =
                    if metadata.file_type().is_file() && !path_is_link_or_reparse(&metadata) {
                        dir_has_symlink
                    } else if path_is_link_or_reparse(&metadata) && manifest.is_file() {
                        true
                    } else {
                        return Ok(false);
                    };
                if needs_canonical {
                    let root_canon = self.root_canon.get_or_init(|| {
                        self.root
                            .canonicalize()
                            .unwrap_or_else(|_| self.root.clone())
                    });
                    let canonical_match =
                        manifest.canonicalize().unwrap_or_else(|_| manifest.clone());
                    return Ok(canonical_match.starts_with(root_canon));
                }
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(WorkspaceError::Io(format!(
                "failed to inspect {}: {error}",
                manifest.display()
            ))),
        }
    }

    /// Lexical-only check against compiled workspace patterns without touching
    /// member directories on disk (used by `--from-lockfile`).
    pub fn matches_lexical_path(&self, project: &Path) -> bool {
        if project == self.root || !project.starts_with(&self.root) {
            return false;
        }
        let Ok(relative) = project.strip_prefix(&self.root) else {
            return false;
        };
        if path_contains_node_modules(relative) {
            return false;
        }
        self.inclusions
            .iter()
            .any(|glob| glob.matches_relative_directory(relative))
            && !self
                .exclusions
                .iter()
                .any(|glob| glob.matches_relative_directory(relative))
    }
}

/// Check whether a root's workspace patterns include an exact member directory.
/// A member must have a manifest, but its contents are not read.
pub fn workspace_declares_member(root: &Path, project: &Path) -> Result<bool, WorkspaceError> {
    if project == root || !project.starts_with(root) {
        return Ok(false);
    }
    let Some(matcher) = WorkspaceMemberMatcher::from_root(root)? else {
        return Ok(false);
    };
    matcher.declares_member(project)
}

pub fn find_workspace_root_from_open_project(
    start_path: &Path,
    start_dir: &cap_std::fs::Dir,
) -> Result<Option<OpenWorkspaceRoot>, WorkspaceError> {
    let start_identity = open_directory_identity(start_dir, start_path)?;
    let mut current = start_path.to_path_buf();
    loop {
        let directory = if current == start_path {
            start_dir.try_clone().map_err(|error| {
                WorkspaceError::Io(format!(
                    "failed to retain workspace candidate {}: {error}",
                    current.display()
                ))
            })?
        } else {
            open_directory_nofollow(&current).map_err(|error| {
                WorkspaceError::Io(format!(
                    "failed to open workspace candidate {} safely: {error}",
                    current.display()
                ))
            })?
        };
        match read_workspace_root_from_open_dir_unmerged(&current, &directory) {
            Ok((root_package, pnpm_workspace)) => {
                let globs = workspace_member_globs(&root_package, pnpm_workspace.as_ref());
                if !globs.is_empty()
                    && (current == start_path
                        || workspace_globs_include_project(start_path, &current, &globs)?)
                {
                    let relative_project = start_path.strip_prefix(&current).map_err(|_| {
                        WorkspaceError::Parse(format!(
                            "selected project {} is outside workspace candidate {}",
                            start_path.display(),
                            current.display()
                        ))
                    })?;
                    let Some(project_from_candidate) =
                        open_relative_directory(&directory, relative_project)?
                    else {
                        return Err(WorkspaceError::Io(format!(
                            "selected project {} changed while choosing workspace root {}",
                            start_path.display(),
                            current.display()
                        )));
                    };
                    if open_directory_identity(&project_from_candidate, start_path)?
                        != start_identity
                    {
                        return Err(WorkspaceError::Io(format!(
                            "selected project {} does not belong to workspace root generation {}",
                            start_path.display(),
                            current.display()
                        )));
                    }
                    return Ok(Some(OpenWorkspaceRoot {
                        path: current,
                        directory,
                    }));
                }
            }
            Err(WorkspaceError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        if !current.pop() {
            return Ok(None);
        }
    }
}

fn open_directory_identity(
    directory: &cap_std::fs::Dir,
    display: &Path,
) -> Result<same_file::Handle, WorkspaceError> {
    let file = directory.try_clone().map_err(|error| {
        WorkspaceError::Io(format!(
            "failed to retain directory identity for {}: {error}",
            display.display()
        ))
    })?;
    same_file::Handle::from_file(file.into_std_file()).map_err(|error| {
        WorkspaceError::Io(format!(
            "failed to identify directory {}: {error}",
            display.display()
        ))
    })
}

fn workspace_globs_include_project(
    project: &Path,
    root: &Path,
    globs: &[String],
) -> Result<bool, WorkspaceError> {
    let (inclusions, exclusions) = compile_workspace_globs(root, globs)?;
    compiled_workspace_globs_include_project(project, root, &inclusions, &exclusions)
}

fn compile_workspace_globs(
    root: &Path,
    globs: &[String],
) -> Result<(Vec<WorkspaceGlob>, Vec<WorkspaceGlob>), WorkspaceError> {
    if globs.len() > 10_000 {
        return Err(WorkspaceError::Parse(
            "workspace scan exceeds the pattern limit of 10000".into(),
        ));
    }
    let mut inclusions = Vec::with_capacity(globs.len());
    let mut exclusions = Vec::new();
    for raw in globs {
        if let Some(excluded) = raw.strip_prefix('!') {
            exclusions.push(WorkspaceGlob::compile(root, excluded)?);
        } else {
            inclusions.push(WorkspaceGlob::compile(root, raw)?);
        }
    }
    Ok((inclusions, exclusions))
}

fn compiled_workspace_globs_include_project(
    project: &Path,
    root: &Path,
    inclusions: &[WorkspaceGlob],
    exclusions: &[WorkspaceGlob],
) -> Result<bool, WorkspaceError> {
    let relative = project.strip_prefix(root).map_err(|_| {
        WorkspaceError::Parse(format!(
            "workspace candidate {} is outside {}",
            project.display(),
            root.display()
        ))
    })?;
    Ok(inclusions
        .iter()
        .any(|glob| glob.matches_relative_directory(relative))
        && !exclusions
            .iter()
            .any(|glob| glob.matches_relative_directory(relative)))
}

fn directory_reachable_under_workspace_globs(
    directory: &Path,
    root: &Path,
    inclusions: &[WorkspaceGlob],
    exclusions: &[WorkspaceGlob],
) -> Result<Option<bool>, WorkspaceError> {
    let Ok(relative) = directory.strip_prefix(root) else {
        return Ok(None);
    };
    let match_options = glob::MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: false,
    };
    if exclusions
        .iter()
        .any(|exclusion| exclusion.matches_directory(relative, match_options))
    {
        return Ok(None);
    }
    let depth = relative
        .components()
        .filter(|component| matches!(component, std::path::Component::Normal(_)))
        .count();
    let mut best_has_symlink: Option<bool> = None;
    for inclusion in inclusions {
        if !inclusion.matches_directory(relative, match_options) {
            continue;
        }
        if inclusion
            .max_depth
            .is_some_and(|max_depth| depth > max_depth)
        {
            continue;
        }
        let Ok(below_scan_root) = directory.strip_prefix(&inclusion.scan_root) else {
            continue;
        };
        let Some(mut dir_has_symlink) = inspect_scan_root(root, &inclusion.scan_root)? else {
            continue;
        };
        let mut cursor = inclusion.scan_root.clone();
        let mut reachable = true;
        for component in below_scan_root.components() {
            let std::path::Component::Normal(part) = component else {
                continue;
            };
            if part == "node_modules" {
                reachable = false;
                break;
            }
            cursor.push(part);
            match std::fs::symlink_metadata(&cursor) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
                        reachable = false;
                        break;
                    }
                    if path_is_link_or_reparse(&metadata) {
                        dir_has_symlink = true;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    reachable = false;
                    break;
                }
                Err(error) => {
                    return Err(WorkspaceError::Io(format!(
                        "failed to inspect {}: {error}",
                        cursor.display()
                    )));
                }
            }
        }
        if reachable {
            best_has_symlink = Some(match best_has_symlink {
                Some(prev) => prev && dir_has_symlink,
                None => dir_has_symlink,
            });
            if !dir_has_symlink {
                break;
            }
        }
    }
    Ok(best_has_symlink)
}

fn directory_is_discovered_member(
    directory: &Path,
    root: &Path,
    inclusions: &[WorkspaceGlob],
    exclusions: &[WorkspaceGlob],
    manifest_metadata: std::io::Result<std::fs::Metadata>,
) -> Result<bool, WorkspaceError> {
    let Some(dir_has_symlink) =
        directory_reachable_under_workspace_globs(directory, root, inclusions, exclusions)?
    else {
        return Ok(false);
    };
    let manifest = directory.join("package.json");
    match manifest_metadata {
        Ok(metadata) => {
            let needs_canonical =
                if metadata.file_type().is_file() && !path_is_link_or_reparse(&metadata) {
                    dir_has_symlink
                } else if path_is_link_or_reparse(&metadata) && manifest.is_file() {
                    true
                } else {
                    return Ok(false);
                };
            if needs_canonical {
                let root_canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
                let canonical_match = manifest.canonicalize().unwrap_or_else(|_| manifest.clone());
                return Ok(canonical_match.starts_with(&root_canon));
            }
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(WorkspaceError::Io(format!(
            "failed to inspect {}: {error}",
            manifest.display()
        ))),
    }
}

fn locate_in_workspace<'a>(
    start: &'a Path,
    root: &Path,
    globs: &[String],
) -> Result<Option<WorkspaceLocation<'a>>, WorkspaceError> {
    let location = |member, undeclared_project| WorkspaceLocation {
        root: root.to_path_buf(),
        member,
        undeclared_project,
    };
    if start == root {
        return Ok(Some(location(None, None)));
    }
    if !start.starts_with(root) {
        return Ok(None);
    }
    let (inclusions, exclusions) = compile_workspace_globs(root, globs)?;
    let mut has_nested_non_member_package = false;
    let mut undeclared_project = None;
    for directory in start.ancestors().take_while(|dir| *dir != root) {
        // Under a recursive glob, checking every component of every ancestor
        // would be quadratic. Only a directory with a manifest can be a member.
        let manifest = directory.join("package.json");
        let metadata = std::fs::symlink_metadata(&manifest);
        if metadata
            .as_ref()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            continue;
        }
        let (exists, is_file) = match &metadata {
            Ok(meta) if !path_is_link_or_reparse(meta) => (true, meta.is_file()),
            _ => (manifest.exists(), manifest.is_file()),
        };
        if directory_is_discovered_member(directory, root, &inclusions, &exclusions, metadata)? {
            return Ok(Some(location(Some(directory), undeclared_project)));
        }
        has_nested_non_member_package |= exists;
        if is_file && undeclared_project.is_none() {
            undeclared_project = Some(directory);
        }
    }
    Ok((!has_nested_non_member_package).then(|| location(None, None)))
}

fn validate_unique_package_names(
    root: &Path,
    root_package: &PackageJson,
    members: &[WorkspaceMember],
) -> Result<(), WorkspaceError> {
    let mut paths_by_name = std::collections::BTreeMap::<&str, Vec<&Path>>::new();
    if let Some(name) = root_package.name.as_deref() {
        paths_by_name.entry(name).or_default().push(root);
    }
    for member in members {
        if let Some(name) = member.package.name.as_deref() {
            paths_by_name.entry(name).or_default().push(&member.path);
        }
    }
    let conflicts = paths_by_name
        .into_iter()
        .filter(|(_, paths)| paths.len() > 1)
        .map(|(name, mut paths)| {
            paths.sort_unstable();
            let paths = paths
                .into_iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            format!("{name:?}: {paths}")
        })
        .collect::<Vec<_>>();
    if conflicts.is_empty() {
        return Ok(());
    }
    Err(WorkspaceError::Parse(format!(
        "duplicate workspace package names are not allowed: {}",
        conflicts.join("; ")
    )))
}

fn validate_publish_workspace_names_from_open_root(
    root_path: &Path,
    root_dir: &cap_std::fs::Dir,
    root_package: &PackageJson,
    current_member_paths: &[PathBuf],
    current_project: Option<(&Path, &str)>,
    expected_paths_by_name: &HashMap<String, PathBuf>,
    expected_member_paths: &[PathBuf],
) -> Result<HashMap<PathBuf, WorkspaceMetadataGeneration>, WorkspaceError> {
    let capture_file_generations = current_project.is_none();
    tracing::debug!(target: "lpm_workspace::publish_name_scan", member_count = current_member_paths.len(), "publish workspace name scan");
    let expected_relative_paths = expected_member_paths
        .iter()
        .map(|path| {
            path.strip_prefix(root_path)
                .map(Path::to_path_buf)
                .map_err(|_| {
                    WorkspaceError::Parse(format!(
                        "workspace member {} is outside {}",
                        path.display(),
                        root_path.display()
                    ))
                })
        })
        .collect::<Result<std::collections::BTreeSet<_>, _>>()?;
    let current_relative_paths = current_member_paths
        .iter()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    if current_relative_paths != expected_relative_paths {
        return Err(WorkspaceError::Parse(
            "workspace member set changed after release publish preflight; retry the command"
                .into(),
        ));
    }

    let mut expected_names_by_path = HashMap::with_capacity(expected_paths_by_name.len());
    for (name, path) in expected_paths_by_name {
        expected_names_by_path.insert(path.as_path(), name.as_str());
    }
    let mut paths_by_name = std::collections::BTreeMap::<String, Vec<PathBuf>>::new();
    if let Some(name) = root_package.name.as_ref() {
        paths_by_name
            .entry(name.clone())
            .or_default()
            .push(root_path.to_path_buf());
    }
    let mut renamed_member = None;
    let mut member_file_generations = if capture_file_generations {
        HashMap::with_capacity(current_member_paths.len())
    } else {
        HashMap::new()
    };
    let mut parent_cache = OpenParentDirCache::default();
    for relative in current_member_paths {
        let path = root_path.join(relative);
        let name = if let Some((_, project_package_json)) =
            current_project.filter(|(project_path, _)| path == *project_path)
        {
            serde_json::from_str::<WorkspacePackageName>(lpm_common::strip_utf8_bom_str(
                project_package_json,
            ))
            .map(|package| package.name)
            .map_err(|error| {
                WorkspaceError::Parse(format!(
                    "failed to parse {}: {error}",
                    path.join("package.json").display()
                ))
            })?
        } else {
            let directory = parent_cache
                .open_dir_cached(root_dir, relative)?
                .ok_or_else(|| {
                    WorkspaceError::NotFound(path.join("package.json").display().to_string())
                })?;
            let (name, file_gen) = read_workspace_package_name_from_open_dir_with_generation(
                &directory,
                &path.join("package.json"),
            )?;
            if capture_file_generations {
                member_file_generations.insert(relative.clone(), file_gen);
            }
            name
        };
        let expected_name = expected_names_by_path.get(path.as_path()).copied();
        if name.as_deref() != expected_name && renamed_member.is_none() {
            renamed_member = Some(path.clone());
        }
        if let Some(name) = name {
            paths_by_name.entry(name).or_default().push(path);
        }
    }
    let conflicts = paths_by_name
        .into_iter()
        .filter(|(_, paths)| paths.len() > 1)
        .map(|(name, mut paths)| {
            paths.sort_unstable();
            let paths = paths
                .into_iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            format!("{name:?}: {paths}")
        })
        .collect::<Vec<_>>();
    if conflicts.is_empty() {
        if let Some(path) = renamed_member {
            return Err(WorkspaceError::Parse(format!(
                "workspace package name changed for {}; retry the command",
                path.display()
            )));
        }
        return Ok(member_file_generations);
    }
    Err(WorkspaceError::Parse(format!(
        "duplicate workspace package names are not allowed: {}",
        conflicts.join("; ")
    )))
}

fn read_workspace_package_name_from_open_dir_with_generation(
    directory: &cap_std::fs::Dir,
    display_path: &Path,
) -> Result<(Option<String>, WorkspaceMetadataGeneration), WorkspaceError> {
    let (content, generation) = read_text_from_open_dir_with_metadata(
        directory,
        Path::new("package.json"),
        display_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        false,
    )?
    .ok_or_else(|| WorkspaceError::NotFound(display_path.display().to_string()))?;
    let name =
        serde_json::from_str::<WorkspacePackageName>(lpm_common::strip_utf8_bom_str(&content))
            .map(|package| package.name)
            .map_err(|error| {
                WorkspaceError::Parse(format!(
                    "failed to parse {}: {error}",
                    display_path.display()
                ))
            })?;
    Ok((name, generation))
}

fn workspace_member_globs(
    root_package: &PackageJson,
    pnpm_workspace: Option<&PnpmWorkspaceConfig>,
) -> Vec<String> {
    let package_json_globs: &[String] = match &root_package.workspaces {
        Some(WorkspacesConfig::Globs(globs)) => globs,
        Some(WorkspacesConfig::Object { packages }) => packages,
        None => &[],
    };
    let pnpm_globs = pnpm_workspace.map_or(&[][..], |config| config.packages.as_slice());
    let mut globs = Vec::with_capacity(package_json_globs.len() + pnpm_globs.len());
    let mut seen = HashSet::with_capacity(globs.capacity());
    for glob in package_json_globs.iter().chain(pnpm_globs) {
        if seen.insert(glob.as_str()) {
            globs.push(glob.clone());
        }
    }
    globs
}

/// Read a workspace root manifest and merge root configuration from
/// `pnpm-workspace.yaml` without discovering member packages.
pub fn read_workspace_root_package(root: &Path) -> Result<PackageJson, WorkspaceError> {
    read_workspace_root(root).map(|(package, _)| package)
}

fn read_workspace_root_unmerged(
    root: &Path,
) -> Result<(PackageJson, Option<PnpmWorkspaceConfig>), WorkspaceError> {
    let root_package = read_package_json(&root.join("package.json"))?;
    let pnpm_workspace = read_pnpm_workspace(&root.join("pnpm-workspace.yaml"))?;
    Ok((root_package, pnpm_workspace))
}

fn read_workspace_root(
    root: &Path,
) -> Result<(PackageJson, Option<PnpmWorkspaceConfig>), WorkspaceError> {
    let (mut root_package, pnpm_workspace) = read_workspace_root_unmerged(root)?;
    if let Some(config) = pnpm_workspace.as_ref() {
        merge_pnpm_workspace_config(&mut root_package, config, &root.join("pnpm-workspace.yaml"))?;
    }
    if let Some(yarnrc_catalogs) = read_yarnrc_catalogs(&root.join(".yarnrc.yml"))? {
        merge_yarnrc_catalogs(&mut root_package, &yarnrc_catalogs);
    }
    Ok((root_package, pnpm_workspace))
}

fn read_workspace_root_from_open_dir_unmerged(
    root_path: &Path,
    root_dir: &cap_std::fs::Dir,
) -> Result<(PackageJson, Option<PnpmWorkspaceConfig>), WorkspaceError> {
    let root_package = read_package_json_from_open_dir(
        root_dir,
        Path::new("package.json"),
        &root_path.join("package.json"),
    )?;
    let (pnpm_workspace, _) = read_pnpm_workspace_from_open_dir_with_generation(
        root_dir,
        Path::new("pnpm-workspace.yaml"),
        &root_path.join("pnpm-workspace.yaml"),
    )?;
    Ok((root_package, pnpm_workspace))
}

fn read_workspace_root_from_open_dir_with_generation(
    root_path: &Path,
    root_dir: &cap_std::fs::Dir,
    capture_generations: bool,
) -> Result<
    (
        PackageJson,
        Option<PnpmWorkspaceConfig>,
        Option<RootManifestGenerations>,
    ),
    WorkspaceError,
> {
    let root_dir_gen = if capture_generations {
        Some(capture_open_dir_generation(root_dir, Path::new("."))?)
    } else {
        None
    };
    let (mut root_package, package_json_gen) = read_package_json_from_open_dir_with_generation(
        root_dir,
        Path::new("package.json"),
        &root_path.join("package.json"),
    )?;
    let (pnpm_workspace, pnpm_gen) = read_pnpm_workspace_from_open_dir_with_generation(
        root_dir,
        Path::new("pnpm-workspace.yaml"),
        &root_path.join("pnpm-workspace.yaml"),
    )?;
    if let Some(config) = pnpm_workspace.as_ref() {
        merge_pnpm_workspace_config(
            &mut root_package,
            config,
            &root_path.join("pnpm-workspace.yaml"),
        )?;
    }
    let (yarnrc_catalogs, yarnrc_gen) = read_yarnrc_catalogs_from_open_dir_with_generation(
        root_dir,
        Path::new(".yarnrc.yml"),
        &root_path.join(".yarnrc.yml"),
    )?;
    if let Some(yarnrc_catalogs) = yarnrc_catalogs {
        merge_yarnrc_catalogs(&mut root_package, &yarnrc_catalogs);
    }
    let generations = root_dir_gen.map(|root_dir| RootManifestGenerations {
        root_dir,
        package_json: package_json_gen,
        pnpm_workspace: pnpm_gen,
        yarnrc: yarnrc_gen,
    });
    Ok((root_package, pnpm_workspace, generations))
}

fn read_workspace_root_from_open_dir(
    root_path: &Path,
    root_dir: &cap_std::fs::Dir,
) -> Result<(PackageJson, Option<PnpmWorkspaceConfig>), WorkspaceError> {
    let (root_package, pnpm_workspace, _) =
        read_workspace_root_from_open_dir_with_generation(root_path, root_dir, false)?;
    Ok((root_package, pnpm_workspace))
}

fn read_package_json_from_open_dir_with_generation(
    directory: &cap_std::fs::Dir,
    relative: &Path,
    display_path: &Path,
) -> Result<(PackageJson, WorkspaceMetadataGeneration), WorkspaceError> {
    let (content, generation) = read_text_from_open_dir_with_metadata(
        directory,
        relative,
        display_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        false,
    )?
    .ok_or_else(|| WorkspaceError::NotFound(display_path.display().to_string()))?;
    let package =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&content)).map_err(|error| {
            WorkspaceError::Parse(format!(
                "failed to parse {}: {error}",
                display_path.display()
            ))
        })?;
    Ok((package, generation))
}

fn read_package_json_from_open_dir(
    directory: &cap_std::fs::Dir,
    relative: &Path,
    display_path: &Path,
) -> Result<PackageJson, WorkspaceError> {
    read_package_json_from_open_dir_with_generation(directory, relative, display_path)
        .map(|(package, _)| package)
}

fn read_release_member_from_open_dir_with_generation(
    directory: &cap_std::fs::Dir,
    relative: &Path,
    display_path: &Path,
) -> Result<(PackageJson, WorkspaceMetadataGeneration), WorkspaceError> {
    struct ReleaseMemberVisitor;
    impl<'de> serde::de::Visitor<'de> for ReleaseMemberVisitor {
        type Value = serde_json::Value;
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a package manifest object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut fields = serde_json::Map::new();
            while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                match key.as_ref() {
                    "name" => {
                        if fields.contains_key("name") {
                            return Err(serde::de::Error::custom("duplicate field `name`"));
                        }
                        let name: Option<String> = map.next_value()?;
                        fields.insert(
                            "name".to_string(),
                            name.map_or(serde_json::Value::Null, serde_json::Value::String),
                        );
                    }
                    "version"
                    | "dependencies"
                    | "devDependencies"
                    | "peerDependencies"
                    | "optionalDependencies"
                    | "catalog"
                    | "catalogs"
                    | "publishConfig" => {
                        if fields.contains_key(key.as_ref()) {
                            return Err(serde::de::Error::custom(format!(
                                "duplicate field `{key}`"
                            )));
                        }
                        fields.insert(key.into_owned(), map.next_value()?);
                    }
                    _ => {
                        map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
            }
            Ok(serde_json::Value::Object(fields))
        }
    }
    let (content, generation) = read_text_from_open_dir_with_metadata(
        directory,
        relative,
        display_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        false,
    )?
    .ok_or_else(|| WorkspaceError::NotFound(display_path.display().to_string()))?;
    let mut deserializer =
        serde_json::Deserializer::from_str(lpm_common::strip_utf8_bom_str(&content));
    let value = serde::Deserializer::deserialize_map(&mut deserializer, ReleaseMemberVisitor)
        .map_err(|error| {
            WorkspaceError::Parse(format!(
                "failed to parse {}: {error}",
                display_path.display()
            ))
        })?;
    deserializer
        .end()
        .map_err(|error| WorkspaceError::Parse(error.to_string()))?;
    let package =
        crate::package_json::package_json_from_value(&value).map_err(WorkspaceError::Parse)?;
    Ok((package, generation))
}

fn read_release_member_from_open_dir(
    directory: &cap_std::fs::Dir,
    relative: &Path,
    display_path: &Path,
) -> Result<PackageJson, WorkspaceError> {
    read_release_member_from_open_dir_with_generation(directory, relative, display_path)
        .map(|(package, _)| package)
}

fn read_pnpm_workspace_from_open_dir_with_generation(
    directory: &cap_std::fs::Dir,
    relative: &Path,
    display_path: &Path,
) -> Result<
    (
        Option<PnpmWorkspaceConfig>,
        Option<WorkspaceMetadataGeneration>,
    ),
    WorkspaceError,
> {
    let Some((content, generation)) = read_text_from_open_dir_with_metadata(
        directory,
        relative,
        display_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        true,
    )?
    else {
        return Ok((None, None));
    };
    if content.trim().is_empty() {
        return Ok((Some(PnpmWorkspaceConfig::default()), Some(generation)));
    }
    let manifest =
        serde_yaml::from_str::<Option<PnpmWorkspaceManifest>>(&content).map_err(|error| {
            WorkspaceError::Parse(format!(
                "failed to parse pnpm workspace manifest {}: {error}",
                display_path.display()
            ))
        })?;
    Ok((
        Some(manifest.unwrap_or_default().into_config()),
        Some(generation),
    ))
}

fn read_text_from_open_dir_with_metadata(
    directory: &cap_std::fs::Dir,
    relative: &Path,
    display_path: &Path,
    max_bytes: u64,
    optional: bool,
) -> Result<Option<(String, WorkspaceMetadataGeneration)>, WorkspaceError> {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsSyncExt as _};

    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let file = match directory.open_with(relative, &options) {
        Ok(file) => file,
        Err(error) if optional && error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(WorkspaceError::NotFound(display_path.display().to_string()));
        }
        Err(error) => {
            return Err(WorkspaceError::Io(format!(
                "failed to open {} safely: {error}",
                display_path.display()
            )));
        }
    };
    let metadata = file.metadata().map_err(|error| {
        WorkspaceError::Io(format!(
            "failed to inspect {}: {error}",
            display_path.display()
        ))
    })?;
    if !metadata.is_file() || metadata_is_link_or_reparse(&metadata) {
        return Err(WorkspaceError::Io(format!(
            "workspace manifest {} is not a safe regular file",
            display_path.display()
        )));
    }
    let generation = workspace_metadata_generation(&metadata, relative)?;
    let content = lpm_common::read_text_file_capped_from_open_file_with_known_size(
        file.into_std(),
        display_path,
        max_bytes,
        metadata.len(),
    )
    .map_err(|error| WorkspaceError::Io(error.to_string()))?;
    Ok(Some((content, generation)))
}

fn open_directory_nofollow(path: &Path) -> std::io::Result<cap_std::fs::Dir> {
    use cap_fs_ext::DirExt as _;

    if !path.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "workspace candidate path must be absolute",
        ));
    }
    let root = path
        .ancestors()
        .last()
        .filter(|ancestor| !ancestor.as_os_str().is_empty())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "workspace candidate path has no filesystem root",
            )
        })?;
    let mut directory = cap_std::fs::Dir::open_ambient_dir(root, cap_std::ambient_authority())?;
    let relative = path.strip_prefix(root).map_err(std::io::Error::other)?;
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "workspace candidate path contains an unsafe component",
            ));
        };
        directory = directory.open_dir_nofollow(name)?;
    }
    Ok(directory)
}

/// Walk up from `start_dir` to find the nearest ancestor directory
/// that contains a `package.json` and return that directory.
///
/// Matches npm / pnpm / yarn / bun behavior for the "I'm in a subdir
/// of the project, run install here" case. Returns `None` when no
/// ancestor manifest exists all the way to the filesystem root.
///
/// `discover_workspace` is the right call when only a workspace root
/// (one that declares `workspaces` globs or has a sibling
/// `pnpm-workspace.yaml`) counts as a match. This helper is the
/// looser counterpart — any `package.json` qualifies — used by the
/// install dispatcher so a bare `lpm install` or `lpm i <pkg>` in a
/// non-workspace subdirectory still finds the project root.
pub fn find_project_root(start_dir: &Path) -> Option<PathBuf> {
    let mut current = start_dir.to_path_buf();
    loop {
        if current.join("package.json").is_file() {
            return Some(current);
        }
        if !current.pop() {
            return None;
        }
    }
}

/// The package a command run in `start_dir` acts on: the nearest directory
/// at or above it that holds a `package.json`. The search stops before
/// `home`, so neither a stray `~/package.json` nor a project the home
/// directory sits in makes one. `None` when no such directory is found.
pub fn find_package_root(start_dir: &Path, home: Option<&Path>) -> Option<PathBuf> {
    nearest_below_home(start_dir, home, |directory| {
        directory.join("package.json").is_file()
    })
}

/// The project a command run in `start_dir` acts on: the nearest directory
/// at or above it that holds a `package.json` or an `lpm.json`. The search
/// stops before `home`, so a stray `~/package.json` never makes the home
/// directory a project. `None` when no such directory is found.
pub fn find_project_config_root(start_dir: &Path, home: Option<&Path>) -> Option<PathBuf> {
    nearest_below_home(start_dir, home, is_project_config_root)
}

/// Whether `directory` holds a project's `package.json` or `lpm.json`.
#[inline]
pub fn is_project_config_root(directory: &Path) -> bool {
    directory.join("package.json").is_file() || directory.join("lpm.json").is_file()
}

/// An LPM home that a project's `.lpm` would be, where no project keeps
/// its state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LpmHomeAtProjectState {
    /// The home LPM runs with, from `LPM_HOME` or the default.
    Active,
    /// The user's default home, `.lpm` in their home directory, while
    /// `LPM_HOME` names another and no project lives in the home directory.
    Default,
}

/// Which LPM home the `.lpm` of `project_dir` would be: the active home,
/// `active`, or the user's default home, `.lpm` in `user_home`. A project
/// in the home directory keeps its state in the default home once
/// `LPM_HOME` names another, as on hosts that run an app from its home
/// directory; anywhere else, the default home stays the user's.
pub fn lpm_home_at_project_state(
    project_dir: &Path,
    active: Option<&lpm_common::LpmRoot>,
    user_home: Option<&Path>,
) -> Option<LpmHomeAtProjectState> {
    let state = lpm_common::canonical_identity(&lpm_common::project_state_dir(project_dir));
    if active.is_some_and(|root| root.identity() == state) {
        return Some(LpmHomeAtProjectState::Active);
    }
    let is_default = || {
        user_home.is_some_and(|home| {
            lpm_common::canonical_identity(&home.join(lpm_common::PROJECT_STATE_DIR)) == state
        })
    };
    (!is_project_config_root(project_dir) && is_default()).then_some(LpmHomeAtProjectState::Default)
}

/// Whether `a` and `b` name the same directory, by name or by identity, as
/// a link or another spelling of the same path does.
pub fn is_same_directory(a: &Path, b: &Path) -> bool {
    a == b
        || matches!(
            (directory_identity(a), directory_identity(b)),
            (Some(a), Some(b)) if a == b
        )
}

/// What tells two names of one directory apart from two directories.
#[derive(Debug, PartialEq, Eq, Hash)]
pub enum DirectoryIdentity {
    #[cfg(unix)]
    Inode { device: u64, inode: u64 },
    #[cfg(windows)]
    Handle(same_file::Handle),
}

/// The identity of the directory at `path`, following links; `None` for
/// anything else. On Unix it comes from metadata, which needs no read access
/// to the directory and opens nothing, so a FIFO there can't block it; on
/// Windows from a handle opened without access rights.
pub fn directory_identity(path: &Path) -> Option<DirectoryIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = std::fs::metadata(path).ok()?;
        metadata.is_dir().then(|| DirectoryIdentity::Inode {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // `FILE_FLAG_BACKUP_SEMANTICS`, without which a directory doesn't
        // open; `same_file::Handle::from_path` would ask to read it too.
        const BACKUP_SEMANTICS: u32 = 0x0200_0000;
        if !std::fs::metadata(path).ok()?.is_dir() {
            return None;
        }
        let directory = std::fs::OpenOptions::new()
            .access_mode(0)
            .custom_flags(BACKUP_SEMANTICS)
            .open(path)
            .ok()?;
        same_file::Handle::from_file(directory)
            .ok()
            .map(DirectoryIdentity::Handle)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        None
    }
}

/// The nearest of `start_dir` and its ancestors that `matches`, searching
/// no further than the directory below `home`. The home directory is
/// recognized by identity as well as by name, so `HOME` set through a link,
/// or `/tmp` for the `/private/tmp` the working directory reads as, still
/// stops the search.
fn nearest_below_home(
    start_dir: &Path,
    home: Option<&Path>,
    matches: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    let home_identity = home.and_then(directory_identity);
    let is_home = |directory: &Path| {
        home == Some(directory)
            || home_identity
                .as_ref()
                .is_some_and(|home| directory_identity(directory).as_ref() == Some(home))
    };
    start_dir
        .ancestors()
        .take_while(|directory| !is_home(directory))
        .find(|directory| matches(directory))
        .map(Path::to_path_buf)
}

#[derive(Debug, Default, Deserialize)]
struct PnpmWorkspaceManifest {
    #[serde(default)]
    packages: Vec<String>,
    #[serde(default)]
    catalog: HashMap<String, String>,
    #[serde(default)]
    catalogs: HashMap<String, HashMap<String, String>>,
    #[serde(default, rename = "cleanupUnusedCatalogs")]
    cleanup_unused_catalogs: Option<bool>,
    #[serde(default, rename = "injectWorkspacePackages")]
    inject_workspace_packages: Option<bool>,
    #[serde(default, rename = "syncInjectedDepsAfterScripts")]
    sync_injected_deps_after_scripts: Option<Vec<String>>,
    #[serde(
        default,
        rename = "verifyDepsBeforeRun",
        deserialize_with = "deserialize_present_yaml_value"
    )]
    verify_deps_before_run: Option<serde_yaml::Value>,
    #[serde(
        default,
        rename = "resolutionMode",
        alias = "resolution-mode",
        deserialize_with = "deserialize_present_yaml_value"
    )]
    resolution_mode: Option<serde_yaml::Value>,
    #[serde(default)]
    overrides: HashMap<String, serde_yaml::Value>,
    #[serde(
        default,
        rename = "packageExtensions",
        deserialize_with = "deserialize_present_yaml_value"
    )]
    package_extensions: Option<serde_yaml::Value>,
    #[serde(default, rename = "allowUnusedPatches")]
    allow_unused_patches: Option<bool>,
    #[serde(default, rename = "patchedDependencies")]
    patched_dependencies: HashMap<String, String>,
    #[serde(
        default,
        rename = "peerDependencyRules",
        deserialize_with = "deserialize_present_yaml_value"
    )]
    peer_dependency_rules: Option<serde_yaml::Value>,
    #[serde(
        default,
        rename = "auditConfig",
        deserialize_with = "deserialize_present_yaml_value"
    )]
    audit_config: Option<serde_yaml::Value>,
    #[serde(default, rename = "allowBuilds")]
    allow_builds: HashMap<String, serde_yaml::Value>,
    #[serde(default, rename = "ignoredBuiltDependencies")]
    ignored_built_dependencies: Vec<String>,
    #[serde(
        default,
        rename = "publicHoistPattern",
        alias = "public-hoist-pattern",
        deserialize_with = "deserialize_present_yaml_value"
    )]
    public_hoist_pattern: Option<serde_yaml::Value>,
    #[serde(default, rename = "shamefullyHoist", alias = "shamefully-hoist")]
    shamefully_hoist: Option<bool>,
    #[serde(default, rename = "minimumReleaseAge")]
    minimum_release_age: Option<serde_yaml::Value>,
    #[serde(default, rename = "minimumReleaseAgeExclude")]
    minimum_release_age_exclude: Option<serde_yaml::Value>,
    #[serde(default, rename = "minimumReleaseAgeStrict")]
    minimum_release_age_strict: Option<serde_yaml::Value>,
}

fn deserialize_present_yaml_value<'de, D>(
    deserializer: D,
) -> Result<Option<serde_yaml::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    serde_yaml::Value::deserialize(deserializer).map(Some)
}

fn yaml_value_to_json(value: serde_yaml::Value) -> serde_json::Value {
    match value {
        serde_yaml::Value::Null => serde_json::Value::Null,
        serde_yaml::Value::Bool(b) => serde_json::Value::Bool(b),
        serde_yaml::Value::String(s) => serde_json::Value::String(s),
        other => serde_json::to_value(other).unwrap_or(serde_json::Value::Null),
    }
}

#[derive(Debug, Default)]
struct PnpmWorkspaceConfig {
    packages: Vec<String>,
    catalogs: HashMap<String, HashMap<String, String>>,
    cleanup_unused_catalogs: Option<bool>,
    inject_workspace_packages: Option<bool>,
    sync_injected_deps_after_scripts: Option<Vec<String>>,
    verify_deps_before_run: Option<serde_json::Value>,
    resolution_mode: Option<serde_json::Value>,
    overrides: HashMap<String, String>,
    unsupported_override_values: Vec<String>,
    package_extensions: Option<serde_yaml::Value>,
    allow_unused_patches: Option<bool>,
    patched_dependencies: HashMap<String, String>,
    peer_dependency_rules: Option<serde_json::Value>,
    audit_config: Option<serde_json::Value>,
    denied_build_packages: HashSet<String>,
    public_hoist_pattern: Vec<String>,
    release_age: Option<PnpmReleaseAge>,
}

/// `minimumReleaseAge`, `minimumReleaseAgeExclude`, and
/// `minimumReleaseAgeStrict` in `pnpm-workspace.yaml`, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PnpmReleaseAge {
    /// Minutes, unless the file gives something else.
    pub minutes: Option<String>,
    /// `Some(entries)` when `minimumReleaseAgeExclude` is explicitly specified
    /// as a sequence (including `[]`), or `None` when omitted.
    pub exclude: Option<Vec<String>>,
    pub strict: Option<bool>,
}

fn yaml_scalar_text(value: &serde_yaml::Value) -> Option<String> {
    match value {
        serde_yaml::Value::String(text) => Some(text.clone()),
        serde_yaml::Value::Number(number) => Some(number.to_string()),
        serde_yaml::Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

impl PnpmWorkspaceManifest {
    fn into_config(self) -> PnpmWorkspaceConfig {
        let mut catalogs = self.catalogs;
        if !self.catalog.is_empty() {
            let default_catalog = catalogs.entry("default".to_string()).or_default();
            for (package, range) in self.catalog {
                default_catalog.entry(package).or_insert(range);
            }
        }

        let mut overrides = HashMap::with_capacity(self.overrides.len());
        let mut unsupported_override_values = Vec::new();
        for (selector, value) in self.overrides {
            if let Some(target) = value.as_str() {
                overrides.insert(selector, target.to_string());
            } else {
                unsupported_override_values.push(selector);
            }
        }
        unsupported_override_values.sort_unstable();

        // A bare `packageExtensions:` block in YAML (e.g., all entries commented out)
        // parses as YAML null and matches pnpm's behavior of treating it as absent.
        let package_extensions = match self.package_extensions {
            None | Some(serde_yaml::Value::Null) => None,
            Some(value) => Some(value),
        };

        let mut denied_build_packages = HashSet::new();
        for (pkg, val) in self.allow_builds {
            if val.as_bool() == Some(false) {
                denied_build_packages.insert(pkg);
            }
        }
        for pkg in self.ignored_built_dependencies {
            if !pkg.trim().is_empty() {
                denied_build_packages.insert(pkg);
            }
        }

        let public_hoist_pattern = if self.shamefully_hoist == Some(true) {
            vec!["*".to_string()]
        } else {
            match self.public_hoist_pattern {
                Some(serde_yaml::Value::String(s)) if !s.trim().is_empty() => vec![s],
                Some(serde_yaml::Value::Sequence(seq)) => seq
                    .into_iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .filter(|s| !s.trim().is_empty())
                    .collect(),
                _ => Vec::new(),
            }
        };

        let strict = self
            .minimum_release_age_strict
            .as_ref()
            .and_then(|v| match v {
                serde_yaml::Value::Bool(b) => Some(*b),
                serde_yaml::Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                },
                _ => None,
            });
        let minutes = self.minimum_release_age.as_ref().and_then(yaml_scalar_text);
        let exclude = match &self.minimum_release_age_exclude {
            Some(serde_yaml::Value::Sequence(entries)) => {
                Some(entries.iter().filter_map(yaml_scalar_text).collect())
            }
            _ => None,
        };
        let release_age = (minutes.is_some() || strict.is_some() || exclude.is_some()).then_some(
            PnpmReleaseAge {
                minutes,
                exclude,
                strict,
            },
        );

        PnpmWorkspaceConfig {
            packages: self.packages,
            catalogs,
            cleanup_unused_catalogs: self.cleanup_unused_catalogs,
            inject_workspace_packages: self.inject_workspace_packages,
            sync_injected_deps_after_scripts: self.sync_injected_deps_after_scripts,
            verify_deps_before_run: self.verify_deps_before_run.map(yaml_value_to_json),
            resolution_mode: self.resolution_mode.map(yaml_value_to_json),
            overrides,
            unsupported_override_values,
            package_extensions,
            allow_unused_patches: self.allow_unused_patches,
            patched_dependencies: self.patched_dependencies,
            peer_dependency_rules: self
                .peer_dependency_rules
                .map(yaml_value_to_json)
                .filter(|v| !v.is_null()),
            audit_config: self
                .audit_config
                .map(yaml_value_to_json)
                .filter(|v| !v.is_null()),
            denied_build_packages,
            public_hoist_pattern,
            release_age,
        }
    }
}

/// Read `verifyDepsBeforeRun` from `<root>/pnpm-workspace.yaml` if present.
pub fn read_pnpm_workspace_verify_deps_before_run(
    root: &Path,
) -> Result<Option<serde_json::Value>, WorkspaceError> {
    let Some(config) = read_pnpm_workspace(&root.join("pnpm-workspace.yaml"))? else {
        return Ok(None);
    };
    Ok(config.verify_deps_before_run)
}

/// Read `resolutionMode` from `<root>/pnpm-workspace.yaml` if present.
pub fn read_pnpm_workspace_resolution_mode(
    root: &Path,
) -> Result<Option<serde_json::Value>, WorkspaceError> {
    let Some(config) = read_pnpm_workspace(&root.join("pnpm-workspace.yaml"))? else {
        return Ok(None);
    };
    Ok(config.resolution_mode)
}

/// Returns `true` when `<root>/pnpm-workspace.yaml` exists and defines one or
/// more member globs under `packages`.
pub fn pnpm_workspace_has_packages(root: &Path) -> Result<bool, WorkspaceError> {
    let Some(config) = read_pnpm_workspace(&root.join("pnpm-workspace.yaml"))? else {
        return Ok(false);
    };
    Ok(!config.packages.is_empty())
}

/// Returns `true` when `<root>/pnpm-workspace.yaml` exists and defines one or
/// more `catalog` / `catalogs` entries.
pub fn pnpm_workspace_defines_catalogs(root: &Path) -> Result<bool, WorkspaceError> {
    let Some(config) = read_pnpm_workspace(&root.join("pnpm-workspace.yaml"))? else {
        return Ok(false);
    };
    Ok(config.catalogs.values().any(|entries| !entries.is_empty()))
}

/// Returns `true` when `<root>/.yarnrc.yml` exists and defines one or more
/// `catalog` / `catalogs` entries.
pub fn yarnrc_defines_catalogs(root: &Path) -> Result<bool, WorkspaceError> {
    let Some(catalogs) = read_yarnrc_catalogs(&root.join(".yarnrc.yml"))? else {
        return Ok(false);
    };
    Ok(catalogs.values().any(|entries| !entries.is_empty()))
}

#[derive(Debug)]
struct YarnRcCatalogScalar(String);

impl<'de> serde::Deserialize<'de> for YarnRcCatalogScalar {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_yaml::Value::deserialize(deserializer)?;
        match value {
            serde_yaml::Value::String(s) => Ok(Self(s)),
            serde_yaml::Value::Number(n) => Ok(Self(n.to_string())),
            serde_yaml::Value::Bool(b) => Ok(Self(b.to_string())),
            other => Err(serde::de::Error::custom(format!(
                "expected scalar string, number, or boolean in .yarnrc.yml catalog entry, got {other:?}"
            ))),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct YarnRcCatalogManifest {
    #[serde(default)]
    catalog: Option<HashMap<String, YarnRcCatalogScalar>>,
    #[serde(default)]
    catalogs: Option<HashMap<String, Option<HashMap<String, YarnRcCatalogScalar>>>>,
}

fn normalize_yarn_catalog_specifier(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(body) = trimmed.strip_prefix("npm:") {
        let body = body.trim();
        let is_alias = if let Some(scoped) = body.strip_prefix('@') {
            scoped.contains('@')
        } else {
            body.contains('@')
        };
        if !is_alias && !body.is_empty() {
            return body.to_string();
        }
    }
    trimmed.to_string()
}

type CatalogMap = HashMap<String, HashMap<String, String>>;

impl YarnRcCatalogManifest {
    fn into_catalogs(self) -> CatalogMap {
        let mut catalogs: CatalogMap = HashMap::new();
        if let Some(default_entries) = self.catalog
            && !default_entries.is_empty()
        {
            let target = catalogs.entry("default".to_string()).or_default();
            for (pkg, spec) in default_entries {
                target.insert(pkg, normalize_yarn_catalog_specifier(&spec.0));
            }
        }
        if let Some(named_catalogs) = self.catalogs {
            for (name, maybe_entries) in named_catalogs {
                let Some(entries) = maybe_entries else {
                    continue;
                };
                if entries.is_empty() {
                    continue;
                }
                let target = catalogs.entry(name).or_default();
                for (pkg, spec) in entries {
                    // Yarn 4 precedence: `catalogs.default` wins over top-level `catalog`.
                    target.insert(pkg, normalize_yarn_catalog_specifier(&spec.0));
                }
            }
        }
        catalogs
    }
}

fn parse_yarnrc_catalogs(
    content: &str,
    display_path: &Path,
) -> Result<Option<CatalogMap>, WorkspaceError> {
    if content.trim().is_empty() {
        return Ok(None);
    }
    let manifest: Option<YarnRcCatalogManifest> = serde_yaml::from_str(content).map_err(|e| {
        WorkspaceError::Parse(format!(
            "failed to parse Yarn config {}: {e}",
            display_path.display()
        ))
    })?;
    let catalogs = manifest.unwrap_or_default().into_catalogs();
    Ok((!catalogs.is_empty()).then_some(catalogs))
}

fn read_yarnrc_catalogs(path: &Path) -> Result<Option<CatalogMap>, WorkspaceError> {
    let content = match lpm_common::read_text_file_capped_nofollow(
        path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(content) => content,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(error) => return Err(WorkspaceError::Io(error.to_string())),
    };
    parse_yarnrc_catalogs(&content, path)
}

fn read_yarnrc_catalogs_from_open_dir_with_generation(
    directory: &cap_std::fs::Dir,
    relative: &Path,
    display_path: &Path,
) -> Result<(Option<CatalogMap>, Option<WorkspaceMetadataGeneration>), WorkspaceError> {
    let Some((content, generation)) = read_text_from_open_dir_with_metadata(
        directory,
        relative,
        display_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        true,
    )?
    else {
        return Ok((None, None));
    };
    Ok((
        parse_yarnrc_catalogs(&content, display_path)?,
        Some(generation),
    ))
}

fn merge_yarnrc_catalogs(root_package: &mut PackageJson, yarnrc_catalogs: &CatalogMap) {
    for (catalog_name, catalog) in yarnrc_catalogs {
        let target = root_package
            .catalogs
            .entry(catalog_name.clone())
            .or_insert_with(|| HashMap::with_capacity(catalog.len()));
        for (package, range) in catalog {
            if !target.contains_key(package) {
                target.insert(package.clone(), range.clone());
            }
        }
    }
}

/// Read pnpm-workspace.yaml and extract package globs plus root catalogs.
fn read_pnpm_workspace(path: &Path) -> Result<Option<PnpmWorkspaceConfig>, WorkspaceError> {
    let content = match lpm_common::read_text_regular_file_capped_with_metadata(
        path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok((content, _)) => content,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(error) => return Err(WorkspaceError::Io(error.to_string())),
    };

    if content.trim().is_empty() {
        return Ok(Some(PnpmWorkspaceConfig::default()));
    }

    let manifest: Option<PnpmWorkspaceManifest> = serde_yaml::from_str(&content).map_err(|e| {
        WorkspaceError::Parse(format!(
            "failed to parse pnpm workspace manifest {}: {e}",
            path.display()
        ))
    })?;

    Ok(Some(manifest.unwrap_or_default().into_config()))
}

fn convert_yaml_package_extensions(
    value: &serde_yaml::Value,
    path: &Path,
) -> Result<serde_json::Value, WorkspaceError> {
    serde_json::to_value(value).map_err(|e| {
        WorkspaceError::Parse(format!(
            "failed to convert packageExtensions in {}: {e}",
            path.display()
        ))
    })
}

fn merge_pnpm_workspace_config(
    root_package: &mut PackageJson,
    config: &PnpmWorkspaceConfig,
    yaml_path: &Path,
) -> Result<(), WorkspaceError> {
    for (catalog_name, catalog) in &config.catalogs {
        let target = root_package
            .catalogs
            .entry(catalog_name.clone())
            .or_insert_with(|| HashMap::with_capacity(catalog.len()));
        for (package, range) in catalog {
            if target.contains_key(package) {
                tracing::warn!(
                    catalog = %catalog_name,
                    package = %package,
                    "package.json catalog entry overrides pnpm-workspace.yaml catalog entry",
                );
            } else {
                target.insert(package.clone(), range.clone());
            }
        }
    }

    if let Some(cleanup_unused_catalogs) = config.cleanup_unused_catalogs {
        let lpm = root_package.lpm.get_or_insert_with(LpmConfig::default);
        if lpm.cleanup_unused_catalogs.is_none() {
            lpm.cleanup_unused_catalogs = Some(cleanup_unused_catalogs);
        }
    }
    if let Some(inject_workspace_packages) = config.inject_workspace_packages {
        let lpm = root_package.lpm.get_or_insert_with(LpmConfig::default);
        if lpm.inject_workspace_packages.is_none() {
            lpm.inject_workspace_packages = Some(inject_workspace_packages);
        }
    }
    if let Some(scripts) = &config.sync_injected_deps_after_scripts {
        let lpm = root_package.lpm.get_or_insert_with(LpmConfig::default);
        if lpm.sync_injected_deps_after_scripts.is_none() {
            lpm.sync_injected_deps_after_scripts = Some(scripts.clone());
        }
    }
    if let Some(verify_deps_before_run) = &config.verify_deps_before_run {
        let lpm = root_package.lpm.get_or_insert_with(LpmConfig::default);
        if lpm.verify_deps_before_run.is_none() {
            lpm.verify_deps_before_run = Some(verify_deps_before_run.clone());
        }
    }

    merge_pnpm_workspace_overrides(root_package, config);

    if let Some(yaml_extensions) = &config.package_extensions {
        let json_extensions = convert_yaml_package_extensions(yaml_extensions, yaml_path)?;
        let lpm = root_package.lpm.get_or_insert_with(LpmConfig::default);
        lpm.workspace_yaml_package_extensions = Some(json_extensions);
    }
    if let Some(allow_unused_patches) = config.allow_unused_patches {
        let lpm = root_package.lpm.get_or_insert_with(LpmConfig::default);
        if lpm.allow_unused_patches.is_none() {
            lpm.allow_unused_patches = Some(allow_unused_patches);
        }
    }
    if !config.patched_dependencies.is_empty() {
        merge_pnpm_workspace_patched_dependencies(root_package, &config.patched_dependencies);
    }
    if let Some(peer_rules) = &config.peer_dependency_rules {
        root_package.workspace_yaml_peer_dependency_rules = Some(peer_rules.clone());
    }
    if let Some(audit_config) = &config.audit_config {
        root_package.workspace_yaml_audit_config = Some(audit_config.clone());
    }
    Ok(())
}

fn merge_pnpm_workspace_overrides(package: &mut PackageJson, config: &PnpmWorkspaceConfig) {
    for (selector, target) in &config.overrides {
        if package.overrides.contains_key(selector) {
            tracing::warn!(
                selector = %selector,
                "package.json overrides entry takes precedence over pnpm-workspace.yaml overrides entry",
            );
        } else {
            package.overrides.insert(selector.clone(), target.clone());
            package
                .workspace_yaml_override_keys
                .insert(selector.clone());
        }
    }
    for selector in &config.unsupported_override_values {
        if !package.unsupported_override_values.contains(selector) {
            package.unsupported_override_values.push(selector.clone());
        }
    }
}

fn merge_pnpm_workspace_patched_dependencies(
    package: &mut PackageJson,
    patched_dependencies: &HashMap<String, String>,
) {
    if patched_dependencies.is_empty() {
        return;
    }
    let pnpm = package
        .pnpm
        .get_or_insert_with(crate::package_json::PnpmRaw::default);
    if pnpm.patched_dependencies.is_null() {
        pnpm.patched_dependencies = serde_json::Value::Object(serde_json::Map::new());
    }
    if let Some(map) = pnpm.patched_dependencies.as_object_mut() {
        for (key, path) in patched_dependencies {
            package
                .workspace_yaml_patched_dependency_keys
                .insert(key.clone());
            if !map.contains_key(key) {
                map.insert(key.clone(), serde_json::Value::String(path.clone()));
            }
        }
    } else {
        for key in patched_dependencies.keys() {
            package
                .workspace_yaml_patched_dependency_keys
                .insert(key.clone());
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct PnpmWorkspaceStamp {
    len: u64,
    mtime_nanos: u128,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime_sec: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

impl PnpmWorkspaceStamp {
    fn of(path: &Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        let mtime_nanos = meta
            .modified()
            .ok()?
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_nanos();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(Self {
                len: meta.len(),
                mtime_nanos,
                dev: meta.dev(),
                ino: meta.ino(),
                ctime_sec: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
            })
        }
        #[cfg(not(unix))]
        {
            Some(Self {
                len: meta.len(),
                mtime_nanos,
            })
        }
    }
}

#[derive(Default)]
struct CachedPnpmWorkspacePolicy {
    denied_build_packages: HashSet<String>,
    public_hoist_pattern: Vec<String>,
    release_age: Option<PnpmReleaseAge>,
}

fn read_cached_pnpm_workspace_policy(dir: &Path) -> std::sync::Arc<CachedPnpmWorkspacePolicy> {
    static EMPTY: std::sync::OnceLock<std::sync::Arc<CachedPnpmWorkspacePolicy>> =
        std::sync::OnceLock::new();
    let yaml_path = dir.join("pnpm-workspace.yaml");
    let Some(stamp) = PnpmWorkspaceStamp::of(&yaml_path) else {
        return std::sync::Arc::clone(
            EMPTY.get_or_init(|| std::sync::Arc::new(CachedPnpmWorkspacePolicy::default())),
        );
    };
    type PnpmPolicyCache = HashMap<
        PathBuf,
        (
            PnpmWorkspaceStamp,
            std::sync::Arc<CachedPnpmWorkspacePolicy>,
        ),
    >;
    static CACHE: std::sync::OnceLock<std::sync::Mutex<PnpmPolicyCache>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((cached_stamp, cached_policy)) = guard.get(&yaml_path)
            && *cached_stamp == stamp
        {
            return std::sync::Arc::clone(cached_policy);
        }
    }
    let policy = std::sync::Arc::new(match read_pnpm_workspace(&yaml_path) {
        Ok(Some(config)) => CachedPnpmWorkspacePolicy {
            denied_build_packages: config.denied_build_packages,
            public_hoist_pattern: config.public_hoist_pattern,
            release_age: config.release_age,
        },
        _ => CachedPnpmWorkspacePolicy::default(),
    });
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= 128 {
        guard.clear();
    }
    guard.insert(yaml_path, (stamp, std::sync::Arc::clone(&policy)));
    policy
}

/// Read explicitly denied build packages (`allowBuilds: { pkg: false }` and
/// `ignoredBuiltDependencies`) from `<dir>/pnpm-workspace.yaml`.
///
/// Only deny entries are extracted; `allowBuilds: { pkg: true }` and
/// `onlyBuiltDependencies` never auto-trust scripts.
pub fn read_pnpm_workspace_denied_builds(dir: &Path) -> HashSet<String> {
    read_cached_pnpm_workspace_policy(dir)
        .denied_build_packages
        .clone()
}

/// Read `publicHoistPattern` (or `shamefullyHoist: true` → `["*"]`) from
/// `<dir>/pnpm-workspace.yaml`, if present.
pub fn read_pnpm_workspace_public_hoist_patterns(dir: &Path) -> Vec<String> {
    read_cached_pnpm_workspace_policy(dir)
        .public_hoist_pattern
        .clone()
}

/// Read `minimumReleaseAge` and its exclusions from
/// `<dir>/pnpm-workspace.yaml`, if it sets one.
pub fn read_pnpm_workspace_release_age(dir: &Path) -> Option<PnpmReleaseAge> {
    read_cached_pnpm_workspace_policy(dir).release_age.clone()
}

/// Patch settings (`patchedDependencies` and `allowUnusedPatches`) read from
/// `<root>/pnpm-workspace.yaml` in one pass.
#[derive(Debug, Default, Clone)]
pub struct PnpmWorkspacePatchSettings {
    pub patched_dependencies: HashMap<String, String>,
    pub allow_unused_patches: Option<bool>,
}

/// Read `patchedDependencies` and `allowUnusedPatches` from `<root>/pnpm-workspace.yaml`
/// if present, in a single YAML parse.
pub fn read_pnpm_workspace_patch_settings(
    root: &Path,
) -> Result<PnpmWorkspacePatchSettings, WorkspaceError> {
    let Some(config) = read_pnpm_workspace(&root.join("pnpm-workspace.yaml"))? else {
        return Ok(PnpmWorkspacePatchSettings::default());
    };
    Ok(PnpmWorkspacePatchSettings {
        patched_dependencies: config.patched_dependencies,
        allow_unused_patches: config.allow_unused_patches,
    })
}

/// Merge `catalogs`, `overrides`, `patchedDependencies`, `packageExtensions`,
/// and `allowUnusedPatches` from `<dir>/pnpm-workspace.yaml` into `package`
/// for a standalone (non-workspace) project.
///
/// Leaves other workspace-only YAML settings untouched on standalone projects, and
/// skips all file I/O when `<dir>/pnpm-workspace.yaml` does not exist.
pub fn merge_standalone_pnpm_workspace_package_extensions(
    dir: &Path,
    package: &mut PackageJson,
) -> Result<(), WorkspaceError> {
    let yaml_path = dir.join("pnpm-workspace.yaml");
    if yaml_path.symlink_metadata().is_err() {
        return Ok(());
    }
    let Some(config) = read_pnpm_workspace(&yaml_path)? else {
        return Ok(());
    };
    for (catalog_name, catalog) in &config.catalogs {
        let target = package
            .catalogs
            .entry(catalog_name.clone())
            .or_insert_with(|| HashMap::with_capacity(catalog.len()));
        for (pkg_name, range) in catalog {
            if !target.contains_key(pkg_name) {
                target.insert(pkg_name.clone(), range.clone());
            }
        }
    }
    merge_pnpm_workspace_overrides(package, &config);
    merge_pnpm_workspace_patched_dependencies(package, &config.patched_dependencies);
    if let Some(yaml_extensions) = &config.package_extensions {
        let json_extensions = convert_yaml_package_extensions(yaml_extensions, &yaml_path)?;
        let lpm = package.lpm.get_or_insert_with(LpmConfig::default);
        lpm.workspace_yaml_package_extensions = Some(json_extensions);
    }
    if let Some(allow_unused_patches) = config.allow_unused_patches {
        let lpm = package.lpm.get_or_insert_with(LpmConfig::default);
        if lpm.allow_unused_patches.is_none() {
            lpm.allow_unused_patches = Some(allow_unused_patches);
        }
    }
    if let Some(peer_rules) = &config.peer_dependency_rules {
        package.workspace_yaml_peer_dependency_rules = Some(peer_rules.clone());
    }
    if let Some(audit_config) = &config.audit_config {
        package.workspace_yaml_audit_config = Some(audit_config.clone());
    }
    Ok(())
}

/// validate that a workspace glob pattern is a relative path
/// without `..` components and without absolute-path syntax.
///
/// `Path::join("/abs")` discards the prefix, so `"workspaces":
/// ["/etc/*"]` literally walks `/etc/`; `"workspaces": ["../*"]`
/// mounts sibling repositories as workspace members. Matched
/// `package.json` files are read and folded into the install-hash;
/// sibling-project deps would otherwise materialize into the
/// current project's `node_modules`. The pattern boundary is the
/// only place to refuse this before workspace traversal begins.
fn validate_workspace_glob(pattern: &str) -> Result<(), WorkspaceError> {
    if pattern.is_empty() {
        return Err(WorkspaceError::Parse("empty workspace glob pattern".into()));
    }
    let p = Path::new(pattern);
    if p.is_absolute() {
        return Err(WorkspaceError::Parse(format!(
            "workspace glob '{pattern}' is absolute — must be relative to the project root"
        )));
    }
    // On Windows, `C:foo` is rooted (drive-relative) without being
    // absolute. Block that shape too by rejecting any prefix component.
    #[cfg(windows)]
    if p.components()
        .any(|c| matches!(c, std::path::Component::Prefix(_)))
    {
        return Err(WorkspaceError::Parse(format!(
            "workspace glob '{pattern}' contains a drive prefix — must be relative to the project root"
        )));
    }
    for comp in p.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(WorkspaceError::Parse(format!(
                "workspace glob '{pattern}' contains '..' — must stay within the project root"
            )));
        }
        if matches!(comp, std::path::Component::RootDir) {
            return Err(WorkspaceError::Parse(format!(
                "workspace glob '{pattern}' starts at root — must be relative to the project root"
            )));
        }
    }
    Ok(())
}

/// emit a `tracing::warn` for every workspace member whose
/// `package.json` declares its own `catalogs` field. The install
/// pipeline only honours `root_package.catalogs`; member-level
/// catalogs are silently ignored today. The data shape allows them
/// because `PackageJson::catalogs` is a single field shared by both
/// root and members, so a future routing-bug or refactor could start
/// resolving per-member with no surface signal that the source was
/// authored as if it were active. The warn surfaces the silent-drop
/// at discovery time so a malicious / mistaken member-level catalog
/// is visible in operator logs before any resolve runs.
fn warn_on_member_catalogs(members: &[WorkspaceMember]) {
    for member in members {
        if !member.package.catalogs.is_empty() {
            tracing::warn!(
                member_path = %member.path.display(),
                catalog_count = member.package.catalogs.len(),
                "workspace member declares its own `catalogs` field — silently ignored by the resolver. Only the root package's `catalogs` are honoured . Move the entries to the root package.json or remove the field to silence this warning.",
            );
        }
    }
}

fn posix_relative_string(relative: &Path) -> String {
    relative
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn symlink_target_display(path: &Path) -> String {
    std::fs::read_link(path)
        .map(|target| target.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn symlink_points_to_dir_or_dangling(path: &Path) -> bool {
    std::fs::metadata(path).map_or(true, |meta| meta.is_dir())
}

fn reject_backslash_in_member_relative_path(relative: &Path) -> Result<(), WorkspaceError> {
    if relative.components().any(|component| {
        matches!(component, std::path::Component::Normal(part) if part.to_string_lossy().contains('\\'))
    }) {
        return Err(WorkspaceError::Parse(format!(
            "workspace member directory '{}' contains a backslash (`\\`), which is not supported in workspace paths",
            relative.display()
        )));
    }
    Ok(())
}

fn find_first_symlink_ancestor(root: &Path, target: &Path) -> Option<(PathBuf, String)> {
    let rel = target.strip_prefix(root).ok()?;
    let mut current = root.to_path_buf();
    let mut rel_prefix = PathBuf::new();
    for component in rel.components() {
        let std::path::Component::Normal(part) = component else {
            continue;
        };
        current.push(part);
        rel_prefix.push(part);
        if std::fs::symlink_metadata(&current).is_ok_and(|meta| path_is_link_or_reparse(&meta)) {
            return Some((rel_prefix, symlink_target_display(&current)));
        }
    }
    None
}

/// Collect negative exclusion globs (starting with `!`) from the workspace root's
/// `package.json` `workspaces` and `pnpm-workspace.yaml` `packages` lists.
pub fn workspace_root_exclusion_globs(root: &Path, root_package: &PackageJson) -> Vec<String> {
    let pnpm_workspace = read_pnpm_workspace(&root.join("pnpm-workspace.yaml"))
        .ok()
        .flatten();
    let mut exclusions = Vec::new();
    let mut seen = HashSet::new();
    for glob in workspace_member_globs(root_package, pnpm_workspace.as_ref()) {
        let trimmed = glob.trim();
        if trimmed.starts_with('!') && seen.insert(trimmed.to_string()) {
            exclusions.push(trimmed.to_string());
        }
    }
    exclusions
}

/// Discover member directory paths matching `globs` without opening or parsing
/// any candidate `package.json` file.
pub fn discover_member_dirs_for_globs(
    root: &Path,
    globs: &[String],
) -> Result<Vec<PathBuf>, WorkspaceError> {
    let (inclusions, exclusions) = compile_workspace_globs(root, globs)?;
    let (mut matched, _) =
        collect_member_manifest_paths_with_stat_and_skipped(root, &inclusions, &exclusions, false)?;
    matched.sort_by(|left, right| left.0.cmp(&right.0));
    matched.dedup_by(|right, left| left.0 == right.0);
    Ok(matched
        .into_iter()
        .filter_map(|(pkg_json, _)| pkg_json.parent().map(Path::to_path_buf))
        .collect())
}

/// Discover workspace members matching an explicit list of glob patterns under `root`.
pub fn discover_members_for_globs(
    root: &Path,
    globs: &[String],
) -> Result<Vec<WorkspaceMember>, WorkspaceError> {
    discover_members_with_skipped(root, globs).map(|(members, _)| members)
}

/// Discover workspace member packages matching the given glob patterns.
fn discover_members_with_skipped(
    root: &Path,
    globs: &[String],
) -> Result<(Vec<WorkspaceMember>, Vec<SkippedMemberSymlink>), WorkspaceError> {
    let (inclusions, exclusions) = compile_workspace_globs(root, globs)?;
    let (mut matched_manifests, mut skipped_symlinks) =
        collect_member_manifest_paths_with_stat_and_skipped(root, &inclusions, &exclusions, true)?;
    matched_manifests.sort_by(|left, right| left.0.cmp(&right.0));
    matched_manifests.dedup_by(|right, left| {
        if left.0 == right.0 {
            left.1 |= right.1;
            true
        } else {
            false
        }
    });

    // Pin an open handle to `root` when possible so ordinary member reads
    // enforce kernel-level no-follow containment even if an ancestor directory
    // is swapped to a symlink between traversal and manifest open. When an
    // ancestor above `root` itself contains a symlink (e.g. `/var` -> `/private/var`
    // on macOS), canonicalize `root` once so the workspace root handle still pins.
    let canonical_root = std::sync::OnceLock::<PathBuf>::new();
    let root_canon = || {
        canonical_root
            .get_or_init(|| root.canonicalize().unwrap_or_else(|_| root.to_path_buf()))
            .as_path()
    };
    let open_root = open_directory_nofollow(root)
        .or_else(|_| open_directory_nofollow(root_canon()))
        .ok();

    let mut verified_paths = Vec::with_capacity(matched_manifests.len());
    for (pkg_json_path, needs_canonical) in matched_manifests {
        let member_dir = pkg_json_path.parent().unwrap_or(&pkg_json_path);
        let must_canonicalize = needs_canonical || open_root.is_none();
        if must_canonicalize {
            let canonical_match = pkg_json_path
                .canonicalize()
                .unwrap_or_else(|_| pkg_json_path.clone());
            if !canonical_match.starts_with(root_canon()) {
                tracing::warn!(
                    matched = %pkg_json_path.display(),
                    canonical = %canonical_match.display(),
                    canonical_root = %root_canon().display(),
                    "skipping workspace member outside project root"
                );
                if let Some((symlink_rel, target)) = find_first_symlink_ancestor(root, member_dir) {
                    skipped_symlinks.push(SkippedMemberSymlink {
                        path: posix_relative_string(&symlink_rel),
                        target,
                    });
                }
                continue;
            }
        }
        if let Ok(rel_member_dir) = member_dir.strip_prefix(root) {
            reject_backslash_in_member_relative_path(rel_member_dir)?;
        }
        verified_paths.push((pkg_json_path, must_canonicalize));
    }

    skipped_symlinks.sort();
    skipped_symlinks.dedup();
    let members =
        read_workspace_members(root, open_root.as_ref(), &canonical_root, verified_paths)?;
    Ok((members, skipped_symlinks))
}

/// Inspect why `open_relative_directory_strict` failed: returns `true` when an
/// ancestor or leaf component is a symlink/reparse point or non-directory (so
/// the caller should verify canonical containment rather than failing as an I/O
/// error). Genuine errors like `EACCES` or `EMFILE` return `false`.
fn relative_path_has_link_or_non_dir(root: &cap_std::fs::Dir, relative: &Path) -> bool {
    use cap_fs_ext::DirExt as _;

    let Ok(mut directory) = root.try_clone() else {
        return false;
    };
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            continue;
        };
        match directory.symlink_metadata(name) {
            Ok(meta) if metadata_is_link_or_reparse(&meta) || !meta.is_dir() => return true,
            Ok(_) => match directory.open_dir_nofollow(name) {
                Ok(child) => directory = child,
                Err(_) => return false,
            },
            Err(_) => return false,
        }
    }
    false
}

fn open_relative_directory_strict(
    root: &cap_std::fs::Dir,
    relative: &Path,
) -> Result<cap_std::fs::Dir, std::io::Error> {
    use cap_fs_ext::DirExt as _;

    let mut directory = root.try_clone()?;
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            continue;
        };
        directory = directory.open_dir_nofollow(name)?;
    }
    Ok(directory)
}

fn read_workspace_member(
    root: &Path,
    open_root: Option<&cap_std::fs::Dir>,
    canonical_root: &std::sync::OnceLock<PathBuf>,
    pkg_json_path: &Path,
    allow_symlink_in_root: bool,
) -> Result<Option<WorkspaceMember>, WorkspaceError> {
    let member_dir = pkg_json_path
        .parent()
        .expect("workspace manifest has a parent")
        .to_path_buf();
    if !allow_symlink_in_root
        && let Some(root_dir) = open_root
        && let Ok(relative_member_dir) = member_dir.strip_prefix(root)
    {
        match open_relative_directory_strict(root_dir, relative_member_dir) {
            Ok(directory) => {
                match read_package_json_from_open_dir(
                    &directory,
                    Path::new("package.json"),
                    pkg_json_path,
                ) {
                    Ok(package) => {
                        return Ok(Some(WorkspaceMember {
                            path: member_dir,
                            package,
                        }));
                    }
                    Err(WorkspaceError::Io(io_msg)) => {
                        match directory.symlink_metadata("package.json") {
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                                return Ok(None);
                            }
                            Ok(meta) if metadata_is_link_or_reparse(&meta) => {
                                // Manifest was concurrently swapped to a symlink; verify
                                // containment through `root_dir` below.
                            }
                            _ => return Err(WorkspaceError::Io(io_msg)),
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error)
                if error.kind() == std::io::ErrorKind::NotADirectory
                    || relative_path_has_link_or_non_dir(root_dir, relative_member_dir) =>
            {
                // Concurrent swap to a symlink or non-directory; verify containment
                // through `root_dir` below.
            }
            Err(error) => {
                return Err(WorkspaceError::Io(format!(
                    "failed to open workspace directory {} safely: {error}",
                    relative_member_dir.display()
                )));
            }
        }
        let root_canon = canonical_root
            .get_or_init(|| root.canonicalize().unwrap_or_else(|_| root.to_path_buf()));
        let canonical_match = match pkg_json_path.canonicalize() {
            Ok(canonical) => canonical,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(WorkspaceError::Io(format!(
                    "failed to inspect {}: {error}",
                    pkg_json_path.display()
                )));
            }
        };
        let Ok(canonical_rel) = canonical_match.strip_prefix(root_canon) else {
            tracing::warn!(
                matched = %pkg_json_path.display(),
                canonical = %canonical_match.display(),
                canonical_root = %root_canon.display(),
                "skipping workspace member outside project root after concurrent filesystem change"
            );
            return Ok(None);
        };
        let Some(canonical_file) = canonical_rel.file_name() else {
            return Ok(None);
        };
        let canonical_parent = canonical_rel.parent().unwrap_or(Path::new(""));
        let Some(directory) = open_relative_directory(root_dir, canonical_parent)? else {
            return Ok(None);
        };
        let package =
            read_package_json_from_open_dir(&directory, Path::new(canonical_file), pkg_json_path)?;
        return Ok(Some(WorkspaceMember {
            path: member_dir,
            package,
        }));
    }
    let package = read_package_json(pkg_json_path)?;
    Ok(Some(WorkspaceMember {
        path: member_dir,
        package,
    }))
}

fn read_workspace_members(
    root: &Path,
    open_root: Option<&cap_std::fs::Dir>,
    canonical_root: &std::sync::OnceLock<PathBuf>,
    manifest_paths: Vec<(PathBuf, bool)>,
) -> Result<Vec<WorkspaceMember>, WorkspaceError> {
    const PARALLEL_MANIFEST_THRESHOLD: usize = 16;
    if manifest_paths.len() < PARALLEL_MANIFEST_THRESHOLD {
        let mut members = Vec::with_capacity(manifest_paths.len());
        for (path, allow_symlink) in &manifest_paths {
            if let Some(member) =
                read_workspace_member(root, open_root, canonical_root, path, *allow_symlink)?
            {
                members.push(member);
            }
        }
        return Ok(members);
    }
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(4)
        .min(manifest_paths.len());
    if workers <= 1 {
        let mut members = Vec::with_capacity(manifest_paths.len());
        for (path, allow_symlink) in &manifest_paths {
            if let Some(member) =
                read_workspace_member(root, open_root, canonical_root, path, *allow_symlink)?
            {
                members.push(member);
            }
        }
        return Ok(members);
    }
    let chunk_size = manifest_paths.len().div_ceil(workers);
    let mut members = Vec::with_capacity(manifest_paths.len());
    std::thread::scope(|scope| {
        let handles: Vec<_> = manifest_paths
            .chunks(chunk_size)
            .map(|chunk| {
                scope.spawn(move || {
                    let mut local = Vec::with_capacity(chunk.len());
                    for (path, allow_symlink) in chunk {
                        if let Some(member) = read_workspace_member(
                            root,
                            open_root,
                            canonical_root,
                            path,
                            *allow_symlink,
                        )? {
                            local.push(member);
                        }
                    }
                    Ok::<Vec<WorkspaceMember>, WorkspaceError>(local)
                })
            })
            .collect();
        for handle in handles {
            let chunk_members = handle.join().expect("workspace manifest reader panicked")?;
            members.extend(chunk_members);
        }
        Ok(members)
    })
}

#[inline]
fn more_depth_needed(previous: Option<usize>, needed: Option<usize>) -> bool {
    match (previous, needed) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(prev), Some(next)) => next > prev,
    }
}

#[inline]
fn path_is_link_or_reparse(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;

        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

/// On Windows, distinguishes actual symlink (`IO_REPARSE_TAG_SYMLINK`) and
/// junction/mount-point (`IO_REPARSE_TAG_MOUNT_POINT`) reparse points from
/// non-link reparse points such as cloud placeholders.
fn path_is_symlink_or_junction(path: &Path, metadata: &std::fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;

        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return std::fs::read_link(path).is_ok();
        }
        false
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

fn inspect_scan_root(root: &Path, scan_root: &Path) -> Result<Option<bool>, WorkspaceError> {
    let mut skipped = Vec::new();
    inspect_scan_root_with_skipped(root, scan_root, &mut skipped)
}

fn inspect_scan_root_with_skipped(
    root: &Path,
    scan_root: &Path,
    skipped: &mut Vec<SkippedMemberSymlink>,
) -> Result<Option<bool>, WorkspaceError> {
    let relative = scan_root.strip_prefix(root).unwrap_or(Path::new(""));
    let mut has_normal_components = false;
    let mut has_symlink = false;
    let mut prefix = root.to_path_buf();
    let mut rel_prefix = PathBuf::new();
    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        let std::path::Component::Normal(part) = component else {
            continue;
        };
        has_normal_components = true;
        prefix.push(part);
        rel_prefix.push(part);
        let is_last = components
            .peek()
            .is_none_or(|next| !matches!(next, std::path::Component::Normal(_)));
        match std::fs::symlink_metadata(&prefix) {
            Ok(metadata) => {
                if path_is_symlink_or_junction(&prefix, &metadata) {
                    if is_last {
                        if symlink_points_to_dir_or_dangling(&prefix) {
                            skipped.push(SkippedMemberSymlink {
                                path: posix_relative_string(&rel_prefix),
                                target: symlink_target_display(&prefix),
                            });
                        }
                        return Ok(None);
                    }
                    has_symlink = true;
                } else if !metadata.file_type().is_dir() {
                    return Ok(None);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(WorkspaceError::Io(format!(
                    "failed to inspect {}: {error}",
                    prefix.display()
                )));
            }
        }
    }
    if !has_normal_components {
        match std::fs::symlink_metadata(scan_root) {
            Ok(metadata) if metadata.file_type().is_dir() && !metadata.file_type().is_symlink() => {
                if path_is_symlink_or_junction(scan_root, &metadata) {
                    has_symlink = true;
                }
            }
            Ok(_) => return Ok(None),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(WorkspaceError::Io(format!(
                    "failed to inspect {}: {error}",
                    scan_root.display()
                )));
            }
        }
    }
    Ok(Some(has_symlink))
}

fn path_contains_node_modules(relative: &Path) -> bool {
    relative
        .components()
        .any(|component| matches!(component, std::path::Component::Normal(part) if part == "node_modules"))
}

fn inclusion_is_traversal_eligible(
    inclusion: &WorkspaceGlob,
    directory: &Path,
    depth: usize,
) -> bool {
    if inclusion
        .max_depth
        .is_some_and(|max_depth| depth > max_depth)
    {
        return false;
    }
    let Ok(below_scan_root) = directory.strip_prefix(&inclusion.scan_root) else {
        return false;
    };
    !path_contains_node_modules(below_scan_root)
}

fn is_missing_or_not_dir_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

fn push_manifest_if_present(
    directory: &Path,
    dir_has_symlink: bool,
    manifests: &mut Vec<(PathBuf, bool)>,
) -> Result<(), WorkspaceError> {
    let manifest = directory.join("package.json");
    match std::fs::symlink_metadata(&manifest) {
        Ok(metadata) if metadata.file_type().is_file() && !path_is_link_or_reparse(&metadata) => {
            manifests.push((manifest, dir_has_symlink));
            Ok(())
        }
        Ok(metadata) if path_is_link_or_reparse(&metadata) => match std::fs::metadata(&manifest) {
            Ok(target_meta) if target_meta.is_file() => {
                manifests.push((manifest, true));
                Ok(())
            }
            Ok(_) => Ok(()),
            Err(error) if is_missing_or_not_dir_error(&error) => Ok(()),
            Err(error) => Err(WorkspaceError::Io(format!(
                "failed to inspect {}: {error}",
                manifest.display()
            ))),
        },
        Ok(_) => Ok(()),
        Err(error) if is_missing_or_not_dir_error(&error) => Ok(()),
        Err(error) => Err(WorkspaceError::Io(format!(
            "failed to inspect {}: {error}",
            manifest.display()
        ))),
    }
}

fn collect_member_manifest_paths_with_stat(
    root: &Path,
    inclusions: &[WorkspaceGlob],
    exclusions: &[WorkspaceGlob],
    stat_manifest: bool,
) -> Result<Vec<(PathBuf, bool)>, WorkspaceError> {
    collect_member_manifest_paths_with_stat_and_skipped(root, inclusions, exclusions, stat_manifest)
        .map(|(manifests, _)| manifests)
}

type CollectedMemberManifests = (Vec<(PathBuf, bool)>, Vec<SkippedMemberSymlink>);

fn collect_member_manifest_paths_with_stat_and_skipped(
    root: &Path,
    inclusions: &[WorkspaceGlob],
    exclusions: &[WorkspaceGlob],
    stat_manifest: bool,
) -> Result<CollectedMemberManifests, WorkspaceError> {
    if inclusions.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let match_options = glob::MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: false,
    };

    let mut literal_exclusions: HashSet<&Path> = HashSet::new();
    let mut wildcard_exclusions: Vec<&WorkspaceGlob> = Vec::new();
    for exclusion in exclusions {
        if exclusion.max_depth == Some(exclusion.scan_root_depth) {
            if let Ok(rel) = exclusion.scan_root.strip_prefix(root) {
                literal_exclusions.insert(rel);
            }
        } else {
            wildcard_exclusions.push(exclusion);
        }
    }
    let is_excluded = |relative: &Path| -> bool {
        literal_exclusions.contains(relative)
            || wildcard_exclusions
                .iter()
                .any(|exclusion| exclusion.matches_directory(relative, match_options))
    };

    let mut literal_inclusions: Vec<&WorkspaceGlob> = Vec::new();
    let mut wildcard_inclusions: Vec<&WorkspaceGlob> = Vec::new();
    for inclusion in inclusions {
        if inclusion.max_depth == Some(inclusion.scan_root_depth) {
            literal_inclusions.push(inclusion);
        } else {
            wildcard_inclusions.push(inclusion);
        }
    }

    let mut manifests = Vec::new();
    let mut skipped_symlinks = Vec::new();

    // Evaluate exact literal inclusions directly in O(1) each with zero
    // cross-inclusion matching or directory-traversal state.
    if !literal_inclusions.is_empty() {
        let mut seen_literals: HashSet<&Path> = HashSet::with_capacity(literal_inclusions.len());
        for inclusion in literal_inclusions {
            if !seen_literals.insert(inclusion.scan_root.as_path()) {
                continue;
            }
            let Ok(relative) = inclusion.scan_root.strip_prefix(root) else {
                continue;
            };
            // The workspace root itself (e.g. `"."`) is never a member package.
            if relative.as_os_str().is_empty() || is_excluded(relative) {
                continue;
            }
            if let Some(dir_has_symlink) =
                inspect_scan_root_with_skipped(root, &inclusion.scan_root, &mut skipped_symlinks)?
            {
                if stat_manifest {
                    push_manifest_if_present(
                        &inclusion.scan_root,
                        dir_has_symlink,
                        &mut manifests,
                    )?;
                } else {
                    manifests.push((inclusion.scan_root.join("package.json"), dir_has_symlink));
                }
            }
        }
    }

    if wildcard_inclusions.is_empty() {
        return Ok((manifests, skipped_symlinks));
    }

    // Traverse shallower and deeper/unbounded wildcard roots first so overlapping
    // wildcard globs reuse earlier walks without re-reading the same trees.
    wildcard_inclusions.sort_by_key(|inclusion| {
        (
            inclusion.scan_root_depth,
            inclusion.max_depth.is_some(),
            std::cmp::Reverse(inclusion.max_depth.unwrap_or(0)),
        )
    });

    // Index wildcard inclusions by scan root in O(N) memory and detect overlapping
    // roots in O(U * depth) without materializing quadratic peer lists. Disjoint
    // walks retain zero non-manifest directory paths in `visited`.
    let mut roots_to_indices: HashMap<&Path, Vec<usize>> =
        HashMap::with_capacity(wildcard_inclusions.len());
    for (idx, inclusion) in wildcard_inclusions.iter().enumerate() {
        roots_to_indices
            .entry(inclusion.scan_root.as_path())
            .or_default()
            .push(idx);
    }
    let mut overlapping_roots: HashSet<&Path> = HashSet::new();
    for (&scan_root, indices) in &roots_to_indices {
        if indices.len() > 1 {
            overlapping_roots.insert(scan_root);
        }
        let mut cursor = scan_root;
        while cursor != root {
            if cursor
                .file_name()
                .is_some_and(|name| name == "node_modules")
            {
                break;
            }
            let Some(parent) = cursor.parent() else {
                break;
            };
            if parent.strip_prefix(root).is_err() {
                break;
            }
            if roots_to_indices.contains_key(parent) {
                overlapping_roots.insert(scan_root);
                overlapping_roots.insert(parent);
            }
            cursor = parent;
        }
    }

    let mut visited: HashMap<PathBuf, Option<usize>> = HashMap::new();
    let mut scan_root_status: HashMap<&Path, Option<bool>> =
        HashMap::with_capacity(roots_to_indices.len());
    let mut pending: Vec<(PathBuf, usize, Option<usize>, bool)> = Vec::new();

    for inclusion in wildcard_inclusions.iter().copied() {
        let track_visited = overlapping_roots.contains(inclusion.scan_root.as_path());
        let remaining = inclusion
            .max_depth
            .map(|max_depth| max_depth.saturating_sub(inclusion.scan_root_depth));
        if track_visited
            && visited
                .get(&inclusion.scan_root)
                .is_some_and(|prev| !more_depth_needed(*prev, remaining))
        {
            continue;
        }
        let has_symlink = match scan_root_status.get(inclusion.scan_root.as_path()) {
            Some(status) => *status,
            None => {
                let status = inspect_scan_root_with_skipped(
                    root,
                    &inclusion.scan_root,
                    &mut skipped_symlinks,
                )?;
                scan_root_status.insert(inclusion.scan_root.as_path(), status);
                status
            }
        };
        let Some(scan_root_has_symlink) = has_symlink else {
            continue;
        };

        pending.push((
            inclusion.scan_root.clone(),
            inclusion.scan_root_depth,
            remaining,
            scan_root_has_symlink,
        ));
        while let Some((directory, depth, remaining, dir_has_symlink)) = pending.pop() {
            let (already_seen, should_descend) = if track_visited {
                match visited.get_mut(&directory) {
                    Some(prev_remaining) => {
                        if more_depth_needed(*prev_remaining, remaining) {
                            *prev_remaining = remaining;
                            (true, remaining != Some(0))
                        } else {
                            continue;
                        }
                    }
                    None => {
                        visited.insert(directory.clone(), remaining);
                        (false, remaining != Some(0))
                    }
                }
            } else {
                (false, remaining != Some(0))
            };

            if !already_seen {
                let relative = directory.strip_prefix(root).unwrap_or(&directory);
                if !relative.as_os_str().is_empty() {
                    let matched = if track_visited {
                        // Any wildcard inclusion eligible to match `directory` has its
                        // `scan_root` equal to `directory` or an ancestor up to `root`
                        // without crossing `node_modules`.
                        let mut any_match = false;
                        let mut cursor = directory.as_path();
                        loop {
                            if let Some(indices) = roots_to_indices.get(cursor)
                                && indices.iter().any(|&idx| {
                                    let candidate = wildcard_inclusions[idx];
                                    inclusion_is_traversal_eligible(candidate, &directory, depth)
                                        && candidate.matches_directory(relative, match_options)
                                })
                            {
                                any_match = true;
                                break;
                            }
                            if cursor == root
                                || cursor
                                    .file_name()
                                    .is_some_and(|name| name == "node_modules")
                            {
                                break;
                            }
                            let Some(parent) = cursor.parent() else {
                                break;
                            };
                            if parent.strip_prefix(root).is_err() {
                                break;
                            }
                            cursor = parent;
                        }
                        any_match
                    } else {
                        inclusion_is_traversal_eligible(inclusion, &directory, depth)
                            && inclusion.matches_directory(relative, match_options)
                    };
                    if matched && !is_excluded(relative) {
                        if stat_manifest {
                            push_manifest_if_present(&directory, dir_has_symlink, &mut manifests)?;
                        } else {
                            manifests.push((directory.join("package.json"), dir_has_symlink));
                        }
                    }
                }
            }

            if !should_descend {
                continue;
            }
            let next_remaining = remaining.map(|rem| rem - 1);
            let next_depth = depth + 1;
            let entries = std::fs::read_dir(&directory).map_err(|error| {
                WorkspaceError::Io(format!("failed to read {}: {error}", directory.display()))
            })?;
            for entry in entries {
                let entry = entry.map_err(|error| {
                    WorkspaceError::Io(format!("failed to read {}: {error}", directory.display()))
                })?;
                let file_type = entry.file_type().map_err(|error| {
                    WorkspaceError::Io(format!(
                        "failed to inspect {}: {error}",
                        entry.path().display()
                    ))
                })?;
                let entry_meta = {
                    #[cfg(windows)]
                    {
                        entry.metadata().ok()
                    }
                    #[cfg(not(windows))]
                    {
                        None::<std::fs::Metadata>
                    }
                };
                let is_symlink_entry = file_type.is_symlink() || {
                    #[cfg(windows)]
                    {
                        entry_meta.as_ref().is_some_and(|metadata| {
                            path_is_symlink_or_junction(&entry.path(), metadata)
                        })
                    }
                    #[cfg(not(windows))]
                    {
                        let _ = &entry_meta;
                        false
                    }
                };
                if is_symlink_entry && entry.file_name() != "node_modules" {
                    let child_path = entry.path();
                    if let Ok(child_rel) = child_path.strip_prefix(root)
                        && !is_excluded(child_rel)
                        && wildcard_inclusions
                            .iter()
                            .any(|inc| inc.matches_directory(child_rel, match_options))
                        && symlink_points_to_dir_or_dangling(&child_path)
                    {
                        skipped_symlinks.push(SkippedMemberSymlink {
                            path: posix_relative_string(child_rel),
                            target: symlink_target_display(&child_path),
                        });
                    }
                    continue;
                }
                if file_type.is_dir() && entry.file_name() != "node_modules" {
                    let child_path = entry.path();
                    #[cfg(windows)]
                    let child_has_symlink = dir_has_symlink
                        || entry_meta.as_ref().is_none_or(|metadata| {
                            path_is_symlink_or_junction(&child_path, metadata)
                        });
                    #[cfg(not(windows))]
                    let child_has_symlink = dir_has_symlink;
                    pending.push((child_path, next_depth, next_remaining, child_has_symlink));
                }
            }
        }
    }

    Ok((manifests, skipped_symlinks))
}

fn retain_workspace_scan_path(path: &Path, bytes: &mut usize) -> Result<(), WorkspaceError> {
    *bytes = bytes.saturating_add(path.as_os_str().as_encoded_bytes().len());
    if *bytes > lpm_common::CONFIG_FILE_SIZE_CAP_BYTES as usize {
        return Err(WorkspaceError::Parse(
            "workspace scan exceeds the 16 MiB path budget".into(),
        ));
    }
    Ok(())
}

fn discover_member_paths_from_open_root(
    root_path: &Path,
    root_dir: &cap_std::fs::Dir,
    inclusions: &[WorkspaceGlob],
    exclusions: &[WorkspaceGlob],
) -> Result<WorkspaceMemberScan, WorkspaceError> {
    discover_member_paths_from_open_root_with_options(
        root_path, root_dir, inclusions, exclusions, false,
    )
}

fn discover_member_paths_from_open_root_with_options(
    root_path: &Path,
    root_dir: &cap_std::fs::Dir,
    inclusions: &[WorkspaceGlob],
    exclusions: &[WorkspaceGlob],
    capture_dir_generations: bool,
) -> Result<WorkspaceMemberScan, WorkspaceError> {
    let mut inspected_entries = 0usize;
    let mut retained_path_bytes = 0usize;
    let mut members = std::collections::BTreeSet::new();
    let mut directories = std::collections::BTreeSet::new();
    let mut absent_scan_roots = std::collections::BTreeSet::new();
    let mut dir_generations = HashMap::new();
    let root_generation = if capture_dir_generations {
        Some(capture_open_dir_generation(root_dir, Path::new(""))?)
    } else {
        None
    };
    let mut skipped_member_symlinks: Vec<SkippedMemberSymlink> = Vec::new();
    let match_options = glob::MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: false,
    };
    for inclusion in inclusions {
        let scan_relative = inclusion
            .scan_root
            .strip_prefix(root_path)
            .map_err(|_| {
                WorkspaceError::Parse(format!(
                    "workspace scan root {} is outside {}",
                    inclusion.scan_root.display(),
                    root_path.display()
                ))
            })?
            .to_path_buf();
        let scan_open = if capture_dir_generations {
            open_relative_directory_capturing_ancestors_recording_symlink(
                root_path,
                root_dir,
                &scan_relative,
                &mut dir_generations,
                &mut skipped_member_symlinks,
            )?
        } else {
            open_relative_directory_recording_symlink(
                root_path,
                root_dir,
                &scan_relative,
                &mut skipped_member_symlinks,
            )?
        };
        let Some(scan_dir) = scan_open else {
            if !scan_relative.as_os_str().is_empty() {
                let scan_rel = posix_relative_string(&scan_relative);
                if let Some(skipped) = skipped_member_symlinks.iter().find(|s| {
                    scan_rel == s.path
                        || scan_rel
                            .strip_prefix(s.path.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                }) {
                    let parent = match skipped.path.rsplit_once('/') {
                        Some((prefix, _)) => prefix
                            .split('/')
                            .fold(PathBuf::new(), |acc, seg| acc.join(seg)),
                        None => PathBuf::new(),
                    };
                    retain_workspace_scan_path(&parent, &mut retained_path_bytes)?;
                    directories.insert(parent.clone());
                    if let Some(root_gen) = root_generation.as_ref()
                        && parent.as_os_str().is_empty()
                    {
                        dir_generations
                            .entry(parent)
                            .or_insert_with(|| root_gen.clone());
                    }
                } else {
                    retain_workspace_scan_path(&scan_relative, &mut retained_path_bytes)?;
                    absent_scan_roots.insert(scan_relative);
                }
            }
            continue;
        };
        let mut parent_cache = OpenParentDirCache::default();
        let mut pending: Vec<(PathBuf, usize, Option<cap_std::fs::Dir>)> =
            vec![(scan_relative, inclusion.scan_root_depth, Some(scan_dir))];
        while let Some((relative, depth, open_dir)) = pending.pop() {
            let directory = match open_dir {
                Some(dir) => dir,
                None => {
                    let Some(dir) = parent_cache.open_dir_cached(root_dir, &relative)? else {
                        continue;
                    };
                    dir
                }
            };
            retain_workspace_scan_path(&relative, &mut retained_path_bytes)?;
            directories.insert(relative.clone());
            if capture_dir_generations && !dir_generations.contains_key(&relative) {
                dir_generations.insert(
                    relative.clone(),
                    capture_open_dir_generation(&directory, &relative)?,
                );
            }
            if !relative.as_os_str().is_empty()
                && inclusion.matches_directory(&relative, match_options)
                && !exclusions
                    .iter()
                    .any(|exclusion| exclusion.matches_relative_directory(&relative))
            {
                let display_path = root_path.join(&relative).join("package.json");
                match directory.symlink_metadata("package.json") {
                    Ok(metadata)
                        if metadata.is_file() && !metadata_is_link_or_reparse(&metadata) =>
                    {
                        reject_backslash_in_member_relative_path(&relative)?;
                        retain_workspace_scan_path(&relative, &mut retained_path_bytes)?;
                        members.insert(relative.clone());
                    }
                    Ok(_) => {
                        return Err(WorkspaceError::Io(format!(
                            "workspace manifest {} is not a safe regular file",
                            display_path.display()
                        )));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(WorkspaceError::Io(format!(
                            "failed to inspect {}: {error}",
                            display_path.display()
                        )));
                    }
                }
            }
            if inclusion
                .max_depth
                .is_some_and(|max_depth| depth >= max_depth)
            {
                continue;
            }
            let entries = directory.entries().map_err(|error| {
                WorkspaceError::Io(format!(
                    "failed to read {}: {error}",
                    root_path.join(&relative).display()
                ))
            })?;
            for entry in entries {
                inspected_entries += 1;
                if inspected_entries > 100_000 {
                    return Err(WorkspaceError::Parse(
                        "workspace scan exceeds the directory entry limit of 100000".into(),
                    ));
                }
                let entry = entry.map_err(|error| {
                    WorkspaceError::Io(format!(
                        "failed to read {}: {error}",
                        root_path.join(&relative).display()
                    ))
                })?;
                let name = entry.file_name();
                if name == "node_modules" {
                    continue;
                }
                // Fast-path via readdir `d_type` skips `lstat` on every regular
                // file; Windows reparse points and unknown d_types still stat.
                let file_type = entry.file_type().ok();
                if file_type.is_some_and(|ft| ft.is_file()) {
                    continue;
                }
                if file_type.is_some_and(|ft| ft.is_symlink()) {
                    let child = relative.join(&name);
                    if inclusion.matches_directory(&child, match_options)
                        && !exclusions
                            .iter()
                            .any(|exclusion| exclusion.matches_relative_directory(&child))
                        && symlink_points_to_dir_or_dangling(&root_path.join(&child))
                    {
                        skipped_member_symlinks.push(SkippedMemberSymlink {
                            path: posix_relative_string(&child),
                            target: symlink_target_display(&root_path.join(&child)),
                        });
                    }
                    continue;
                }
                #[cfg(not(windows))]
                let is_known_real_dir = file_type.is_some_and(|ft| ft.is_dir() && !ft.is_symlink());
                #[cfg(windows)]
                let is_known_real_dir = false;

                if !is_known_real_dir {
                    let metadata =
                        directory
                            .symlink_metadata(Path::new(&name))
                            .map_err(|error| {
                                WorkspaceError::Io(format!(
                                    "failed to inspect {}: {error}",
                                    root_path.join(&relative).join(&name).display()
                                ))
                            })?;
                    if metadata_is_link_or_reparse(&metadata) {
                        let child = relative.join(&name);
                        if inclusion.matches_directory(&child, match_options)
                            && !exclusions
                                .iter()
                                .any(|exclusion| exclusion.matches_relative_directory(&child))
                            && symlink_points_to_dir_or_dangling(&root_path.join(&child))
                        {
                            skipped_member_symlinks.push(SkippedMemberSymlink {
                                path: posix_relative_string(&child),
                                target: symlink_target_display(&root_path.join(&child)),
                            });
                        }
                        continue;
                    }
                    if !metadata.is_dir() {
                        continue;
                    }
                }
                let child = relative.join(name);
                retain_workspace_scan_path(&child, &mut retained_path_bytes)?;
                pending.push((child, depth + 1, None));
            }
        }
    }
    skipped_member_symlinks.sort();
    skipped_member_symlinks.dedup();
    Ok(WorkspaceMemberScan {
        member_paths: members.into_iter().collect(),
        directory_paths: directories.into_iter().collect(),
        absent_scan_roots: absent_scan_roots.into_iter().collect(),
        dir_generations,
        skipped_member_symlinks,
    })
}

fn open_relative_directory_capturing_ancestors_recording_symlink(
    root_path: &Path,
    root: &cap_std::fs::Dir,
    relative: &Path,
    dir_generations: &mut HashMap<PathBuf, WorkspaceMetadataGeneration>,
    skipped: &mut Vec<SkippedMemberSymlink>,
) -> Result<Option<cap_std::fs::Dir>, WorkspaceError> {
    use cap_fs_ext::DirExt as _;

    let mut directory = root.try_clone().map_err(|error| {
        WorkspaceError::Io(format!("failed to clone workspace root handle: {error}"))
    })?;
    let mut current_rel = PathBuf::new();
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            continue;
        };
        if !current_rel.as_os_str().is_empty() && !dir_generations.contains_key(&current_rel) {
            dir_generations.insert(
                current_rel.clone(),
                capture_open_dir_generation(&directory, &current_rel)?,
            );
        }
        match directory.open_dir_nofollow(name) {
            Ok(child) => {
                current_rel.push(name);
                directory = child;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                if directory
                    .symlink_metadata(name)
                    .is_ok_and(|meta| metadata_is_link_or_reparse(&meta))
                {
                    let mut symlink_rel = current_rel.clone();
                    symlink_rel.push(name);
                    let full_path = root_path.join(&symlink_rel);
                    if symlink_points_to_dir_or_dangling(&full_path) {
                        skipped.push(SkippedMemberSymlink {
                            path: posix_relative_string(&symlink_rel),
                            target: symlink_target_display(&full_path),
                        });
                    }
                    return Ok(None);
                }
                return Err(WorkspaceError::Io(format!(
                    "failed to open workspace directory {} safely: {error}",
                    relative.display()
                )));
            }
        }
    }
    Ok(Some(directory))
}

fn open_relative_directory_recording_symlink(
    root_path: &Path,
    root: &cap_std::fs::Dir,
    relative: &Path,
    skipped: &mut Vec<SkippedMemberSymlink>,
) -> Result<Option<cap_std::fs::Dir>, WorkspaceError> {
    use cap_fs_ext::DirExt as _;

    let mut directory = root.try_clone().map_err(|error| {
        WorkspaceError::Io(format!("failed to clone workspace root handle: {error}"))
    })?;
    let mut current_rel = PathBuf::new();
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            continue;
        };
        match directory.open_dir_nofollow(name) {
            Ok(child) => {
                current_rel.push(name);
                directory = child;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                if directory
                    .symlink_metadata(name)
                    .is_ok_and(|meta| metadata_is_link_or_reparse(&meta))
                {
                    let mut symlink_rel = current_rel.clone();
                    symlink_rel.push(name);
                    let full_path = root_path.join(&symlink_rel);
                    if symlink_points_to_dir_or_dangling(&full_path) {
                        skipped.push(SkippedMemberSymlink {
                            path: posix_relative_string(&symlink_rel),
                            target: symlink_target_display(&full_path),
                        });
                    }
                    return Ok(None);
                }
                return Err(WorkspaceError::Io(format!(
                    "failed to open workspace directory {} safely: {error}",
                    relative.display()
                )));
            }
        }
    }
    Ok(Some(directory))
}

fn open_relative_directory(
    root: &cap_std::fs::Dir,
    relative: &Path,
) -> Result<Option<cap_std::fs::Dir>, WorkspaceError> {
    use cap_fs_ext::DirExt as _;

    let mut directory = root.try_clone().map_err(|error| {
        WorkspaceError::Io(format!("failed to clone workspace root handle: {error}"))
    })?;
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            continue;
        };
        match directory.open_dir_nofollow(name) {
            Ok(child) => directory = child,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(WorkspaceError::Io(format!(
                    "failed to open workspace directory {} safely: {error}",
                    relative.display()
                )));
            }
        }
    }
    Ok(Some(directory))
}

#[cfg(windows)]
fn metadata_is_link_or_reparse(metadata: &cap_std::fs::Metadata) -> bool {
    use cap_std::fs::MetadataExt as _;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn metadata_is_link_or_reparse(metadata: &cap_std::fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

struct WorkspaceGlob {
    pattern: glob::Pattern,
    scan_root: PathBuf,
    scan_root_depth: usize,
    max_depth: Option<usize>,
    needs_trailing_sep_fallback: bool,
}

impl WorkspaceGlob {
    fn compile(root: &Path, raw: &str) -> Result<Self, WorkspaceError> {
        validate_workspace_glob(raw)?;
        let mut normalized = PathBuf::new();
        for component in Path::new(raw).components() {
            if let std::path::Component::Normal(value) = component {
                normalized.push(value);
            }
        }
        if normalized.as_os_str().is_empty() {
            normalized.push(".");
        }
        let pattern = glob::Pattern::new(&normalized.to_string_lossy()).map_err(|error| {
            WorkspaceError::Parse(format!("invalid glob pattern '{raw}': {error}"))
        })?;
        let components: Vec<_> = normalized.components().collect();
        let literal_components = components
            .iter()
            .take_while(|component| !contains_glob_metacharacters(component.as_os_str()))
            .count();
        let mut scan_root = root.to_path_buf();
        for component in components.iter().take(literal_components) {
            scan_root.push(component.as_os_str());
        }
        let max_depth = components
            .iter()
            .all(|component| !component.as_os_str().to_string_lossy().contains("**"))
            .then_some(components.len());
        // With `require_literal_separator`, appending a trailing separator can only turn a
        // non-match into a match when the final normalized segment can match empty (`*`/`**`).
        let needs_trailing_sep_fallback = components.last().is_some_and(|component| {
            let text = component.as_os_str().to_string_lossy();
            !text.is_empty() && text.bytes().all(|byte| byte == b'*')
        });
        Ok(Self {
            pattern,
            scan_root,
            scan_root_depth: literal_components,
            max_depth,
            needs_trailing_sep_fallback,
        })
    }

    fn matches_directory(&self, relative: &Path, options: glob::MatchOptions) -> bool {
        if self.pattern.matches_path_with(relative, options) {
            return true;
        }
        if !self.needs_trailing_sep_fallback {
            return false;
        }
        let relative = relative.to_string_lossy();
        let mut with_separator = String::with_capacity(relative.len() + 1);
        with_separator.push_str(&relative);
        with_separator.push(std::path::MAIN_SEPARATOR);
        self.pattern.matches_with(&with_separator, options)
    }

    fn matches_relative_directory(&self, relative: &Path) -> bool {
        self.matches_directory(
            relative,
            glob::MatchOptions {
                case_sensitive: true,
                require_literal_separator: true,
                require_literal_leading_dot: false,
            },
        )
    }
}

fn contains_glob_metacharacters(component: &std::ffi::OsStr) -> bool {
    component
        .to_string_lossy()
        .bytes()
        .any(|byte| matches!(byte, b'*' | b'?' | b'['))
}

fn has_intermediate_non_member_package_json(
    start: &Path,
    root: &Path,
    members: &[WorkspaceMember],
) -> bool {
    let mut current = Some(start);

    while let Some(dir) = current {
        if dir == root {
            return false;
        }

        if dir.join("package.json").exists() && !members.iter().any(|member| member.path == dir) {
            return true;
        }

        current = dir.parent();
    }

    false
}

/// Collect all production dependencies across the workspace.
///
/// Merges root + member dependencies. For overlapping deps, the root's
/// version range takes precedence.
pub fn collect_all_dependencies(workspace: &Workspace) -> HashMap<String, String> {
    let mut all_deps: HashMap<String, String> = HashMap::new();

    // Members first (root overrides)
    for member in &workspace.members {
        for (name, range) in &member.package.dependencies {
            all_deps.insert(name.clone(), range.clone());
        }
    }

    // Root overrides members
    for (name, range) in &workspace.root_package.dependencies {
        all_deps.insert(name.clone(), range.clone());
    }

    all_deps
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn project_config_root_is_the_nearest_package_json_or_lpm_json() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        let nested = project.join("src/deep");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(project.join("lpm.json"), "{}").unwrap();

        assert_eq!(
            find_project_config_root(&nested, None),
            Some(project.clone())
        );

        std::fs::write(project.join("src/package.json"), "{}").unwrap();
        assert_eq!(
            find_project_config_root(&nested, None),
            Some(project.join("src"))
        );
    }

    #[test]
    fn project_config_root_never_reaches_the_home_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let nested = home.join("notes/drafts");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(home.join("package.json"), "{}").unwrap();

        assert_eq!(find_project_config_root(&nested, Some(&home)), None);
        assert_eq!(find_project_config_root(&home, Some(&home)), None);
    }

    /// A user home directory with its default `.lpm`, and a home that
    /// `LPM_HOME` names elsewhere.
    fn user_home_and_other_lpm_home(tmp: &Path) -> (PathBuf, lpm_common::LpmRoot) {
        let user_home = tmp.join("home");
        std::fs::create_dir_all(user_home.join(".lpm")).unwrap();
        let other = tmp.join("other-lpm-home");
        std::fs::create_dir_all(&other).unwrap();
        (user_home, lpm_common::LpmRoot::from_dir(other))
    }

    #[test]
    fn the_default_lpm_home_is_no_project_state_when_lpm_home_names_another() {
        let tmp = tempfile::tempdir().unwrap();
        let (user_home, other) = user_home_and_other_lpm_home(tmp.path());

        assert_eq!(
            lpm_home_at_project_state(&user_home, Some(&other), Some(&user_home)),
            Some(LpmHomeAtProjectState::Default)
        );
    }

    #[test]
    fn a_project_in_the_home_directory_keeps_its_state_in_the_default_lpm_home_when_lpm_home_names_another()
     {
        let tmp = tempfile::tempdir().unwrap();
        let (user_home, other) = user_home_and_other_lpm_home(tmp.path());
        std::fs::write(user_home.join("package.json"), "{}").unwrap();

        assert_eq!(
            lpm_home_at_project_state(&user_home, Some(&other), Some(&user_home)),
            None
        );
        std::fs::remove_file(user_home.join("package.json")).unwrap();
        std::fs::write(user_home.join("lpm.json"), "{}").unwrap();
        assert_eq!(
            lpm_home_at_project_state(&user_home, Some(&other), Some(&user_home)),
            None
        );
    }

    #[test]
    fn the_active_lpm_home_is_no_project_state_even_for_a_project_in_the_home_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let (user_home, _) = user_home_and_other_lpm_home(tmp.path());
        std::fs::write(user_home.join("package.json"), "{}").unwrap();
        let default = lpm_common::LpmRoot::from_dir(user_home.join(".lpm"));

        assert_eq!(
            lpm_home_at_project_state(&user_home, Some(&default), Some(&user_home)),
            Some(LpmHomeAtProjectState::Active)
        );
    }

    #[test]
    fn a_project_away_from_both_lpm_homes_keeps_its_own_state() {
        let tmp = tempfile::tempdir().unwrap();
        let (user_home, other) = user_home_and_other_lpm_home(tmp.path());
        let project = user_home.join("work/app");
        std::fs::create_dir_all(&project).unwrap();

        assert_eq!(
            lpm_home_at_project_state(&project, Some(&other), Some(&user_home)),
            None
        );
        assert_eq!(
            lpm_home_at_project_state(&project, Some(&other), None),
            None
        );
        assert_eq!(lpm_home_at_project_state(&user_home, None, None), None);
    }

    #[cfg(unix)]
    #[test]
    fn the_default_lpm_home_is_found_through_a_linked_home_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let (user_home, other) = user_home_and_other_lpm_home(tmp.path());
        let linked_home = tmp.path().join("linked-home");
        std::os::unix::fs::symlink(&user_home, &linked_home).unwrap();

        assert_eq!(
            lpm_home_at_project_state(&user_home, Some(&other), Some(&linked_home)),
            Some(LpmHomeAtProjectState::Default)
        );
        assert_eq!(
            lpm_home_at_project_state(&linked_home, Some(&other), Some(&user_home)),
            Some(LpmHomeAtProjectState::Default)
        );
    }

    /// `parent/package.json` around a home directory with an empty `work`
    /// directory and a package of its own.
    fn home_inside_a_project(tmp: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let parent = tmp.join("parent");
        let home = parent.join("home");
        std::fs::create_dir_all(home.join("work")).unwrap();
        std::fs::create_dir_all(home.join("package/src")).unwrap();
        std::fs::write(parent.join("package.json"), "{}").unwrap();
        std::fs::write(parent.join("lpm.json"), "{}").unwrap();
        std::fs::write(home.join("package/package.json"), "{}").unwrap();
        (parent, home.join("work"), home.join("package"))
    }

    #[test]
    fn package_root_stops_before_the_home_directory_and_finds_a_package_below_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (parent, work, package) = home_inside_a_project(tmp.path());
        let home = parent.join("home");

        assert_eq!(find_package_root(&work, Some(&home)), None);
        assert_eq!(
            find_package_root(&package.join("src"), Some(&home)),
            Some(package)
        );
        assert_eq!(find_package_root(&work, None), Some(parent));
    }

    #[cfg(unix)]
    #[test]
    fn the_home_boundary_holds_however_a_path_spells_the_home_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let (parent, work, package) = home_inside_a_project(tmp.path());
        // `HOME` names a link to the directory the walk passes through.
        let linked_home = tmp.path().join("linked-home");
        std::os::unix::fs::symlink(parent.join("home"), &linked_home).unwrap();

        assert_eq!(find_package_root(&work, Some(&linked_home)), None);
        assert_eq!(find_project_config_root(&work, Some(&linked_home)), None);
        assert_eq!(
            find_package_root(&package.join("src"), Some(&linked_home)),
            Some(package.clone())
        );
        assert_eq!(
            find_project_config_root(&package.join("src"), Some(&linked_home)),
            Some(package)
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_home_boundary_needs_no_read_access_to_the_home_directory() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let (parent, work, _) = home_inside_a_project(tmp.path());
        let home = parent.join("home");
        let linked_home = tmp.path().join("linked-home");
        std::os::unix::fs::symlink(&home, &linked_home).unwrap();
        // Searchable but not readable, as an account's home can be.
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o111)).unwrap();

        let package_root = find_package_root(&work, Some(&linked_home));
        let project_root = find_project_config_root(&work, Some(&linked_home));
        let same = is_same_directory(&home, &linked_home);
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(package_root, None);
        assert_eq!(project_root, None);
        assert!(same);
    }

    #[cfg(unix)]
    #[test]
    fn a_home_that_is_no_directory_doesn_t_hold_up_the_search() {
        let tmp = tempfile::tempdir().unwrap();
        let (parent, work, _) = home_inside_a_project(tmp.path());
        // A FIFO, which opening for reading waits on.
        let fifo = tmp.path().join("home-fifo");
        let path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);

        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(find_package_root(&work, Some(&fifo)));
        });

        let found = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the search waited on the FIFO");
        assert_eq!(found, Some(parent));
    }

    fn create_package_json(dir: &Path, content: &str) {
        fs::write(dir.join("package.json"), content).unwrap();
    }

    #[test]
    fn declared_members_combine_manifest_and_pnpm_patterns_with_exclusions() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        create_package_json(root, r#"{"workspaces":["packages/*"]}"#);
        fs::write(
            root.join("pnpm-workspace.yaml"),
            "packages:\n  - 'apps/*'\n  - '!packages/excluded'\n",
        )
        .unwrap();
        for member in ["packages/lib", "apps/web"] {
            fs::create_dir_all(root.join(member)).unwrap();
            create_package_json(&root.join(member), "{}");
            assert!(workspace_declares_member(root, &root.join(member)).unwrap());
        }
        fs::create_dir_all(root.join("packages/excluded")).unwrap();
        create_package_json(&root.join("packages/excluded"), "{}");
        for other in [
            "packages/excluded",
            "packages/export",
            "export",
            "apps/web/src",
            "",
        ] {
            assert!(!workspace_declares_member(root, &root.join(other)).unwrap());
        }
        assert!(!workspace_declares_member(&root.join("absent"), root).unwrap());
    }

    #[test]
    fn declared_members_report_invalid_root_configuration() {
        let directory = tempfile::tempdir().unwrap();
        create_package_json(directory.path(), "{");
        assert!(
            workspace_declares_member(directory.path(), &directory.path().join("app")).is_err()
        );
    }

    #[test]
    fn discover_no_workspace() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{"name": "single-package", "dependencies": {}}"#,
        );

        let result = discover_workspace(dir.path()).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn discover_npm_workspace() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "monorepo",
                "workspaces": ["packages/*"]
            }"#,
        );

        // Create a member package
        let member_dir = dir.path().join("packages/my-lib");
        fs::create_dir_all(&member_dir).unwrap();
        create_package_json(
            &member_dir,
            r#"{"name": "@lpm.dev/test.my-lib", "dependencies": {"react": "^19.0.0"}}"#,
        );

        let ws = discover_workspace(dir.path()).unwrap().unwrap();
        assert_eq!(ws.members.len(), 1);
        assert_eq!(
            ws.members[0].package.name.as_deref(),
            Some("@lpm.dev/test.my-lib")
        );
    }

    #[test]
    fn open_root_discovery_matches_workspace_members_and_catalogs() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "monorepo",
                "workspaces": ["packages/*", "!packages/private"],
                "catalogs": {"default": {"react": "^19.0.0"}}
            }"#,
        );
        for (path, name) in [("packages/app", "app"), ("packages/private", "private")] {
            let member = dir.path().join(path);
            fs::create_dir_all(&member).unwrap();
            create_package_json(
                &member,
                &format!(r#"{{"name":"{name}","version":"1.0.0"}}"#),
            );
        }
        let root =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();

        let workspace =
            discover_workspace_from_open_root(dir.path(), &root, &dir.path().join("packages/app"))
                .unwrap()
                .unwrap();

        assert_eq!(workspace.members.len(), 1);
        assert_eq!(workspace.members[0].package.name.as_deref(), Some("app"));
        assert_eq!(
            workspace.root_package.catalogs["default"]["react"],
            "^19.0.0"
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_root_discovery_rejects_a_fifo_manifest_promptly() {
        use std::os::unix::ffi::OsStrExt as _;

        let dir = tempfile::tempdir().unwrap();
        let package_json = dir.path().join("package.json");
        let path = std::ffi::CString::new(package_json.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        let root =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        let display_root = dir.path().to_path_buf();
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = discover_workspace_from_open_root(&display_root, &root, &display_root)
                .map(|_| ())
                .map_err(|error| error.to_string());
            sender.send(result).unwrap();
        });
        let result = match receiver.recv_timeout(std::time::Duration::from_secs(1)) {
            Ok(result) => result,
            Err(error) => {
                let writer = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&package_json)
                    .unwrap();
                drop(writer);
                let _ = receiver.recv_timeout(std::time::Duration::from_secs(1));
                worker.join().unwrap();
                panic!("open-root workspace discovery blocked on a FIFO: {error}");
            }
        };
        worker.join().unwrap();

        let error = result.expect_err("a FIFO workspace manifest must be rejected");
        assert!(error.contains("package.json"), "{error}");
    }

    #[test]
    fn safe_workspace_root_selection_returns_the_opened_ancestor() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        create_package_json(&root, r#"{"name":"root","workspaces":["packages/*"]}"#);
        let project = root.join("packages/app");
        fs::create_dir_all(&project).unwrap();
        create_package_json(&project, r#"{"name":"app","version":"1.0.0"}"#);
        let project_dir =
            cap_std::fs::Dir::open_ambient_dir(&project, cap_std::ambient_authority()).unwrap();

        let selected = find_workspace_root_from_open_project(&project, &project_dir)
            .unwrap()
            .expect("the project is a workspace member");

        assert_eq!(selected.path(), root);
        assert!(selected.directory().dir_metadata().unwrap().is_dir());
    }

    #[test]
    fn workspace_root_selection_rejects_a_project_handle_from_another_generation() {
        let dir = tempfile::tempdir().unwrap();
        let temp_root = dir.path().canonicalize().unwrap();
        let workspace = temp_root.join("workspace");
        let project = workspace.join("packages/app");
        fs::create_dir_all(&project).unwrap();
        create_package_json(&workspace, r#"{"name":"original-root"}"#);
        create_package_json(&project, r#"{"name":"original-app","version":"1.0.0"}"#);
        let project_dir =
            cap_std::fs::Dir::open_ambient_dir(&project, cap_std::ambient_authority()).unwrap();

        fs::rename(&workspace, temp_root.join("displaced-workspace")).unwrap();
        fs::create_dir_all(&project).unwrap();
        create_package_json(
            &workspace,
            r#"{"name":"replacement-root","workspaces":["packages/*"]}"#,
        );
        create_package_json(&project, r#"{"name":"replacement-app","version":"9.9.9"}"#);

        let error = find_workspace_root_from_open_project(&project, &project_dir)
            .err()
            .expect("a replacement ancestor must not contain the retained project handle")
            .to_string();

        assert!(error.contains("selected project"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn safe_workspace_root_selection_rejects_a_linked_pnpm_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        create_package_json(&root, r#"{"name":"root"}"#);
        let external = root.join("external-pnpm-workspace.yaml");
        fs::write(&external, "packages:\n  - packages/*\n").unwrap();
        std::os::unix::fs::symlink(&external, root.join("pnpm-workspace.yaml")).unwrap();
        let project = root.join("packages/app");
        fs::create_dir_all(&project).unwrap();
        create_package_json(&project, r#"{"name":"app","version":"1.0.0"}"#);
        let project_dir =
            cap_std::fs::Dir::open_ambient_dir(&project, cap_std::ambient_authority()).unwrap();

        let error = find_workspace_root_from_open_project(&project, &project_dir)
            .err()
            .expect("linked pnpm workspace metadata must be rejected")
            .to_string();

        assert!(error.contains("pnpm-workspace.yaml"), "{error}");
    }

    #[test]
    fn discover_workspace_object_form() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "monorepo",
                "workspaces": { "packages": ["apps/*"] }
            }"#,
        );

        let app_dir = dir.path().join("apps/web");
        fs::create_dir_all(&app_dir).unwrap();
        create_package_json(&app_dir, r#"{"name": "web"}"#);

        let ws = discover_workspace(dir.path()).unwrap().unwrap();
        assert_eq!(ws.members.len(), 1);
    }

    #[test]
    fn discover_workspace_admits_duplicate_member_package_names_while_protocol_rejects_ambiguous_lookup()
     {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(dir.path(), r#"{"name":"root","workspaces":["packages/*"]}"#);
        let first = dir.path().join("packages/first");
        let second = dir.path().join("packages/second");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        create_package_json(&first, r#"{"name":"duplicate","version":"1.0.0"}"#);
        create_package_json(&second, r#"{"name":"duplicate","version":"1.0.0"}"#);

        let workspace = discover_workspace(dir.path())
            .expect("duplicate workspace fixture names should be allowed during discovery")
            .expect("workspace discovered");
        assert_eq!(workspace.members.len(), 2);

        let mut deps = HashMap::from([("duplicate".to_string(), "workspace:*".to_string())]);
        let error = crate::resolve_workspace_protocol(&mut deps, &workspace)
            .expect_err("workspace:* targeting a duplicated member name must fail unambiguously");
        assert!(error.contains("ambiguous"), "{error}");
        assert!(error.contains("duplicate"), "{error}");
    }

    #[test]
    fn discover_workspace_admits_root_and_member_name_collision_while_release_discovery_rejects_it()
    {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{"name":"duplicate","workspaces":["packages/*"]}"#,
        );
        let member = dir.path().join("packages/member");
        fs::create_dir_all(&member).unwrap();
        create_package_json(&member, r#"{"name":"duplicate"}"#);

        let workspace = discover_workspace(dir.path())
            .expect("general workspace discovery should allow root/member name collision")
            .expect("workspace discovered");
        assert_eq!(workspace.members.len(), 1);

        let open_root =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        let error = discover_release_workspace_from_open_root(dir.path(), &open_root, dir.path())
            .expect_err("release workspace discovery must still reject duplicate package names");
        let message = error.to_string();
        assert!(message.contains("duplicate"), "{message}");
    }

    #[test]
    fn discover_pnpm_workspace() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(dir.path(), r#"{"name": "monorepo"}"#);

        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - 'packages/*'\n",
        )
        .unwrap();

        let member_dir = dir.path().join("packages/utils");
        fs::create_dir_all(&member_dir).unwrap();
        create_package_json(&member_dir, r#"{"name": "utils"}"#);

        let ws = discover_workspace(dir.path()).unwrap().unwrap();
        assert_eq!(ws.members.len(), 1);
    }

    #[test]
    fn discover_workspace_combines_package_json_and_pnpm_workspace_members() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{"name":"monorepo","workspaces":["packages/*"]}"#,
        );
        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - 'packages/*'\n  - 'turbopack/packages/*'\n",
        )
        .unwrap();

        let package_dir = dir.path().join("packages/app");
        fs::create_dir_all(&package_dir).unwrap();
        create_package_json(&package_dir, r#"{"name":"app"}"#);
        let turbopack_dir = dir.path().join("turbopack/packages/devlow-bench");
        fs::create_dir_all(&turbopack_dir).unwrap();
        create_package_json(&turbopack_dir, r#"{"name":"devlow-bench"}"#);

        let workspace = discover_workspace(dir.path()).unwrap().unwrap();
        let member_names: Vec<_> = workspace
            .members
            .iter()
            .filter_map(|member| member.package.name.as_deref())
            .collect();

        assert_eq!(member_names, ["app", "devlow-bench"]);
    }

    #[test]
    fn discover_pnpm_workspace_excludes_members_matching_negated_globs() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(dir.path(), r#"{"name":"monorepo"}"#);
        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - 'packages/**'\n  - '!**/dist-*'\n",
        )
        .unwrap();

        let member_dir = dir.path().join("packages/member");
        fs::create_dir_all(&member_dir).unwrap();
        create_package_json(&member_dir, r#"{"name":"member"}"#);
        let excluded_dir = dir.path().join("packages/dist-generated");
        fs::create_dir_all(&excluded_dir).unwrap();
        create_package_json(&excluded_dir, r#"{"name":"dist-generated"}"#);

        let workspace = discover_workspace(dir.path()).unwrap().unwrap();
        let names: Vec<_> = workspace
            .members
            .iter()
            .filter_map(|member| member.package.name.as_deref())
            .collect();

        assert_eq!(names, ["member"]);
    }

    #[test]
    fn discover_workspace_ignores_member_nohoist_object_without_package_globs() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{"name":"monorepo","workspaces":{"packages":["apps/*"]}}"#,
        );
        let member_dir = dir.path().join("apps/webhook");
        fs::create_dir_all(&member_dir).unwrap();
        create_package_json(
            &member_dir,
            r#"{"name":"@fixture/webhook","workspaces":{"nohoist":["socket.io"]}}"#,
        );

        let workspace = discover_workspace(&member_dir).unwrap().unwrap();

        assert_eq!(workspace.root, dir.path());
        assert_eq!(workspace.members.len(), 1);
        assert_eq!(
            workspace.members[0].package.name.as_deref(),
            Some("@fixture/webhook")
        );
    }

    #[test]
    fn read_workspace_root_package_merges_pnpm_configuration_without_discovering_members() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(dir.path(), r#"{"name":"monorepo"}"#);
        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - 'packages/**'\ncatalog:\n  react: ^19.0.0\n",
        )
        .unwrap();

        let package = read_workspace_root_package(dir.path()).unwrap();

        assert_eq!(package.catalogs["default"]["react"], "^19.0.0");
    }

    #[cfg(unix)]
    #[test]
    fn discover_workspace_ignores_node_modules_symlink_cycles() {
        let directory = tempfile::tempdir().unwrap();
        create_package_json(directory.path(), r#"{"name":"root","private":true}"#);
        fs::write(
            directory.path().join("pnpm-workspace.yaml"),
            "packages:\n  - 'playground/**'\n",
        )
        .unwrap();
        let member = directory.path().join("playground/alias");
        fs::create_dir_all(member.join("node_modules/@vitejs")).unwrap();
        create_package_json(
            &member,
            r#"{"name":"@vitejs/test-alias","version":"0.0.0"}"#,
        );
        std::os::unix::fs::symlink(
            member.canonicalize().unwrap(),
            member.join("node_modules/@vitejs/test-alias"),
        )
        .unwrap();

        let workspace = discover_workspace(directory.path()).unwrap().unwrap();

        assert_eq!(workspace.members.len(), 1);
    }

    #[test]
    fn discover_workspace_recursive_globs_include_their_zero_depth_tail() {
        let directory = tempfile::tempdir().unwrap();
        create_package_json(directory.path(), r#"{"name":"root","private":true}"#);
        fs::write(
            directory.path().join("pnpm-workspace.yaml"),
            "packages:\n  - 'playground/**'\n  - 'packages/**/__tests__/**'\n",
        )
        .unwrap();
        fs::create_dir_all(directory.path().join("playground")).unwrap();
        create_package_json(
            &directory.path().join("playground"),
            r#"{"name":"playground"}"#,
        );
        fs::create_dir_all(directory.path().join("packages/vite/src/node/__tests__")).unwrap();
        create_package_json(
            &directory.path().join("packages/vite/src/node/__tests__"),
            r#"{"name":"vite-tests"}"#,
        );

        let workspace = discover_workspace(directory.path()).unwrap().unwrap();
        let names: Vec<_> = workspace
            .members
            .iter()
            .filter_map(|member| member.package.name.as_deref())
            .collect();

        assert_eq!(names, ["vite-tests", "playground"]);
    }

    #[test]
    fn discover_workspace_from_member_directory_walks_past_member_package_json() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "monorepo",
                "workspaces": ["packages/*"]
            }"#,
        );

        let member_dir = dir.path().join("packages/app");
        let nested_dir = member_dir.join("src/components");
        fs::create_dir_all(&nested_dir).unwrap();
        create_package_json(&member_dir, r#"{"name": "app"}"#);

        let ws = discover_workspace(&nested_dir)
            .unwrap()
            .expect("expected workspace root discovery from member subdirectory");

        assert_eq!(ws.root, dir.path());
        assert_eq!(ws.members.len(), 1);
        assert_eq!(ws.members[0].package.name.as_deref(), Some("app"));
    }

    #[test]
    fn location_tracks_the_nearest_undeclared_project_under_recursive_globs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let member = root.join("packages/lib");
        let dist = member.join("dist");
        let src = dist.join("src/a/b/c/d");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"private":true,"workspaces":["packages/**","!packages/lib/dist"]}"#,
        )
        .unwrap();
        std::fs::write(member.join("package.json"), r#"{"name":"lib"}"#).unwrap();
        let location = find_workspace_location(&src).unwrap().unwrap();
        assert_eq!(location.member, Some(member.as_path()));
        assert_eq!(location.undeclared_project, None);
        std::fs::write(dist.join("package.json"), r#"{"name":"dist"}"#).unwrap();
        let location = find_workspace_location(&src).unwrap().unwrap();
        assert_eq!(location.member, Some(member.as_path()));
        assert_eq!(location.undeclared_project, Some(dist.as_path()));
    }

    #[test]
    fn find_workspace_root_does_not_parse_unrelated_member_manifests() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{"name":"monorepo","workspaces":["packages/*"]}"#,
        );
        let app = dir.path().join("packages/app");
        let broken = dir.path().join("packages/broken");
        fs::create_dir_all(&app).unwrap();
        fs::create_dir_all(&broken).unwrap();
        create_package_json(&app, r#"{"name":"app"}"#);
        fs::write(broken.join("package.json"), "{ invalid").unwrap();

        let root = find_workspace_root(&app).unwrap();

        assert_eq!(root.as_deref(), Some(dir.path()));
        assert!(discover_workspace(&app).is_err());
    }

    #[test]
    fn find_workspace_root_does_not_attach_an_unlisted_nested_package() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{"name":"monorepo","workspaces":["packages/*"]}"#,
        );
        let local = dir.path().join("tools/local-project");
        fs::create_dir_all(&local).unwrap();
        create_package_json(&local, r#"{"name":"local-project"}"#);

        assert!(find_workspace_root(&local).unwrap().is_none());
    }

    #[test]
    fn find_workspace_root_skips_package_under_node_modules_even_when_glob_covers_path() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{"name":"monorepo","workspaces":["sandbox/**"]}"#,
        );
        let nested = dir.path().join("sandbox/node_modules/app");
        fs::create_dir_all(&nested).unwrap();
        create_package_json(&nested, r#"{"name":"app"}"#);

        assert!(find_workspace_root(&nested).unwrap().is_none());
        assert!(!workspace_declares_member(dir.path(), &nested).unwrap());
        assert!(discover_workspace(&nested).unwrap().is_none());
    }

    #[test]
    fn find_workspace_root_attaches_nested_package_inside_declared_member() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{"name":"monorepo","workspaces":["packages/*"]}"#,
        );
        let app = dir.path().join("packages/app");
        let demo = app.join("examples/demo");
        fs::create_dir_all(&demo).unwrap();
        create_package_json(&app, r#"{"name":"app"}"#);
        create_package_json(&demo, r#"{"name":"demo"}"#);

        assert_eq!(
            find_workspace_root(&demo).unwrap().as_deref(),
            Some(dir.path())
        );
        assert_eq!(discover_workspace(&demo).unwrap().unwrap().root, dir.path());
    }

    #[test]
    fn discover_workspace_does_not_attach_unlisted_nested_package_to_outer_workspace() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "monorepo",
                "workspaces": ["packages/*"]
            }"#,
        );

        let member_dir = dir.path().join("packages/app");
        fs::create_dir_all(&member_dir).unwrap();
        create_package_json(&member_dir, r#"{"name": "app"}"#);

        let unrelated_dir = dir.path().join("tools/local-project");
        fs::create_dir_all(&unrelated_dir).unwrap();
        create_package_json(&unrelated_dir, r#"{"name": "local-project"}"#);

        let result = discover_workspace(&unrelated_dir).unwrap();
        assert!(
            result.is_none(),
            "nested package not matched by workspace globs should not attach to outer workspace"
        );
    }

    #[test]
    fn discover_workspace_from_non_member_subdirectory_under_root_returns_root() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "monorepo",
                "workspaces": ["packages/*"]
            }"#,
        );

        let member_dir = dir.path().join("packages/app");
        fs::create_dir_all(&member_dir).unwrap();
        create_package_json(&member_dir, r#"{"name": "app"}"#);

        let tooling_dir = dir.path().join("tools/scripts");
        fs::create_dir_all(&tooling_dir).unwrap();

        let ws = discover_workspace(&tooling_dir)
            .unwrap()
            .expect("workspace root should still be discoverable from non-member subdirectories");

        assert_eq!(ws.root, dir.path());
        assert_eq!(ws.members.len(), 1);
        assert_eq!(ws.members[0].package.name.as_deref(), Some("app"));
    }

    #[test]
    fn collect_all_deps_merges() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "root",
                "workspaces": ["packages/*"],
                "dependencies": {"shared": "^2.0.0"}
            }"#,
        );

        let member_dir = dir.path().join("packages/a");
        fs::create_dir_all(&member_dir).unwrap();
        create_package_json(
            &member_dir,
            r#"{"name": "a", "dependencies": {"shared": "^1.0.0", "only-a": "^1.0.0"}}"#,
        );

        let ws = discover_workspace(dir.path()).unwrap().unwrap();
        let all = collect_all_dependencies(&ws);

        // Root's version wins for "shared"
        assert_eq!(all.get("shared").unwrap(), "^2.0.0");
        // Member-only dep is included
        assert!(all.contains_key("only-a"));
    }

    // ── Workspace glob escape ─────────────────────────────

    /// a `..` segment in a workspace glob is the sibling-project
    /// injection shape — refuse at the manifest boundary so the glob
    /// library never gets to walk parent directories.
    #[test]
    fn discover_workspace_refuses_glob_with_parent_dir_segment() {
        let err = validate_workspace_glob("../sibling/*").unwrap_err();
        assert!(
            format!("{:?}", err).contains("'..'"),
            "error must mention the '..' rejection: {err:?}"
        );
    }

    /// `PathBuf::join("/abs")` discards the project-root prefix
    /// and walks `/abs` instead. Absolute globs must be refused.
    #[test]
    fn discover_workspace_refuses_absolute_glob() {
        // Unix absolute path. Windows test below covers the
        // drive-prefix variant.
        let err = validate_workspace_glob("/etc/*").unwrap_err();
        assert!(format!("{:?}", err).contains("absolute"));
    }

    /// legitimate relative globs still parse.
    #[test]
    fn discover_workspace_accepts_relative_globs() {
        validate_workspace_glob("packages/*").unwrap();
        validate_workspace_glob("apps/*/web").unwrap();
        validate_workspace_glob("./crates/*").unwrap();
        validate_workspace_glob("internal").unwrap();
    }

    /// nested `..` deeper in the pattern is also refused. The
    /// `Path::components()` scan walks every segment.
    #[test]
    fn discover_workspace_refuses_nested_parent_dir_segment() {
        let err = validate_workspace_glob("packages/../../etc/*").unwrap_err();
        assert!(format!("{:?}", err).contains("'..'"));
    }

    /// empty pattern would degenerate to scanning the project
    /// root + every subdirectory — refuse so the operator gets a
    /// clear error rather than a surprising O(n) cost.
    #[test]
    fn discover_workspace_refuses_empty_glob() {
        let err = validate_workspace_glob("").unwrap_err();
        assert!(format!("{:?}", err).contains("empty"));
    }

    /// end-to-end — a `package.json` declaring
    /// `"workspaces": ["../*"]` must fail at `discover_workspace`,
    /// not silently mount sibling-project deps. Real attack shape.
    #[test]
    fn discover_workspace_refuses_workspace_with_parent_glob() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "victim",
                "workspaces": ["../*"]
            }"#,
        );
        let err = discover_workspace(dir.path()).unwrap_err();
        let msg = format!("{:?}", err);
        assert!(
            msg.contains("'..'") || msg.contains("absolute"),
            "discover_workspace must refuse parent-dir glob: {msg}"
        );
    }

    /// a workspace member that declares its own `catalogs` field
    /// in its package.json must not crash discovery — but the resolver
    /// only honours root-level catalogs, so the silent-drop posture is
    /// surfaced via a `tracing::warn` from `warn_on_member_catalogs`
    /// at discovery time. The structural assertion here is that
    /// discovery still succeeds (the warn path doesn't panic and the
    /// member is still loaded). The visibility leg of the fix is the
    /// warn itself, which is exercised in operator logs.
    #[test]
    fn discover_workspace_admits_member_with_unused_catalogs_field() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "root-with-member-catalog",
                "workspaces": ["packages/*"]
            }"#,
        );
        let member_dir = dir.path().join("packages/widget");
        std::fs::create_dir_all(&member_dir).unwrap();
        create_package_json(
            &member_dir,
            r#"{
                "name": "widget",
                "version": "1.0.0",
                "catalogs": {
                    "default": { "react": "^18.0.0" }
                }
            }"#,
        );
        let ws = discover_workspace(dir.path())
            .expect("discovery must not fail when a member has catalogs")
            .expect("workspace must still be discovered");
        assert_eq!(ws.members.len(), 1);
        assert_eq!(ws.members[0].package.name.as_deref(), Some("widget"));
        assert_eq!(
            ws.members[0].package.catalogs.len(),
            1,
            "the member's catalogs field is still loaded into the struct (the warn surfaces the ignored-by-resolver posture, it does not strip the data)"
        );
    }

    #[test]
    fn discover_workspace_reads_default_and_named_catalogs_from_pnpm_workspace_yaml() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "root-with-pnpm-catalogs"
            }"#,
        );
        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            r#"packages:
  - "packages/*"
catalog:
  react: ^18.2.0
catalogs:
  testing:
    vitest: ^1.0.0
"#,
        )
        .unwrap();
        let member_dir = dir.path().join("packages/app");
        fs::create_dir_all(&member_dir).unwrap();
        create_package_json(
            &member_dir,
            r#"{
                "name": "app",
                "version": "1.0.0"
            }"#,
        );

        let ws = discover_workspace(dir.path())
            .expect("discovery must read pnpm-workspace.yaml")
            .expect("pnpm-workspace.yaml packages should create a workspace");

        assert_eq!(
            ws.root_package.catalogs["default"]["react"], "^18.2.0",
            "pnpm-workspace.yaml catalog should become the default catalog"
        );
        assert_eq!(
            ws.root_package.catalogs["testing"]["vitest"], "^1.0.0",
            "pnpm-workspace.yaml catalogs should become named catalogs"
        );
    }

    #[test]
    fn discover_workspace_reads_cleanup_unused_catalogs_from_pnpm_workspace_yaml() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "root-with-pnpm-cleanup"
            }"#,
        );
        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            r#"packages:
  - "packages/*"
cleanupUnusedCatalogs: true
"#,
        )
        .unwrap();
        let member_dir = dir.path().join("packages/app");
        fs::create_dir_all(&member_dir).unwrap();
        create_package_json(
            &member_dir,
            r#"{
                "name": "app",
                "version": "1.0.0"
            }"#,
        );

        let ws = discover_workspace(dir.path())
            .expect("discovery must read pnpm cleanup config")
            .expect("pnpm-workspace.yaml packages should create a workspace");

        assert_eq!(
            ws.root_package
                .lpm
                .as_ref()
                .and_then(|lpm| lpm.cleanup_unused_catalogs),
            Some(true),
            "pnpm-workspace.yaml cleanupUnusedCatalogs should feed root lpm config"
        );
    }

    #[test]
    fn package_json_cleanup_unused_catalogs_overrides_pnpm_workspace_yaml() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "root-with-cleanup-precedence",
                "workspaces": ["packages/*"],
                "lpm": {
                    "cleanupUnusedCatalogs": false
                }
            }"#,
        );
        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            r#"packages:
  - "packages/*"
cleanupUnusedCatalogs: true
"#,
        )
        .unwrap();
        let member_dir = dir.path().join("packages/app");
        fs::create_dir_all(&member_dir).unwrap();
        create_package_json(
            &member_dir,
            r#"{
                "name": "app",
                "version": "1.0.0"
            }"#,
        );

        let ws = discover_workspace(dir.path())
            .expect("discovery must read pnpm cleanup config")
            .expect("workspace must be discovered");

        assert_eq!(
            ws.root_package
                .lpm
                .as_ref()
                .and_then(|lpm| lpm.cleanup_unused_catalogs),
            Some(false),
            "package.json lpm.cleanupUnusedCatalogs should win over pnpm-workspace.yaml"
        );
    }

    fn pnpm_workspace_with(root_manifest: &str, yaml: &str) -> Workspace {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(dir.path(), root_manifest);
        fs::write(dir.path().join("pnpm-workspace.yaml"), yaml).unwrap();
        let member_dir = dir.path().join("packages/app");
        fs::create_dir_all(&member_dir).unwrap();
        create_package_json(&member_dir, r#"{ "name": "app", "version": "1.0.0" }"#);
        discover_workspace(dir.path())
            .expect("discovery reads pnpm-workspace.yaml")
            .expect("workspace is discovered")
    }

    #[test]
    fn discover_workspace_reads_the_injection_settings_from_pnpm_workspace_yaml() {
        let ws = pnpm_workspace_with(
            r#"{ "name": "root" }"#,
            "packages:\n  - \"packages/*\"\ninjectWorkspacePackages: true\nsyncInjectedDepsAfterScripts:\n  - build\n",
        );
        assert!(ws.root_package.inject_workspace_packages());
        assert_eq!(
            ws.root_package.sync_injected_deps_after_scripts(),
            ["build"]
        );
    }

    #[test]
    fn package_json_injection_settings_override_pnpm_workspace_yaml() {
        let ws = pnpm_workspace_with(
            r#"{ "name": "root", "lpm": { "injectWorkspacePackages": false, "syncInjectedDepsAfterScripts": [] } }"#,
            "packages:\n  - \"packages/*\"\ninjectWorkspacePackages: true\nsyncInjectedDepsAfterScripts:\n  - build\n",
        );
        assert!(!ws.root_package.inject_workspace_packages());
        assert!(
            ws.root_package
                .sync_injected_deps_after_scripts()
                .is_empty()
        );
    }

    #[test]
    fn package_json_catalogs_override_pnpm_workspace_yaml_catalogs() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "root-with-catalog-precedence",
                "workspaces": ["packages/*"],
                "catalogs": {
                    "default": {
                        "react": "^19.0.0"
                    }
                }
            }"#,
        );
        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            r#"packages:
  - "packages/*"
catalog:
  react: ^18.2.0
  react-dom: ^18.2.0
"#,
        )
        .unwrap();
        let member_dir = dir.path().join("packages/app");
        fs::create_dir_all(&member_dir).unwrap();
        create_package_json(
            &member_dir,
            r#"{
                "name": "app",
                "version": "1.0.0"
            }"#,
        );

        let ws = discover_workspace(dir.path())
            .expect("discovery must merge pnpm-workspace.yaml catalogs")
            .expect("workspace must be discovered");

        assert_eq!(
            ws.root_package.catalogs["default"]["react"], "^19.0.0",
            "package.json should win when both files define the same catalog entry"
        );
        assert_eq!(
            ws.root_package.catalogs["default"]["react-dom"], "^18.2.0",
            "non-conflicting pnpm-workspace.yaml catalog entries should still be imported"
        );
    }

    #[test]
    fn discover_workspace_from_nested_member_uses_nearest_workspace_root_catalog() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "outer-workspace"
            }"#,
        );
        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            r#"packages:
  - "packages/*"
catalog:
  is-positive: ^1.0.0
"#,
        )
        .unwrap();

        let inner_root = dir.path().join("packages/app");
        fs::create_dir_all(&inner_root).unwrap();
        create_package_json(
            &inner_root,
            r#"{
                "name": "inner-workspace"
            }"#,
        );
        fs::write(
            inner_root.join("pnpm-workspace.yaml"),
            r#"packages:
  - "packages/*"
catalog:
  is-positive: ^2.0.0
"#,
        )
        .unwrap();

        let leaf_dir = inner_root.join("packages/leaf");
        fs::create_dir_all(&leaf_dir).unwrap();
        create_package_json(
            &leaf_dir,
            r#"{
                "name": "leaf"
            }"#,
        );

        let ws = discover_workspace(&leaf_dir)
            .expect("nested workspace discovery must succeed")
            .expect("nested member must resolve to its nearest workspace root");

        assert_eq!(ws.root, inner_root);
        assert_eq!(ws.root_package.catalogs["default"]["is-positive"], "^2.0.0");
        assert_eq!(ws.members.len(), 1);
        assert_eq!(ws.members[0].package.name.as_deref(), Some("leaf"));
    }

    #[test]
    fn pnpm_workspace_yaml_overrides_merge_into_root_package_with_package_json_precedence() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "root-overrides",
                "workspaces": ["packages/*"],
                "overrides": {
                    "react": "19.1.4"
                }
            }"#,
        );
        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            r#"packages:
  - "packages/*"
overrides:
  react: "18.0.0"
  lodash: "4.17.21"
  nested:
    child: "1.0.0"
"#,
        )
        .unwrap();
        let member_dir = dir.path().join("packages/app");
        fs::create_dir_all(&member_dir).unwrap();
        create_package_json(&member_dir, r#"{"name": "app", "version": "1.0.0"}"#);

        let ws = discover_workspace(dir.path())
            .expect("discovery must parse pnpm-workspace.yaml overrides")
            .expect("workspace must be discovered");

        assert_eq!(
            ws.root_package.overrides.get("react").map(String::as_str),
            Some("19.1.4"),
            "package.json override must take precedence over pnpm-workspace.yaml"
        );
        assert_eq!(
            ws.root_package.overrides.get("lodash").map(String::as_str),
            Some("4.17.21"),
            "pnpm-workspace.yaml override must feed root_package.overrides"
        );
        assert!(
            ws.root_package
                .unsupported_override_values
                .iter()
                .any(|key| key == "nested"),
            "non-string YAML override must be recorded as unsupported rather than failing discovery"
        );
    }

    #[test]
    fn discover_workspace_deduplicates_overlapping_globs_and_preserves_sorted_order_at_parallel_scale()
     {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "mono-overlap",
                "workspaces": ["packages/*", "packages/**", "packages/pkg-01", "!packages/pkg-19"]
            }"#,
        );
        for index in 0..20 {
            let member_dir = dir.path().join(format!("packages/pkg-{index:02}"));
            fs::create_dir_all(&member_dir).unwrap();
            create_package_json(
                &member_dir,
                &format!(r#"{{"name":"pkg-{index:02}","version":"1.0.0"}}"#),
            );
        }

        let ws = discover_workspace(dir.path()).unwrap().unwrap();
        let names: Vec<_> = ws
            .members
            .iter()
            .filter_map(|member| member.package.name.as_deref())
            .collect();
        let expected: Vec<String> = (0..19).map(|index| format!("pkg-{index:02}")).collect();
        assert_eq!(names, expected);
    }

    #[cfg(unix)]
    #[test]
    fn discover_workspace_skips_symlinked_manifest_escaping_root_while_keeping_regular_members() {
        let outer = tempfile::tempdir().unwrap();
        let outside_manifest = outer.path().join("outside.json");
        fs::write(&outside_manifest, r#"{"name":"escaped","version":"1.0.0"}"#).unwrap();

        let root = outer.path().join("workspace");
        fs::create_dir_all(root.join("packages/good")).unwrap();
        fs::create_dir_all(root.join("packages/escape")).unwrap();
        create_package_json(&root, r#"{"name":"root","workspaces":["packages/*"]}"#);
        create_package_json(
            &root.join("packages/good"),
            r#"{"name":"good","version":"1.0.0"}"#,
        );
        std::os::unix::fs::symlink(&outside_manifest, root.join("packages/escape/package.json"))
            .unwrap();

        let ws = discover_workspace(&root).unwrap().unwrap();
        let names: Vec<_> = ws
            .members
            .iter()
            .filter_map(|member| member.package.name.as_deref())
            .collect();
        assert_eq!(names, ["good"]);
    }

    #[test]
    fn coalesced_workspace_scan_never_enrolls_node_modules_parent_from_narrow_overlap_glob() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "overlap-nm-root",
                "workspaces": ["packages/**", "packages/node_modules/*/wanted"]
            }"#,
        );
        let regular = dir.path().join("packages/app");
        let dep_parent = dir.path().join("packages/node_modules/dep");
        let wanted = dir.path().join("packages/node_modules/dep/wanted");
        fs::create_dir_all(&regular).unwrap();
        fs::create_dir_all(&wanted).unwrap();
        create_package_json(&regular, r#"{"name":"app","version":"1.0.0"}"#);
        create_package_json(&dep_parent, r#"{"name":"installed-dep","version":"1.0.0"}"#);
        create_package_json(&wanted, r#"{"name":"wanted-pkg","version":"1.0.0"}"#);

        let ws = discover_workspace(dir.path()).unwrap().unwrap();
        let names: Vec<_> = ws
            .members
            .iter()
            .filter_map(|member| member.package.name.as_deref())
            .collect();
        assert_eq!(
            names,
            vec!["app", "wanted-pkg"],
            "broad `packages/**` must not admit `packages/node_modules/dep` visited by a narrower glob"
        );
        assert!(workspace_declares_member(dir.path(), &wanted).unwrap());
        assert!(!workspace_declares_member(dir.path(), &dep_parent).unwrap());
    }

    #[test]
    fn discover_workspace_handles_many_disjoint_literal_member_paths_linearly() {
        let dir = tempfile::tempdir().unwrap();
        let mut globs = Vec::with_capacity(200);
        for index in 0..200 {
            let rel = format!("packages/p{index:04}");
            let member_dir = dir.path().join(&rel);
            fs::create_dir_all(&member_dir).unwrap();
            create_package_json(
                &member_dir,
                &format!(r#"{{"name":"p{index:04}","version":"1.0.0"}}"#),
            );
            globs.push(rel);
        }
        create_package_json(
            dir.path(),
            &serde_json::json!({
                "name": "many-literals",
                "workspaces": globs
            })
            .to_string(),
        );

        let ws = discover_workspace(dir.path()).unwrap().unwrap();
        assert_eq!(ws.members.len(), 200);
    }

    #[test]
    fn literal_dot_workspace_pattern_does_not_enroll_root_as_member() {
        for (named_root, use_pnpm_yaml) in
            [(true, false), (false, false), (true, true), (false, true)]
        {
            let dir = tempfile::tempdir().unwrap();
            let pkg_a = dir.path().join("packages/a");
            fs::create_dir_all(&pkg_a).unwrap();
            create_package_json(&pkg_a, r#"{"name":"@ws/a","version":"1.0.0"}"#);
            if use_pnpm_yaml {
                fs::write(
                    dir.path().join("pnpm-workspace.yaml"),
                    "packages:\n  - .\n  - '*'\n  - '**'\n  - './*'\n  - packages/*\n",
                )
                .unwrap();
                let root_json = if named_root {
                    r#"{"name":"root-pkg","private":true}"#
                } else {
                    r#"{"private":true}"#
                };
                create_package_json(dir.path(), root_json);
            } else {
                let root_json = if named_root {
                    r#"{"name":"root-pkg","private":true,"workspaces":[".","*","**","./*","packages/*"]}"#
                } else {
                    r#"{"private":true,"workspaces":[".","*","**","./*","packages/*"]}"#
                };
                create_package_json(dir.path(), root_json);
            }

            let ws = discover_workspace(dir.path()).unwrap().unwrap();
            let member_names: Vec<Option<&str>> = ws
                .members
                .iter()
                .map(|m| m.package.name.as_deref())
                .collect();
            assert_eq!(
                member_names,
                vec![Some("@ws/a")],
                "root patterns must never enroll root as a member (named={named_root}, pnpm={use_pnpm_yaml})"
            );

            let open_root =
                cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority())
                    .unwrap();
            let ws_open = discover_workspace_from_open_root(dir.path(), &open_root, dir.path())
                .unwrap()
                .unwrap();
            let open_names: Vec<Option<&str>> = ws_open
                .members
                .iter()
                .map(|m| m.package.name.as_deref())
                .collect();
            assert_eq!(
                open_names,
                vec![Some("@ws/a")],
                "open-root discovery must also never enroll root as a member (named={named_root}, pnpm={use_pnpm_yaml})"
            );
        }
    }

    #[test]
    fn ten_thousand_same_root_workspace_globs_discover_in_linear_memory() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_a = dir.path().join("packages/pkg-0000");
        let pkg_b = dir.path().join("packages/pkg-9999");
        fs::create_dir_all(&pkg_a).unwrap();
        fs::create_dir_all(&pkg_b).unwrap();
        create_package_json(&pkg_a, r#"{"name":"@ws/first","version":"1.0.0"}"#);
        create_package_json(&pkg_b, r#"{"name":"@ws/last","version":"1.0.0"}"#);

        let patterns: Vec<String> = (0..10_000)
            .map(|i| format!("packages/pkg-{i:04}*"))
            .collect();
        create_package_json(
            dir.path(),
            &serde_json::json!({
                "name": "many-globs-root",
                "private": true,
                "workspaces": patterns,
            })
            .to_string(),
        );

        let ws = discover_workspace(dir.path()).unwrap().unwrap();
        let mut names: Vec<_> = ws
            .members
            .iter()
            .filter_map(|m| m.package.name.as_deref())
            .collect();
        names.sort_unstable();
        assert_eq!(names, vec!["@ws/first", "@ws/last"]);
    }

    #[cfg(unix)]
    #[test]
    fn open_root_member_read_rejects_parent_directory_swapped_to_out_of_root_symlink() {
        let outer = tempfile::tempdir().unwrap();
        let outside_dir = outer.path().join("outside");
        fs::create_dir_all(&outside_dir).unwrap();
        create_package_json(
            &outside_dir,
            r#"{"name":"escaped-after-swap","version":"1.0.0"}"#,
        );

        let real_root = outer.path().join("real/workspace");
        let member_dir = real_root.join("packages/victim");
        fs::create_dir_all(&member_dir).unwrap();
        create_package_json(&real_root, r#"{"name":"root","workspaces":["packages/*"]}"#);
        create_package_json(&member_dir, r#"{"name":"victim","version":"1.0.0"}"#);

        // Also exercise a symlinked ancestor above the workspace root (matching macOS `/var`).
        let symlink_parent = outer.path().join("link-parent");
        std::os::unix::fs::symlink(outer.path().join("real"), &symlink_parent).unwrap();
        let root_via_symlink = symlink_parent.join("workspace");

        let root_canon = root_via_symlink.canonicalize().unwrap();
        let open_root = open_directory_nofollow(&root_canon).unwrap();
        let manifest_path = root_via_symlink.join("packages/victim/package.json");
        fs::remove_dir_all(&member_dir).unwrap();
        std::os::unix::fs::symlink(&outside_dir, &member_dir).unwrap();

        let canonical_root = std::sync::OnceLock::new();
        let loaded = read_workspace_member(
            &root_via_symlink,
            Some(&open_root),
            &canonical_root,
            &manifest_path,
            false,
        )
        .expect("containment rejection must skip without panicking");
        assert!(
            loaded.is_none(),
            "member whose parent was swapped to an out-of-root symlink must be rejected"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_member_directory_surfaces_io_error_instead_of_dropping_member() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let member_dir = dir.path().join("packages/locked");
        let empty_dir = dir.path().join("packages/empty-no-manifest");
        fs::create_dir_all(&member_dir).unwrap();
        fs::create_dir_all(&empty_dir).unwrap();
        create_package_json(dir.path(), r#"{"name":"root","workspaces":["packages/*"]}"#);
        create_package_json(&member_dir, r#"{"name":"locked","version":"1.0.0"}"#);

        // Before locking permissions, empty sibling dir without package.json is ignored cleanly.
        let baseline = discover_workspace(dir.path()).unwrap().unwrap();
        assert_eq!(baseline.members.len(), 1);

        let root_canon = dir.path().canonicalize().unwrap();
        let open_root = open_directory_nofollow(&root_canon).unwrap();
        let manifest_path = dir.path().join("packages/locked/package.json");
        fs::set_permissions(&member_dir, fs::Permissions::from_mode(0o000)).unwrap();

        // Root user bypasses POSIX DAC permission checks; skip if `0o000` is still readable.
        if fs::read_dir(&member_dir).is_ok() {
            fs::set_permissions(&member_dir, fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }

        let canonical_root = std::sync::OnceLock::new();
        let direct_result = read_workspace_member(
            dir.path(),
            Some(&open_root),
            &canonical_root,
            &manifest_path,
            false,
        );
        let glob_result = discover_workspace(dir.path());
        create_package_json(
            dir.path(),
            r#"{"name":"root","workspaces":["packages/locked"]}"#,
        );
        let literal_result = discover_workspace(dir.path());
        fs::set_permissions(&member_dir, fs::Permissions::from_mode(0o755)).unwrap();

        assert!(
            matches!(direct_result, Err(WorkspaceError::Io(_))),
            "read_workspace_member must return WorkspaceError::Io, got {direct_result:?}"
        );
        assert!(
            matches!(glob_result, Err(WorkspaceError::Io(_))),
            "glob discover_workspace must surface WorkspaceError::Io for unreadable member, got {glob_result:?}"
        );
        assert!(
            matches!(literal_result, Err(WorkspaceError::Io(_))),
            "literal discover_workspace must surface WorkspaceError::Io for unreadable member, got {literal_result:?}"
        );
    }

    #[test]
    fn bare_yaml_package_extensions_is_absent_and_member_local_yaml_does_not_break_discovery() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(dir.path(), r#"{"name":"standalone","version":"1.0.0"}"#);
        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "overrides:\n  foo: '1.0.0'\npackageExtensions:\n  # commented out\n",
        )
        .unwrap();

        let mut pkg = read_package_json(&dir.path().join("package.json")).unwrap();
        merge_standalone_pnpm_workspace_package_extensions(dir.path(), &mut pkg).unwrap();
        assert_eq!(
            pkg.overrides.get("foo").map(String::as_str),
            Some("1.0.0"),
            "standalone pnpm-workspace.yaml overrides must merge into package overrides"
        );
        assert!(pkg.workspace_yaml_override_keys.contains("foo"));
        assert!(
            pkg.lpm
                .as_ref()
                .and_then(|l| l.workspace_yaml_package_extensions.as_ref())
                .is_none(),
            "bare `packageExtensions:` in YAML must be treated as absent, not null error"
        );

        // A stray settings-only pnpm-workspace.yaml inside a workspace member with
        // a non-JSON-convertible key under packageExtensions must not break parent
        // workspace discovery.
        let ws = tempfile::tempdir().unwrap();
        let member = ws.path().join("packages/app");
        fs::create_dir_all(&member).unwrap();
        create_package_json(
            ws.path(),
            r#"{"name":"root","version":"1.0.0","workspaces":["packages/*"]}"#,
        );
        create_package_json(&member, r#"{"name":"app","version":"1.0.0"}"#);
        fs::write(
            member.join("pnpm-workspace.yaml"),
            "packageExtensions:\n  ? [a, b]\n  : bad\n",
        )
        .unwrap();
        let found = find_workspace_root_package(&member)
            .expect("stray member YAML must not fail workspace discovery")
            .expect("must discover parent workspace");
        assert_eq!(found.0, ws.path());
    }

    #[test]
    fn discover_workspace_merges_yarnrc_catalogs_with_npm_protocol_normalization_and_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let member = dir.path().join("packages/app");
        fs::create_dir_all(&member).unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "yarn-root",
                "private": true,
                "workspaces": ["packages/*"],
                "catalog": { "from-pkg": "1.0.0" }
            }"#,
        );
        create_package_json(&member, r#"{"name":"app","version":"1.0.0"}"#);
        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - 'packages/*'\ncatalog:\n  from-pnpm: '2.0.0'\n",
        )
        .unwrap();
        fs::write(
            dir.path().join(".yarnrc.yml"),
            r#"nodeLinker: node-modules
yarnPath: .yarn/releases/yarn-4.9.1.cjs
catalog:
  from-pkg: "9.9.9"
  from-pnpm: "9.9.9"
  from-yarn: "npm:^3.1.0"
  from-yarn-tag: "npm:next"
  aliased-pkg: "npm:real-pkg@^1.2.0"
  aliased-v-pkg: "npm:v8-to-istanbul@^9.0.0"
  aliased-digit-pkg: "npm:7zip-bin@^5.2.0"
  overridden-by-named-default: "1.0.0"
catalogs:
  default:
    overridden-by-named-default: "4.0.0"
  build:
    esbuild: "0.25.0"
  empty-group:
"#,
        )
        .unwrap();

        assert!(yarnrc_defines_catalogs(dir.path()).unwrap());

        let ws = discover_workspace(&member)
            .expect("discover_workspace with .yarnrc.yml must succeed")
            .expect("workspace found");
        let default_cat = ws
            .root_package
            .catalogs
            .get("default")
            .expect("default catalog present");
        assert_eq!(
            default_cat.get("from-pkg").map(String::as_str),
            Some("1.0.0")
        );
        assert_eq!(
            default_cat.get("from-pnpm").map(String::as_str),
            Some("2.0.0")
        );
        assert_eq!(
            default_cat.get("from-yarn").map(String::as_str),
            Some("^3.1.0"),
            "Yarn npm: protocol prefix on semver range must be normalized"
        );
        assert_eq!(
            default_cat.get("from-yarn-tag").map(String::as_str),
            Some("next"),
            "Yarn npm: protocol prefix on dist-tag must be stripped"
        );
        assert_eq!(
            default_cat.get("aliased-pkg").map(String::as_str),
            Some("npm:real-pkg@^1.2.0"),
            "genuine npm: package alias must be preserved"
        );
        assert_eq!(
            default_cat.get("aliased-v-pkg").map(String::as_str),
            Some("npm:v8-to-istanbul@^9.0.0"),
            "npm: alias starting with v<digit> must not be corrupted"
        );
        assert_eq!(
            default_cat.get("aliased-digit-pkg").map(String::as_str),
            Some("npm:7zip-bin@^5.2.0"),
            "npm: alias starting with a digit must not be corrupted"
        );
        assert_eq!(
            default_cat
                .get("overridden-by-named-default")
                .map(String::as_str),
            Some("4.0.0"),
            "catalogs.default must win over top-level catalog in .yarnrc.yml"
        );
        assert_eq!(
            ws.root_package
                .catalogs
                .get("build")
                .and_then(|c| c.get("esbuild"))
                .map(String::as_str),
            Some("0.25.0")
        );

        // Open-dir root discovery must also merge .yarnrc.yml catalogs identically.
        let root_dir =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        let open_ws = discover_workspace_from_open_root(dir.path(), &root_dir, &member)
            .expect("discover_workspace_from_open_root with .yarnrc.yml")
            .expect("open workspace found");
        assert_eq!(
            open_ws
                .root_package
                .catalogs
                .get("build")
                .and_then(|c| c.get("esbuild"))
                .map(String::as_str),
            Some("0.25.0")
        );

        // Malformed .yarnrc.yml must fail closed.
        fs::write(dir.path().join(".yarnrc.yml"), "catalog:\n  - not-a-map\n").unwrap();
        assert!(
            matches!(discover_workspace(&member), Err(WorkspaceError::Parse(_))),
            "malformed .yarnrc.yml must return WorkspaceError::Parse"
        );

        // Symlink .yarnrc.yml must be rejected on Unix.
        #[cfg(unix)]
        {
            let target = dir.path().join("elsewhere.yml");
            fs::write(&target, "catalog:\n  x: '1.0.0'\n").unwrap();
            fs::remove_file(dir.path().join(".yarnrc.yml")).unwrap();
            std::os::unix::fs::symlink(&target, dir.path().join(".yarnrc.yml")).unwrap();
            assert!(
                matches!(discover_workspace(&member), Err(WorkspaceError::Io(_))),
                "symlink .yarnrc.yml must be rejected"
            );
        }
    }

    #[test]
    fn yarnrc_catalog_accepts_unquoted_numeric_scalars_and_rejects_nested_maps() {
        let dir = tempfile::TempDir::new().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"root","workspaces":["packages/*"]}"#,
        )
        .unwrap();
        let member = dir.path().join("packages/a");
        fs::create_dir_all(&member).unwrap();
        fs::write(
            member.join("package.json"),
            r#"{"name":"a","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join(".yarnrc.yml"),
            "catalog:\n  typescript: 5.4\n  node-types: 20\ncatalogs:\n  tools:\n    eslint: 9.0\n",
        )
        .unwrap();

        let ws = discover_workspace(&member).unwrap().unwrap();
        assert_eq!(
            ws.root_package
                .catalogs
                .get("default")
                .and_then(|c| c.get("typescript"))
                .map(String::as_str),
            Some("5.4")
        );
        assert_eq!(
            ws.root_package
                .catalogs
                .get("default")
                .and_then(|c| c.get("node-types"))
                .map(String::as_str),
            Some("20")
        );
        assert_eq!(
            ws.root_package
                .catalogs
                .get("tools")
                .and_then(|c| c.get("eslint"))
                .map(String::as_str),
            Some("9.0")
        );

        fs::write(
            dir.path().join(".yarnrc.yml"),
            "catalog:\n  bad:\n    nested: true\n",
        )
        .unwrap();
        assert!(matches!(
            discover_workspace(&member),
            Err(WorkspaceError::Parse(_))
        ));
    }

    #[test]
    fn open_root_workspace_discovery_skips_regular_files_and_evicts_parent_cache() {
        let dir = tempfile::tempdir().unwrap();
        let mut expected = Vec::new();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["groups/*/sub/*"]}"#,
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("groups")).unwrap();
        fs::write(dir.path().join("groups/README.md"), "not a dir").unwrap();
        for idx in 0..10 {
            let member = dir.path().join(format!("groups/g{idx}/sub/pkg{idx}"));
            fs::create_dir_all(&member).unwrap();
            fs::write(
                dir.path().join(format!("groups/g{idx}/sub/notes.txt")),
                "regular file",
            )
            .unwrap();
            let name = format!("@ws/pkg{idx}");
            fs::write(
                member.join("package.json"),
                format!(r#"{{"name":"{name}","version":"1.0.0"}}"#),
            )
            .unwrap();
            expected.push(name);
        }
        expected.sort_unstable();

        let root_dir =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        let ws = discover_workspace_from_open_root(dir.path(), &root_dir, dir.path())
            .unwrap()
            .unwrap();
        let mut names: Vec<_> = ws
            .members
            .iter()
            .filter_map(|m| m.package.name.as_deref())
            .collect();
        names.sort_unstable();
        assert_eq!(names, expected);
    }

    #[test]
    fn publish_workspace_generation_tree_detects_manifest_edit_and_removal() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        let mut expected_by_name = HashMap::new();
        let mut expected_paths = Vec::new();
        for idx in 0..24 {
            let member = root.join(format!("packages/pkg-{idx:02}"));
            fs::create_dir_all(&member).unwrap();
            let name = format!("@ws/pkg-{idx:02}");
            fs::write(
                member.join("package.json"),
                format!(r#"{{"name":"{name}","version":"1.0.0"}}"#),
            )
            .unwrap();
            expected_by_name.insert(name, member.clone());
            expected_paths.push(member);
        }

        let root_dir =
            cap_std::fs::Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let (ws, generation) =
            discover_release_workspace_with_generation_from_open_root(&root, &root_dir, &root)
                .unwrap()
                .unwrap();
        assert_eq!(ws.members.len(), 24);
        assert!(generation.is_current(&root_dir).unwrap());

        fs::write(
            root.join("packages/pkg-19/package.json"),
            r#"{"name":"@ws/pkg-19","version":"1.0.1","description":"changed"}"#,
        )
        .unwrap();
        assert!(!generation.is_current(&root_dir).unwrap());

        let refreshed = capture_publish_workspace_generation_from_open_root(
            &root,
            &root_dir,
            &expected_by_name,
            &expected_paths,
        )
        .unwrap();
        assert!(refreshed.is_current(&root_dir).unwrap());

        fs::remove_file(root.join("packages/pkg-03/package.json")).unwrap();
        assert!(!refreshed.is_current(&root_dir).unwrap());
    }

    #[test]
    fn publish_workspace_generation_tree_detects_directory_addition_and_untracked_ancestor_creation()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*","tools/sub/*"]}"#,
        )
        .unwrap();
        fs::create_dir_all(root.join("packages/pkg-00")).unwrap();
        fs::create_dir_all(root.join("packages/empty-leaf")).unwrap();
        fs::create_dir_all(root.join("tools")).unwrap();
        #[cfg(unix)]
        {
            let past =
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
            let times = std::fs::FileTimes::new().set_modified(past);
            std::fs::File::open(root.join("tools"))
                .unwrap()
                .set_times(times)
                .unwrap();
        }
        fs::write(
            root.join("packages/pkg-00/package.json"),
            r#"{"name":"@ws/pkg-00","version":"1.0.0"}"#,
        )
        .unwrap();

        let root_dir =
            cap_std::fs::Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let (_, generation) =
            discover_release_workspace_with_generation_from_open_root(&root, &root_dir, &root)
                .unwrap()
                .unwrap();
        assert!(generation.is_current(&root_dir).unwrap());

        #[cfg(not(unix))]
        std::thread::sleep(std::time::Duration::from_millis(25));
        fs::create_dir_all(root.join("tools/sub/new-pkg")).unwrap();
        assert!(!generation.is_current(&root_dir).unwrap());
    }

    #[test]
    fn release_discovery_rejects_non_string_member_name() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        fs::create_dir_all(root.join("packages/bad")).unwrap();
        fs::write(
            root.join("packages/bad/package.json"),
            r#"{"name":42,"version":"1.0.0"}"#,
        )
        .unwrap();

        let root_dir =
            cap_std::fs::Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let Err(error) =
            discover_release_workspace_with_generation_from_open_root(&root, &root_dir, &root)
        else {
            panic!("expected parse error for non-string member name");
        };
        assert!(
            matches!(error, WorkspaceError::Parse(_)),
            "expected parse error for non-string member name, got {error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn publish_workspace_generation_tree_detects_manifest_replaced_by_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        let member = root.join("packages/pkg-05");
        fs::create_dir_all(&member).unwrap();
        fs::write(
            member.join("package.json"),
            r#"{"name":"@ws/pkg-05","version":"1.0.0"}"#,
        )
        .unwrap();

        let root_dir =
            cap_std::fs::Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let (_, generation) =
            discover_release_workspace_with_generation_from_open_root(&root, &root_dir, &root)
                .unwrap()
                .unwrap();
        assert!(generation.is_current(&root_dir).unwrap());

        let outside = tempfile::tempdir().unwrap();
        let outside_manifest = outside.path().join("package.json");
        fs::write(
            &outside_manifest,
            r#"{"name":"@ws/pkg-05","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::remove_file(member.join("package.json")).unwrap();
        std::os::unix::fs::symlink(&outside_manifest, member.join("package.json")).unwrap();
        assert!(!generation.is_current(&root_dir).unwrap());
    }

    #[test]
    fn release_workspace_discovery_rejects_duplicate_json_name_keys() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        let member = root.join("packages/dup-key");
        fs::create_dir_all(&member).unwrap();
        fs::write(
            member.join("package.json"),
            r#"{"name":"@ws/first","name":"@ws/second","version":"1.0.0"}"#,
        )
        .unwrap();

        let root_dir =
            cap_std::fs::Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let err =
            discover_release_workspace_with_generation_from_open_root(&root, &root_dir, &root)
                .err()
                .expect("duplicate JSON name keys must be rejected");
        assert!(
            err.to_string().contains("duplicate field"),
            "unexpected error: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn discover_workspace_for_env_contracts_propagates_fatal_manifest_inspect_errors() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(root.join("apps/web")).unwrap();
        fs::create_dir_all(root.join("packages/loop")).unwrap();
        fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["apps/*","packages/*"]}"#,
        )
        .unwrap();
        fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","dependencies":{"@acme/loop":"^1.0.0"}}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink("package.json", root.join("packages/loop/package.json"))
            .unwrap();

        let err = discover_workspace_for_env_contracts(&root.join("apps/web"))
            .expect_err("self-referential symlink package.json must fail discovery");
        assert!(
            err.to_string().contains("failed to inspect"),
            "unexpected error: {err}"
        );

        // Remove the symlink loop and test an unreadable member directory (chmod 000).
        fs::remove_dir_all(root.join("packages/loop")).unwrap();
        let locked = root.join("packages/locked");
        fs::create_dir_all(&locked).unwrap();
        fs::write(
            locked.join("package.json"),
            r#"{"name":"@acme/locked","version":"1.0.0"}"#,
        )
        .unwrap();

        use std::os::unix::fs::PermissionsExt as _;
        // SAFETY: POSIX geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
            let perm_err = discover_workspace_for_env_contracts(&root.join("apps/web"));
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                perm_err.is_err(),
                "unreadable sibling directory must fail discovery instead of being downgraded"
            );

            // A search-only (0111) directory must keep regular manifests as soft
            // unreadable, resolve in-root symlinked manifests, drop out-of-root
            // symlinked manifests, and keep symlink loops fatal.
            let target = root.join("packages/target");
            let inroot_dir = root.join("packages/inroot");
            let escape_dir = root.join("packages/escape");
            let outside = tempfile::tempdir().unwrap();
            let outside_manifest = outside.path().join("package.json");
            fs::create_dir_all(&target).unwrap();
            fs::create_dir_all(&inroot_dir).unwrap();
            fs::create_dir_all(&escape_dir).unwrap();
            fs::write(
                target.join("package.json"),
                r#"{"name":"@acme/target","version":"1.0.0"}"#,
            )
            .unwrap();
            fs::write(
                &outside_manifest,
                r#"{"name":"@acme/outside","version":"1.0.0"}"#,
            )
            .unwrap();
            std::os::unix::fs::symlink("../target/package.json", inroot_dir.join("package.json"))
                .unwrap();
            std::os::unix::fs::symlink(&outside_manifest, escape_dir.join("package.json")).unwrap();

            let loop_0111 = root.join("packages/loop-0111");
            fs::create_dir_all(&loop_0111).unwrap();
            std::os::unix::fs::symlink("package.json", loop_0111.join("package.json")).unwrap();
            fs::set_permissions(&loop_0111, fs::Permissions::from_mode(0o111)).unwrap();
            let loop_0111_err = discover_workspace_for_env_contracts(&root.join("apps/web"));
            fs::set_permissions(&loop_0111, fs::Permissions::from_mode(0o755)).unwrap();
            fs::remove_dir_all(&loop_0111).unwrap();
            assert!(
                loop_0111_err.is_err(),
                "symlink loop manifest inside a 0111 directory must stay fatal"
            );

            fs::set_permissions(&locked, fs::Permissions::from_mode(0o111)).unwrap();
            fs::set_permissions(&inroot_dir, fs::Permissions::from_mode(0o111)).unwrap();
            fs::set_permissions(&escape_dir, fs::Permissions::from_mode(0o111)).unwrap();
            let discovered = discover_workspace_for_env_contracts(&root.join("apps/web"));
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&inroot_dir, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&escape_dir, fs::Permissions::from_mode(0o755)).unwrap();

            let discovered = discovered
                .expect("0111 directories with regular or valid symlink manifests must not fail")
                .expect("workspace");
            // Linux opens directories with `O_PATH` (search-only 0111 succeeds),
            // whereas macOS requires read permission (`O_RDONLY`) and records the
            // manifest as soft unreadable instead of failing discovery fatally.
            #[cfg(target_os = "linux")]
            assert!(
                discovered
                    .workspace
                    .members
                    .iter()
                    .any(|m| m.path == locked)
                    && !discovered.unreadable_members.contains_key(&locked),
                "0111 dir with regular package.json should resolve via O_PATH on Linux"
            );
            #[cfg(not(target_os = "linux"))]
            assert!(
                discovered.unreadable_members.contains_key(&locked),
                "0111 dir with regular package.json must be recorded as soft unreadable"
            );
            assert!(
                !discovered.unreadable_members.contains_key(&inroot_dir),
                "0111 dir with in-root symlinked manifest must resolve cleanly"
            );
            assert!(
                discovered
                    .workspace
                    .members
                    .iter()
                    .any(|m| m.path == inroot_dir),
                "in-root symlinked manifest inside 0111 dir must be discovered"
            );
            assert!(
                !discovered.unreadable_members.contains_key(&escape_dir)
                    && !discovered
                        .workspace
                        .members
                        .iter()
                        .any(|m| m.path == escape_dir),
                "out-of-root symlinked manifest inside 0111 dir must be dropped silently"
            );
        }
    }

    #[test]
    fn publish_projection_loads_workspace_alias_target_member() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        let rel_a = root.join("packages/rel-a");
        let rel_b = root.join("packages/rel-b");
        std::fs::create_dir_all(&rel_a).unwrap();
        std::fs::create_dir_all(&rel_b).unwrap();
        std::fs::write(
            rel_a.join("package.json"),
            r#"{"name":"rel-a","version":"1.2.3"}"#,
        )
        .unwrap();
        let rel_b_manifest =
            r#"{"name":"rel-b","version":"1.0.0","dependencies":{"al":"workspace:rel-a@^"}}"#;
        std::fs::write(rel_b.join("package.json"), rel_b_manifest).unwrap();

        let root_dir =
            cap_std::fs::Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let mut by_name = HashMap::new();
        by_name.insert("rel-a".to_string(), rel_a.clone());
        by_name.insert("rel-b".to_string(), rel_b.clone());
        let member_paths = vec![rel_a, rel_b.clone()];
        let generation = capture_publish_workspace_generation_from_open_root(
            &root,
            &root_dir,
            &by_name,
            &member_paths,
        )
        .unwrap();
        let context = PublishProjectionContext {
            member_paths_by_name: &by_name,
            member_paths: &member_paths,
            generation: &generation,
            validate_generation: true,
        };
        let ws = read_publish_projection_from_open_root(
            &root,
            &root_dir,
            &rel_b,
            rel_b_manifest,
            &context,
        )
        .unwrap();
        assert!(
            ws.members
                .iter()
                .any(|m| m.package.name.as_deref() == Some("rel-a")),
            "workspace alias target `rel-a` must be loaded in publish projection: {:?}",
            ws.members
                .iter()
                .map(|m| m.package.name.as_deref())
                .collect::<Vec<_>>()
        );
    }

    #[cfg(unix)]
    #[test]
    fn discover_workspace_records_skipped_wildcard_and_literal_member_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("ws");
        let external = dir.path().join("external-lib");
        fs::create_dir_all(root.join("packages/real")).unwrap();
        fs::create_dir_all(&external).unwrap();
        create_package_json(
            &root,
            r#"{"name":"root","private":true,"workspaces":["packages/*","linked-literal"]}"#,
        );
        create_package_json(
            &root.join("packages/real"),
            r#"{"name":"real-pkg","version":"1.0.0"}"#,
        );
        create_package_json(&external, r#"{"name":"ext-pkg","version":"1.0.0"}"#);

        symlink(&external, root.join("packages/linked-wild")).unwrap();
        symlink(&external, root.join("linked-literal")).unwrap();

        let ws = discover_workspace(&root).unwrap().unwrap();
        assert_eq!(ws.members.len(), 1);
        assert_eq!(ws.members[0].package.name.as_deref(), Some("real-pkg"));
        let skipped_paths: Vec<&str> = ws
            .skipped_member_symlinks
            .iter()
            .map(|s| s.path.as_str())
            .collect();
        assert_eq!(
            skipped_paths,
            vec!["linked-literal", "packages/linked-wild"]
        );

        let open_root =
            cap_std::fs::Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let ws_open = discover_workspace_from_open_root(&root, &open_root, &root)
            .unwrap()
            .unwrap();
        let open_skipped_paths: Vec<&str> = ws_open
            .skipped_member_symlinks
            .iter()
            .map(|s| s.path.as_str())
            .collect();
        assert_eq!(
            open_skipped_paths,
            vec!["linked-literal", "packages/linked-wild"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn discover_workspace_rejects_member_directory_containing_backslash() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let bad_dir = root.join("packages").join(r"bad\name");
        fs::create_dir_all(&bad_dir).unwrap();
        create_package_json(
            root,
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        );
        create_package_json(&bad_dir, r#"{"name":"bad-pkg","version":"1.0.0"}"#);

        let err = discover_workspace(root).unwrap_err();
        assert!(
            err.to_string().contains("backslash") && err.to_string().contains(r"bad\name"),
            "expected backslash error naming offending folder, got: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn discover_workspace_watches_parent_of_symlinked_scan_root_ancestor() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("ws");
        let external_packages = dir.path().join("external-packages");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(external_packages.join("app")).unwrap();
        create_package_json(
            &root,
            r#"{"name":"root","private":true,"workspaces":["packages/app"]}"#,
        );
        create_package_json(
            &external_packages.join("app"),
            r#"{"name":"ext-app","version":"1.0.0"}"#,
        );
        symlink(&external_packages, root.join("packages")).unwrap();

        let ws = discover_workspace(&root).unwrap().unwrap();
        assert!(ws.members.is_empty());
        assert_eq!(ws.skipped_member_symlinks.len(), 1);
        assert_eq!(ws.skipped_member_symlinks[0].path, "packages");

        let watch = workspace_discovery_watch_targets(&root).unwrap();
        assert!(
            watch.absent_scan_roots.is_empty(),
            "symlinked ancestor must not be recorded as an absent scan root: {:?}",
            watch.absent_scan_roots
        );
        assert!(
            watch.existing_dirs.iter().any(|d| d.as_os_str().is_empty()),
            "workspace root parent of symlinked ancestor must be watched: {:?}",
            watch.existing_dirs
        );

        let snapshot = workspace_discovery_watch_snapshot(&root)
            .expect("watch snapshot must capture workspace root generation for top-level symlink");
        assert!(
            snapshot.absent_scan_roots.is_empty(),
            "symlinked top-level ancestor must not appear in snapshot absent_scan_roots"
        );
        assert!(
            snapshot
                .existing_dirs
                .iter()
                .any(|d| d.rel_path.as_os_str().is_empty()),
            "watch snapshot must include workspace root directory timestamp"
        );
    }
}
