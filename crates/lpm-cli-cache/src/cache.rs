//! `lpm cache` — manage ephemeral caches under `~/.lpm/cache/`.
//!
//! semantic flip: before this change, `lpm cache` operated on the
//! content-addressable package *store* (`~/.lpm/store/v1/`) despite the
//! name, while metadata, task, and runner caches were untouched. That is
//! fixed now: `lpm cache` only ever touches cache directories, and `lpm
//! store` is the single entry point for store maintenance.
//!
//! Surface:
//!   lpm cache clean                 cleans metadata + tasks + dlx
//!   lpm cache clean metadata        cleans one subcategory
//!   lpm cache clean tasks
//!   lpm cache clean dlx
//!   lpm cache path                  prints the cache root
//!   lpm cache path metadata         prints one subcategory path
//!   lpm cache status                reports local task cache usage + remote status
//!
//! No `--all` flag. If a user wants the store wiped too, they chain
//! `lpm cache clean && lpm store clean`. Keeping the command/directory
//! mapping one-to-one is the whole point of the rename.

use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _};
use cap_std::fs::Dir;
use lpm_cli_ui::install_ui;
use lpm_common::{
    LpmError, LpmRoot, format_bytes, try_acquire_capability_exclusive_lock,
    with_capability_exclusive_lock,
};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const RECENT_STORE_ACTIVITY_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, clap::Subcommand)]
pub enum CacheCmd {
    /// Remove ephemeral cache data.
    #[command(alias = "clear")]
    Clean {
        /// Cache category. Omit it to clean every category.
        #[arg(value_name = "CATEGORY")]
        category: Option<CacheCategory>,
    },

    /// Print the cache root or one category path.
    Path {
        /// Cache category. Omit it to print the cache root.
        #[arg(value_name = "CATEGORY")]
        category: Option<CacheCategory>,
    },

    /// Report local task-cache usage and remote-cache status.
    Status,

    /// Find package-store entries that registered projects no longer use.
    Prune {
        /// Remove eligible entries. Omit it for a dry-run.
        #[arg(long)]
        apply: bool,

        /// Restrict pruning to entries older than this duration (`30d`, `24h`).
        ///
        /// Without it, packages that projects link to in the global virtual store
        /// stay for 30 days after they were last installed or linked. `0d` removes
        /// every entry that no known project uses.
        #[arg(long, value_parser = super::cache_prune::parse_max_age)]
        max_age: Option<lpm_common::timestamp::Duration>,

        /// Use only this project's `node_modules` as the root set.
        #[arg(long, value_name = "PATH")]
        project: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum CacheCategory {
    Metadata,
    Tasks,
    Dlx,
}

impl CacheCategory {
    fn name(self) -> &'static str {
        match self {
            Self::Metadata => "metadata",
            Self::Tasks => "tasks",
            Self::Dlx => "dlx",
        }
    }

    fn path(self, root: &LpmRoot) -> PathBuf {
        match self {
            Self::Metadata => root.cache_metadata(),
            Self::Tasks => root.cache_tasks(),
            Self::Dlx => root.cache_dlx(),
        }
    }
}

/// Flags shared by every `lpm cache <action>` call site so the
/// dispatcher signature stays stable across actions. `clean` and `path`
/// ignore every field; `prune` reads them.
#[derive(Debug, Clone, Default)]
pub struct PruneFlags<'a> {
    /// Default `false` (dry-run); `true` actually removes orphans
    /// AND sweeps deferred global-install tombstones.
    pub apply: bool,
    /// Filter by `last_referenced_at` age (e.g., `30d`, `24h`).
    pub max_age: Option<lpm_common::timestamp::Duration>,
    /// Keep global-store packages that were installed or linked within this time,
    /// although no known project uses them: one may have moved. `max_age` takes
    /// its place.
    pub keep_recent_links: Option<lpm_common::timestamp::Duration>,
    /// Manual repair mode — use ONLY this project's `node_modules/`
    /// as the root set; ignore the registry.
    pub project: Option<&'a str>,
}

pub fn run<'fut, 'cb: 'fut>(
    action: CacheCmd,
    json_output: bool,
    on_status: &'fut mut (dyn FnMut() -> Result<(), LpmError> + Send + 'cb),
    clear_cached_profile: fn(&LpmRoot),
) -> lpm_common::BoxFuture<'fut, Result<(), LpmError>> {
    Box::pin(async move {
        let root = LpmRoot::from_env()?;

        match action {
            CacheCmd::Clean { category } => run_clean(&root, category, json_output),
            CacheCmd::Path { category } => {
                run_path(&root, category, json_output);
                Ok(())
            }
            CacheCmd::Prune {
                apply,
                max_age,
                project,
            } => {
                super::cache_prune::run(
                    &root,
                    json_output,
                    PruneFlags {
                        apply,
                        max_age,
                        keep_recent_links: Some(super::cache_prune::RECENT_LINKS),
                        project: project.as_deref(),
                    },
                    clear_cached_profile,
                )
                .await
            }
            CacheCmd::Status => on_status(),
        }
    })
}

// ─── clean ─────────────────────────────────────────────────────────────

fn run_clean(
    root: &LpmRoot,
    category: Option<CacheCategory>,
    json_output: bool,
) -> Result<(), LpmError> {
    let targets = resolve_targets(root, category);
    let open_roots = open_cache_roots(root)?;

    with_capability_exclusive_lock(
        &open_roots.cache,
        &root.cache_root(),
        OsStr::new(".clean.lock"),
        || {
            let mut cleaned: Vec<CleanedEntry> = Vec::new();
            let mut skipped: Vec<SkippedEntry> = Vec::new();
            for (name, dir) in &targets {
                let runtime_lock = if matches!(*name, "mcp" | "dlx") {
                    let lock_name = if *name == "mcp" {
                        ".mcp.lock"
                    } else {
                        ".dlx.lock"
                    };
                    match try_acquire_capability_exclusive_lock(
                        &open_roots.cache,
                        &root.cache_root(),
                        OsStr::new(lock_name),
                    )? {
                        Some(lock) => Some(lock),
                        None if category.is_some() => {
                            return Err(LpmError::Io(std::io::Error::new(
                                std::io::ErrorKind::ResourceBusy,
                                format!(
                                    "{} cache is in use; stop active sessions and retry",
                                    name.to_ascii_uppercase()
                                ),
                            )));
                        }
                        None => {
                            skipped.push(SkippedEntry {
                                category: name,
                                path: dir.clone(),
                                reason: "in use",
                            });
                            continue;
                        }
                    }
                } else {
                    None
                };
                let Some(bytes_freed) = (if *name == "tasks" {
                    clean_tasks_entry_preserving_owned(&open_roots.cache, OsStr::new(name))?
                } else {
                    remove_open_entry_with_size(&open_roots.cache, OsStr::new(name))?
                }) else {
                    continue;
                };
                drop(runtime_lock);
                cleaned.push(CleanedEntry {
                    category: name,
                    path: dir.clone(),
                    bytes_freed,
                });
            }

            // Windows keeps the sandbox access a package's scripts had in a
            // project with an AppContainer identity of the project's.
            let released_identities = if category.is_none() {
                let mut released = lpm_sandbox::release_identities_left_behind();
                for error in released.failed.drain(..) {
                    install_ui::warn_untrusted(&error.to_string());
                }
                released
            } else {
                lpm_sandbox::ReleasedIdentities::default()
            };

            if json_output {
                emit_clean_json(&cleaned, &skipped);
            } else {
                emit_clean_human(&cleaned, &skipped);
                for line in released_identities_lines(&released_identities) {
                    install_ui::done_untrusted(&line);
                }
            }

            // One-time notice: warn users who ran `lpm cache clean` expecting
            // the older store-wipe behavior. Only fires when the blanket form
            // was invoked, stdout is not JSON, and the store contains recently
            // touched packages. The marker file suppresses later repeats.
            if category.is_none() && !json_output {
                maybe_show_semantic_change_notice(root, &open_roots.lpm);
            }

            Ok(())
        },
    )
}

fn released_identities_lines(released: &lpm_sandbox::ReleasedIdentities) -> Vec<String> {
    let packages = |count: usize| format!("{count} package{}", if count == 1 { "" } else { "s" });
    let mut lines = Vec::new();
    if released.of_removed_projects > 0 {
        lines.push(format!(
            "Removed the sandbox access of {} in projects that no longer exist",
            packages(released.of_removed_projects)
        ));
    }
    if released.of_removed_packages > 0 {
        lines.push(format!(
            "Removed the sandbox access of {} that `lpm uninstall` had left behind",
            packages(released.of_removed_packages)
        ));
    }
    lines
}

struct OpenCacheRoots {
    lpm: Dir,
    cache: Dir,
}

fn open_cache_roots(root: &LpmRoot) -> Result<OpenCacheRoots, LpmError> {
    let root_path = root.root();
    let parent_path = root_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent_path)?;
    let parent = Dir::open_ambient_dir(parent_path, cap_std::ambient_authority())?;
    let root_name = root_path.file_name().ok_or_else(|| {
        LpmError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("LPM root has no final component: {}", root_path.display()),
        ))
    })?;
    let lpm = open_or_create_directory(&parent, root_name, root_path, "LPM root")?;
    let cache_path = root.cache_root();
    let cache = open_or_create_directory(&lpm, OsStr::new("cache"), &cache_path, "cache root")?;
    restrict_cache_directory(&cache)?;
    Ok(OpenCacheRoots { lpm, cache })
}

pub(super) fn open_or_create_directory(
    parent: &Dir,
    name: &OsStr,
    display: &Path,
    label: &str,
) -> Result<Dir, LpmError> {
    match parent.open_dir_nofollow(name) {
        Ok(directory) => validate_open_directory(directory, display, label),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match parent.create_dir(name) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
            let directory = parent.open_dir_nofollow(name).map_err(|error| {
                LpmError::Io(std::io::Error::new(
                    error.kind(),
                    format!(
                        "refusing {label} that is not a real directory at {}: {error}",
                        display.display()
                    ),
                ))
            })?;
            validate_open_directory(directory, display, label)
        }
        Err(error) => Err(LpmError::Io(std::io::Error::new(
            error.kind(),
            format!(
                "refusing {label} that is not a real directory at {}: {error}",
                display.display()
            ),
        ))),
    }
}

fn validate_open_directory(directory: Dir, display: &Path, label: &str) -> Result<Dir, LpmError> {
    let metadata = directory.dir_metadata()?;
    if !metadata.is_dir() || cap_metadata_is_link_or_reparse(&metadata) {
        return Err(LpmError::Io(std::io::Error::other(format!(
            "refusing {label} that is not a real directory at {}",
            display.display()
        ))));
    }
    Ok(directory)
}

#[cfg(unix)]
fn restrict_cache_directory(directory: &Dir) -> Result<(), LpmError> {
    use cap_std::fs::PermissionsExt as _;

    directory.set_permissions(".", cap_std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Unix implementation, which sets the directory mode"
)]
fn restrict_cache_directory(_directory: &Dir) -> Result<(), LpmError> {
    Ok(())
}

pub(super) fn remove_open_entry_with_size(
    parent: &Dir,
    name: &OsStr,
) -> Result<Option<u64>, LpmError> {
    let metadata = match parent.symlink_metadata(name) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if metadata.is_dir() && !cap_metadata_is_link_or_reparse(&metadata) {
        let directory = parent.open_dir_nofollow(name)?;
        let bytes = clear_open_directory(&directory)?;
        #[cfg(test)]
        written_after_clear_for_test(&directory);
        drop(directory);
        match parent.remove_dir(name) {
            Ok(()) => {}
            // What another process wrote since the directory was cleared,
            // such as an install's cache entries, stays with its directory.
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
                ) => {}
            Err(error) => return Err(error.into()),
        }
        Ok(Some(bytes))
    } else {
        let bytes = if metadata.is_file() && !cap_metadata_is_link_or_reparse(&metadata) {
            metadata.len()
        } else {
            0
        };
        match parent.remove_file_or_symlink(name) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(Some(bytes))
    }
}

#[cfg(test)]
static WRITE_AFTER_CLEAR: std::sync::Mutex<Option<std::ffi::OsString>> =
    std::sync::Mutex::new(None);

/// Writes the file `WRITE_AFTER_CLEAR` names into a directory just cleared,
/// as another process could before it's removed.
#[cfg(test)]
fn written_after_clear_for_test(directory: &Dir) {
    if let Some(name) = WRITE_AFTER_CLEAR
        .lock()
        .expect("write-after-clear lock")
        .take()
    {
        directory
            .write(name, b"written meanwhile")
            .expect("write after clear");
    }
}

fn clear_open_directory(directory: &Dir) -> Result<u64, LpmError> {
    let mut bytes = 0u64;
    for entry in directory.entries()? {
        let entry = entry?;
        if let Some(removed) = remove_open_entry_with_size(directory, &entry.file_name())? {
            bytes = bytes.saturating_add(removed);
        }
    }
    Ok(bytes)
}

const OWNED_OUTPUTS_DIR_NAME: &str = ".owned-outputs";
const OWNED_OUTPUTS_PROJECT_ROOT_FILE: &str = ".project-root";

fn clean_tasks_entry_preserving_owned(parent: &Dir, name: &OsStr) -> Result<Option<u64>, LpmError> {
    let metadata = match parent.symlink_metadata(name) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_dir() || cap_metadata_is_link_or_reparse(&metadata) {
        return remove_open_entry_with_size(parent, name);
    }

    let directory = parent.open_dir_nofollow(name)?;
    let mut bytes = 0u64;
    let mut removed_any = false;
    let mut has_owned_outputs = false;

    for entry in directory.entries()? {
        let entry = entry?;
        let entry_name = entry.file_name();
        if entry_name == OsStr::new(OWNED_OUTPUTS_DIR_NAME) {
            has_owned_outputs = true;
            continue;
        }
        if let Some(removed) = remove_open_entry_with_size(&directory, &entry_name)? {
            bytes = bytes.saturating_add(removed);
            removed_any = true;
        }
    }

    if has_owned_outputs {
        prune_stale_owned_output_projects(&directory)?;
        // If pruning removed every project subfolder, drop the empty `.owned-outputs` dir too.
        if let Ok(owned_dir) = directory.open_dir_nofollow(OWNED_OUTPUTS_DIR_NAME)
            && owned_dir.entries().is_ok_and(|mut it| it.next().is_none())
        {
            drop(owned_dir);
            let _ = directory.remove_dir(OWNED_OUTPUTS_DIR_NAME);
        }
    }

    #[cfg(test)]
    written_after_clear_for_test(&directory);
    drop(directory);

    match parent.remove_dir(name) {
        Ok(()) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
            ) => {}
        Err(error) => return Err(error.into()),
    }

    if removed_any {
        Ok(Some(bytes))
    } else {
        Ok(None)
    }
}

fn prune_stale_owned_output_projects(tasks_dir: &Dir) -> Result<(), LpmError> {
    let owned_dir = match tasks_dir.open_dir_nofollow(OWNED_OUTPUTS_DIR_NAME) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Ok(()),
    };
    let Ok(meta) = owned_dir.dir_metadata() else {
        return Ok(());
    };
    if !meta.is_dir() || cap_metadata_is_link_or_reparse(&meta) {
        return Ok(());
    }
    for entry in owned_dir.entries()? {
        let entry = entry?;
        let name = entry.file_name();
        let Ok(entry_meta) = owned_dir.symlink_metadata(&name) else {
            continue;
        };
        if !entry_meta.is_dir() || cap_metadata_is_link_or_reparse(&entry_meta) {
            continue;
        }
        let Ok(project_dir) = owned_dir.open_dir_nofollow(&name) else {
            continue;
        };
        let root_path_missing = match project_dir.read(OWNED_OUTPUTS_PROJECT_ROOT_FILE) {
            Ok(bytes) => decode_recorded_project_path(&bytes).is_some_and(|recorded| {
                matches!(
                    std::fs::symlink_metadata(&recorded),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound
                )
            }),
            Err(_) => false,
        };
        drop(project_dir);
        if root_path_missing {
            let _ = remove_open_entry_with_size(&owned_dir, &name);
        }
    }
    Ok(())
}

fn decode_recorded_project_path(bytes: &[u8]) -> Option<PathBuf> {
    if bytes.is_empty() || bytes.len() > 64 * 1024 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        Some(PathBuf::from(OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes).ok().map(PathBuf::from)
    }
}

#[cfg(not(windows))]
pub(super) fn cap_metadata_is_link_or_reparse(metadata: &cap_std::fs::Metadata) -> bool {
    metadata.is_symlink()
}

#[cfg(windows)]
pub(super) fn cap_metadata_is_link_or_reparse(metadata: &cap_std::fs::Metadata) -> bool {
    use cap_std::fs::MetadataExt as _;

    metadata.file_attributes() & 0x400 != 0
}

fn resolve_targets(
    root: &LpmRoot,
    category: Option<CacheCategory>,
) -> Vec<(&'static str, PathBuf)> {
    match category {
        // A cleanup of everything also removes the npm MCP runtime an older
        // `lpm mcp serve` left behind, unless an older `lpm` still runs it.
        None => vec![
            ("metadata", root.cache_metadata()),
            ("tasks", root.cache_tasks()),
            ("dlx", root.cache_dlx()),
            ("mcp", root.retired_mcp_runtime()),
        ],
        Some(category) => vec![(category.name(), category.path(root))],
    }
}

struct CleanedEntry {
    category: &'static str,
    path: PathBuf,
    bytes_freed: u64,
}

struct SkippedEntry {
    category: &'static str,
    path: PathBuf,
    reason: &'static str,
}

fn emit_clean_json(cleaned: &[CleanedEntry], skipped: &[SkippedEntry]) {
    let entries: Vec<_> = cleaned
        .iter()
        .map(|c| {
            serde_json::json!({
                "category": c.category,
                "path": c.path.display().to_string(),
                "bytes_freed": c.bytes_freed,
                "freed": format_bytes(c.bytes_freed),
            })
        })
        .collect();
    let skipped_entries: Vec<_> = skipped
        .iter()
        .map(|entry| {
            serde_json::json!({
                "category": entry.category,
                "path": entry.path.display().to_string(),
                "reason": entry.reason,
            })
        })
        .collect();
    let total: u64 = cleaned.iter().map(|c| c.bytes_freed).sum();
    let json = serde_json::json!({
        "success": true,
        "cleaned": entries,
        "skipped": skipped_entries,
        "total_bytes_freed": total,
        "total_freed": format_bytes(total),
    });
    println!("{}", serde_json::to_string_pretty(&json).unwrap());
}

fn emit_clean_human(cleaned: &[CleanedEntry], skipped: &[SkippedEntry]) {
    let total: u64 = cleaned.iter().map(|c| c.bytes_freed).sum();
    if cleaned.is_empty() {
        if skipped.is_empty() {
            install_ui::done("Cache is already empty");
        }
    } else if skipped.is_empty() && total == 0 {
        install_ui::done("Cache is already empty");
    } else if cleaned.len() == 1 {
        let entry = &cleaned[0];
        install_ui::done_untrusted(&format!(
            "Cleared {} cache · freed {}",
            entry.category,
            format_bytes(total)
        ));
    } else {
        install_ui::done_untrusted(&format!(
            "Cleared {} cache directories · freed {}",
            cleaned.len(),
            format_bytes(total)
        ));
    }
    for entry in skipped {
        install_ui::warn_untrusted(&format!(
            "{} cache was not cleared because it is {}",
            entry.category, entry.reason
        ));
    }
}

// ─── path ──────────────────────────────────────────────────────────────

fn run_path(root: &LpmRoot, category: Option<CacheCategory>, json_output: bool) {
    let path = match category {
        None => root.cache_root(),
        Some(category) => category.path(root),
    };
    if json_output {
        let json = serde_json::json!({
            "success": true,
            "path": path.display().to_string(),
        });
        println!("{}", serde_json::to_string_pretty(&json).unwrap());
    } else {
        println!(
            "{}",
            lpm_cli_ui::install_ui::terminal_line!("{}", path.display().to_string())
        );
    }
}

// ─── helpers ───────────────────────────────────────────────────────────

/// Recursively compute the on-disk size of a directory in bytes.
/// Exposed to sibling command modules so `lpm store clean` can report the
/// freed size without duplicating the walker.
pub fn dir_size(path: &Path) -> std::io::Result<u64> {
    let root_metadata = std::fs::symlink_metadata(path)?;
    if !root_metadata.is_dir() || root_metadata.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            format!("not a real directory: {}", path.display()),
        ));
    }
    dir_size_inner(path)
}

fn dir_size_inner(path: &Path) -> std::io::Result<u64> {
    let mut total: u64 = 0;
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_dir() {
            total = total.saturating_add(dir_size_inner(&entry.path())?);
        } else if ft.is_file() {
            total = total.saturating_add(entry.metadata()?.len());
        }
        // Symlinks are not followed; their on-disk size is the link
        // inode's own footprint, which is negligible and not interesting
        // to display.
    }
    Ok(total)
}

/// Emit the one-time semantic-change banner if appropriate. Best-effort:
/// any I/O error during marker creation is swallowed because the notice
/// is purely advisory — failing to suppress it next time is a minor
/// annoyance, not a correctness issue.
fn maybe_show_semantic_change_notice(root: &LpmRoot, lpm: &Dir) {
    let marker = root.cache_clean_notice_marker();
    let Some(marker_name) = marker.file_name() else {
        return;
    };
    if lpm.symlink_metadata(marker_name).is_ok() {
        return;
    }
    if !store_has_recent_children(&root.store_v1(), RECENT_STORE_ACTIVITY_WINDOW) {
        return;
    }
    emit_semantic_change_notice();
    let mut options = cap_std::fs::OpenOptions::new();
    options
        .create_new(true)
        .write(true)
        .follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let _ = lpm.open_with(marker_name, &options);
}

fn emit_semantic_change_notice() {
    install_ui::warn("cache clean left the package store untouched");
    for line in semantic_change_notice_details() {
        install_ui::detail_line(line);
    }
}

fn semantic_change_notice_details() -> Vec<install_ui::TerminalLine> {
    vec![
        lpm_cli_ui::install_ui::terminal_line!(
            "  {} `lpm cache clean` now cleans metadata, task, and dlx caches only.",
            install_ui::dim("note")
        ),
        lpm_cli_ui::install_ui::terminal_line!(
            "  {} Use {} for reference-aware cleanup.",
            install_ui::dim("command"),
            install_ui::yellow("lpm cache prune --apply")
        ),
        lpm_cli_ui::install_ui::terminal_line!(
            "  {} Use {} to wipe the store.",
            install_ui::dim("command"),
            install_ui::yellow("lpm store clean")
        ),
    ]
}

/// True when `dir` has at least one direct child modified within `max_age`.
/// Used to detect whether the store has been touched recently enough that
/// the semantic-change notice is worth emitting. Absent dir / IO errors
/// both map to `false` — no recent activity by our lights.
fn store_has_recent_children(dir: &Path, max_age: Duration) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        let Ok(mtime) = meta.modified() else { continue };
        if now.duration_since(mtime).is_ok_and(|age| age < max_age) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    #[test]
    fn clean_keeps_a_directory_another_process_wrote_to_after_clearing_it() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("metadata")).unwrap();
        std::fs::write(root.path().join("metadata/old.json"), "old").unwrap();
        let parent = Dir::open_ambient_dir(root.path(), cap_std::ambient_authority()).unwrap();
        *WRITE_AFTER_CLEAR.lock().unwrap() = Some("new.json".into());

        let removed = remove_open_entry_with_size(&parent, OsStr::new("metadata"));

        assert_eq!(
            removed.unwrap(),
            Some(3),
            "the old entry's bytes were cleared"
        );
        assert!(!root.path().join("metadata/old.json").exists());
        assert_eq!(
            std::fs::read_to_string(root.path().join("metadata/new.json")).unwrap(),
            "written meanwhile"
        );
    }

    use super::*;
    use tempfile::TempDir;

    fn setup(tmp: &TempDir) -> LpmRoot {
        LpmRoot::from_dir(tmp.path())
    }

    fn scoped_lpm_home(path: &Path) -> lpm_cli_test_support::test_env::ScopedEnv {
        lpm_cli_test_support::test_env::ScopedEnv::set([("LPM_HOME", path.as_os_str().to_owned())])
    }

    fn populate(dir: &Path, files: &[&str]) {
        std::fs::create_dir_all(dir).unwrap();
        for name in files {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
    }

    #[test]
    fn released_sandbox_access_is_reported_by_why_it_was_left() {
        let released = |of_removed_projects, of_removed_packages| lpm_sandbox::ReleasedIdentities {
            of_removed_projects,
            of_removed_packages,
            failed: Vec::new(),
        };

        assert!(released_identities_lines(&released(0, 0)).is_empty());
        assert_eq!(
            released_identities_lines(&released(2, 0)),
            ["Removed the sandbox access of 2 packages in projects that no longer exist"]
        );
        assert_eq!(
            released_identities_lines(&released(3, 1)),
            [
                "Removed the sandbox access of 3 packages in projects that no longer exist",
                "Removed the sandbox access of 1 package that `lpm uninstall` had left behind",
            ]
        );
    }

    #[test]
    fn resolve_targets_no_subcategory_returns_all_four() {
        let tmp = TempDir::new().unwrap();
        let root = setup(&tmp);
        let targets = resolve_targets(&root, None);
        let names: Vec<&str> = targets.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, vec!["metadata", "tasks", "dlx", "mcp"]);
    }

    #[test]
    fn resolve_targets_subcategory_returns_one() {
        let tmp = TempDir::new().unwrap();
        let root = setup(&tmp);
        for (category, name) in [
            (CacheCategory::Metadata, "metadata"),
            (CacheCategory::Tasks, "tasks"),
            (CacheCategory::Dlx, "dlx"),
        ] {
            let targets = resolve_targets(&root, Some(category));
            assert_eq!(targets.len(), 1);
            assert_eq!(targets[0].0, name);
        }
    }

    #[test]
    fn semantic_change_notice_details_use_slim_body_roles() {
        let details = semantic_change_notice_details();
        let joined = details
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        let joined = console::strip_ansi_codes(&joined).into_owned();

        assert!(
            joined
                .contains("note `lpm cache clean` now cleans metadata, task, and dlx caches only."),
            "notice should explain the new cache-clean scope: {joined}"
        );
        assert!(
            joined.contains("command Use lpm cache prune --apply")
                && joined.contains("command Use lpm store clean"),
            "notice should include command detail rows: {joined}"
        );
    }

    #[test]
    fn clean_without_subcategory_clears_all_cache_dirs_only() {
        let tmp = TempDir::new().unwrap();
        let root = setup(&tmp);

        populate(&root.cache_metadata(), &["a.json"]);
        populate(&root.cache_tasks(), &["b.json"]);
        populate(&root.cache_dlx().join("hash1"), &["package.json"]);
        populate(
            &root.retired_mcp_runtime().join("runtime"),
            &["package.json"],
        );

        // Plant store state to prove we DON'T touch it.
        populate(&root.store_v1().join("react@19.0.0"), &["index.js"]);

        run_clean(&root, None, true).unwrap();

        assert!(!root.cache_metadata().exists(), "metadata should be gone");
        assert!(!root.cache_tasks().exists(), "tasks should be gone");
        assert!(!root.cache_dlx().exists(), "dlx should be gone");
        assert!(
            !root.retired_mcp_runtime().exists(),
            "the retired MCP runtime should be gone"
        );
        assert!(
            root.store_v1().join("react@19.0.0").exists(),
            "store must be untouched"
        );
    }

    #[test]
    fn clean_with_subcategory_touches_only_that_subcategory() {
        let tmp = TempDir::new().unwrap();
        let root = setup(&tmp);

        populate(&root.cache_metadata(), &["a.json"]);
        populate(&root.cache_tasks(), &["b.json"]);
        populate(&root.cache_dlx().join("hash1"), &["package.json"]);
        populate(
            &root.retired_mcp_runtime().join("runtime"),
            &["package.json"],
        );

        run_clean(&root, Some(CacheCategory::Metadata), true).unwrap();

        assert!(!root.cache_metadata().exists());
        assert!(root.cache_tasks().join("b.json").exists());
        assert!(root.cache_dlx().join("hash1").join("package.json").exists());
        assert!(
            root.retired_mcp_runtime()
                .join("runtime/package.json")
                .exists()
        );
    }

    #[test]
    fn clean_keeps_a_retired_mcp_runtime_an_older_lpm_still_runs() {
        let tmp = TempDir::new().unwrap();
        let root = setup(&tmp);
        populate(
            &root.retired_mcp_runtime().join("runtime"),
            &["package.json"],
        );
        let lock_path = root.retired_mcp_runtime_lock();
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            lpm_common::with_shared_lock(lock_path, || {
                held_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok::<_, LpmError>(())
            })
        });
        held_rx.recv().unwrap();

        run_clean(&root, None, true).unwrap();
        assert!(
            root.retired_mcp_runtime()
                .join("runtime/package.json")
                .exists()
        );

        release_tx.send(()).unwrap();
        holder.join().unwrap().unwrap();
    }

    #[test]
    fn clean_does_not_touch_store_even_without_subcategory() {
        // `cache clean` must never reach into the store, regardless of flags.
        let tmp = TempDir::new().unwrap();
        let root = setup(&tmp);

        populate(&root.cache_metadata(), &["a.json"]);
        populate(&root.store_v1().join("lodash@4.17.21"), &["index.js"]);
        populate(&root.store_v1().join("react@19.0.0"), &["index.js"]);

        run_clean(&root, None, true).unwrap();

        assert!(!root.cache_metadata().exists());
        assert!(root.store_v1().join("lodash@4.17.21").exists());
        assert!(root.store_v1().join("react@19.0.0").exists());
    }

    #[test]
    fn store_has_recent_children_detects_recent_mtime() {
        let tmp = TempDir::new().unwrap();
        let root = setup(&tmp);
        populate(&root.store_v1().join("pkg@1.0.0"), &["index.js"]);
        assert!(store_has_recent_children(
            &root.store_v1(),
            Duration::from_secs(3600)
        ));
    }

    #[test]
    fn store_has_recent_children_returns_false_for_missing_dir() {
        let tmp = TempDir::new().unwrap();
        let root = setup(&tmp);
        assert!(!store_has_recent_children(
            &root.store_v1(),
            Duration::from_secs(3600)
        ));
    }

    #[test]
    fn banner_writes_marker_on_first_cache_clean_with_store_activity() {
        let tmp = TempDir::new().unwrap();
        let root = setup(&tmp);
        populate(&root.store_v1().join("pkg@1.0.0"), &["index.js"]);
        populate(&root.cache_metadata(), &["a.json"]);

        // Human-readable path triggers the notice; JSON path deliberately
        // does not (see emit_clean_json callers). This test exercises the
        // human branch.
        run_clean(&root, None, false).unwrap();

        assert!(
            root.cache_clean_notice_marker().exists(),
            "marker should be created after first notice fires"
        );
    }

    #[test]
    fn banner_is_idempotent_second_run_noop() {
        let tmp = TempDir::new().unwrap();
        let root = setup(&tmp);
        populate(&root.store_v1().join("pkg@1.0.0"), &["index.js"]);
        populate(&root.cache_metadata(), &["a.json"]);

        run_clean(&root, None, false).unwrap();
        // Capture marker mtime; second run must not rewrite it.
        let first_mtime = std::fs::metadata(root.cache_clean_notice_marker())
            .unwrap()
            .modified()
            .unwrap();

        populate(&root.cache_metadata(), &["a.json"]);
        run_clean(&root, None, false).unwrap();

        let second_mtime = std::fs::metadata(root.cache_clean_notice_marker())
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(first_mtime, second_mtime, "marker must not be rewritten");
    }

    #[tokio::test]
    async fn path_action_prints_cache_root_by_default() {
        let tmp = TempDir::new().unwrap();
        let _env = scoped_lpm_home(tmp.path());
        // We can't easily capture stdout from inside a tokio test without
        // pulling in a redirect harness; we assert success + sane behavior
        // and trust the emit_* helpers. The JSON path is deterministic.
        let mut noop_status = || Ok(());
        let noop_clear = |_: &LpmRoot| {};
        run(
            CacheCmd::Path { category: None },
            true,
            &mut noop_status,
            noop_clear,
        )
        .await
        .unwrap();
        run(
            CacheCmd::Path {
                category: Some(CacheCategory::Metadata),
            },
            true,
            &mut noop_status,
            noop_clear,
        )
        .await
        .unwrap();
        run(
            CacheCmd::Path {
                category: Some(CacheCategory::Tasks),
            },
            true,
            &mut noop_status,
            noop_clear,
        )
        .await
        .unwrap();
        run(
            CacheCmd::Path {
                category: Some(CacheCategory::Dlx),
            },
            true,
            &mut noop_status,
            noop_clear,
        )
        .await
        .unwrap();
    }

    #[test]
    fn clean_tasks_preserves_live_owned_outputs_prunes_missing_projects_and_excludes_from_bytes_freed()
     {
        let tmp = TempDir::new().unwrap();
        let root = setup(&tmp);
        let live_project = TempDir::new().unwrap();
        let dead_project_path = tmp.path().join("deleted-project");

        populate(&root.cache_tasks().join("entry-a"), &["meta.json"]);
        let expected_freed = std::fs::metadata(root.cache_tasks().join("entry-a/meta.json"))
            .unwrap()
            .len();

        let owned_root = root.cache_tasks().join(OWNED_OUTPUTS_DIR_NAME);
        let live_dir = owned_root.join("aaaa1111bbbb2222cccc3333dddd4444");
        let dead_dir = owned_root.join("eeee5555ffff66660000111122223333");
        std::fs::create_dir_all(&live_dir).unwrap();
        std::fs::create_dir_all(&dead_dir).unwrap();
        std::fs::write(
            live_dir.join(OWNED_OUTPUTS_PROJECT_ROOT_FILE),
            live_project.path().to_string_lossy().as_bytes(),
        )
        .unwrap();
        std::fs::write(live_dir.join("task1.bin"), vec![7u8; 4096]).unwrap();
        std::fs::write(
            dead_dir.join(OWNED_OUTPUTS_PROJECT_ROOT_FILE),
            dead_project_path.to_string_lossy().as_bytes(),
        )
        .unwrap();
        std::fs::write(dead_dir.join("task2.bin"), vec![9u8; 8192]).unwrap();

        let open = open_cache_roots(&root).unwrap();
        let freed = clean_tasks_entry_preserving_owned(&open.cache, OsStr::new("tasks"))
            .unwrap()
            .expect("task entry should have been removed");
        assert_eq!(
            freed, expected_freed,
            "bytes_freed must exclude .owned-outputs manifests"
        );
        assert!(!root.cache_tasks().join("entry-a").exists());
        assert!(
            live_dir.join("task1.bin").is_file(),
            "live project owned manifest must survive tasks cache clean"
        );
        assert!(
            !dead_dir.exists(),
            "stale project subfolder whose root no longer exists must be pruned"
        );
    }
}
