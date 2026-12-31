use crate::added_sources_state::{
    AddedSourceFile, AddedSourceFileAction, AddedSourceRecord, AddedSourcesState,
};
use crate::install_ui;
#[cfg(any(unix, test))]
use cap_fs_ext::DirExt as _;
use cap_std::fs::Dir;
use lpm_common::LpmError;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::directory_transaction::directory_identity;

fn starts_with_http_scheme_ci(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://")
}

fn redact_url_keeping_fragment(url: &reqwest::Url) -> String {
    let mut clean = url.clone();
    clean.set_query(None);
    let _ = clean.set_username("");
    let _ = clean.set_password(None);
    clean.to_string()
}

fn display_remove_package(package: &str) -> String {
    if let Some(rest) = package.strip_prefix("shadcn:") {
        let trimmed = rest.trim();
        if starts_with_http_scheme_ci(trimmed)
            && let Ok(url) = reqwest::Url::parse(trimmed)
        {
            return format!("shadcn:{}", redact_url_keeping_fragment(&url));
        }
    } else if starts_with_http_scheme_ci(package)
        && let Ok(url) = reqwest::Url::parse(package)
    {
        return redact_url_keeping_fragment(&url);
    }
    package.to_string()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FragmentLookupMode {
    /// Never match `<base>#*` automatically.
    None,
    /// Match ONLY when there is a single unambiguous record across both bare
    /// `<base>` and `<base>#*` (for non-named query URLs like `/download?version=1`
    /// or `/r/button.json?token=xyz`). If both bare `<base>` and `<base>#*` exist
    /// (or multiple `<base>#*` exist), error listing all matching keys so an
    /// unrelated item is never silently deleted.
    UniqueAcrossBaseAndFragments,
    /// When exact lookup misses, never auto-delete a `<base>#*` record, but if
    /// `<base>#*` records exist, list them in an error so the user can specify
    /// the exact `#<name>` explicitly.
    ListCandidatesOnly,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RemoveUrlConflict {
    None,
    MultipleQuerySelectors,
    FragmentVsQuerySelector,
}

struct ManifestLookupSpec {
    keys: Vec<String>,
    require_shadcn_origin: bool,
    fragment_prefix: Option<String>,
    fragment_mode: FragmentLookupMode,
    /// Bare base URL paired with `UniqueAcrossBaseAndFragments`.
    fallback_base_key: Option<String>,
    /// Verified `(redacted_base, expected_item_name)` fallback when an explicit
    /// `#<frag>` matched the URL path stem (only accepted if the bare record's
    /// persisted `source.item_name` equals `expected_item_name`).
    fragment_bare_fallback: Option<(String, String)>,
    /// Set when the URL carries conflicting query/fragment selectors.
    selector_conflict: RemoveUrlConflict,
}

fn push_url_lookup_keys(
    keys: &mut Vec<String>,
    raw_url: &str,
    fragment_prefix: &mut Option<String>,
    fragment_mode: &mut FragmentLookupMode,
    fallback_base_key: &mut Option<String>,
    fragment_bare_fallback: &mut Option<(String, String)>,
    selector_conflict: &mut RemoveUrlConflict,
) {
    let Ok(url) = reqwest::Url::parse(raw_url) else {
        return;
    };
    let redacted = crate::commands::add::shadcn::redact_url_for_storage(&url);
    let mut named_selectors: Vec<String> = url
        .query_pairs()
        .filter_map(|(k, v)| {
            ((k == "name" || k == "item") && !v.is_empty()).then(|| v.into_owned())
        })
        .collect();
    named_selectors.sort();
    named_selectors.dedup();
    if named_selectors.len() > 1 {
        // Conflicting `name=` / `item=` selectors must NEVER fall through to
        // `UniqueAcrossBaseAndFragments` and delete an unrelated item.
        *selector_conflict = RemoveUrlConflict::MultipleQuerySelectors;
        return;
    }

    // Explicit non-empty `#fragment` targets `<redacted>#<frag>`. When no
    // `name=`/`item=` query selector is present and the URL path stem already
    // equals `<frag>` (e.g. `/r/button.json#button` or `/r/button.json?v=1#button`),
    // `add` normalizes to bare `<redacted>`, so record a verified fallback that
    // only matches `<redacted>` if its persisted `source.item_name == Some(frag)`.
    // Non-matching stems or different item names NEVER fall back to bare `<redacted>`.
    if let Some(frag) = crate::commands::add::shadcn::decoded_non_empty_fragment(&url) {
        if named_selectors.len() == 1 && named_selectors[0] != frag.as_ref() {
            *selector_conflict = RemoveUrlConflict::FragmentVsQuerySelector;
            return;
        }
        let with_frag = format!("{redacted}#{frag}");
        if !keys.contains(&with_frag) {
            keys.push(with_frag);
        }
        let stem = url
            .path_segments()
            .and_then(|mut segs| segs.next_back())
            .map_or("", |s| s.strip_suffix(".json").unwrap_or(s));
        if named_selectors.is_empty() && stem.eq_ignore_ascii_case(frag.as_ref()) {
            *fragment_bare_fallback = Some((redacted, frag.into_owned()));
        }
        return;
    }

    if url.query().is_none() {
        // Queryless bare URL matches ONLY exact `<redacted>`. If `<redacted>`
        // is absent while `<redacted>#*` records exist, list them rather than
        // deleting an unrelated query-dispatched item.
        if !keys.contains(&redacted) {
            keys.push(redacted.clone());
        }
        *fragment_prefix = Some(format!("{redacted}#"));
        *fragment_mode = FragmentLookupMode::ListCandidatesOnly;
        return;
    }

    if named_selectors.len() == 1 {
        let name_val = &named_selectors[0];
        // Named query selectors (`?name=` / `?item=`) always persist under
        // `<redacted>#<item_name>`. Match exact `<redacted>#<name_val>` only;
        // if absent while other `<redacted>#*` records exist, list them.
        let named_key = format!("{redacted}#{name_val}");
        if !keys.contains(&named_key) {
            keys.push(named_key);
        }
        *fragment_prefix = Some(format!("{redacted}#"));
        *fragment_mode = FragmentLookupMode::ListCandidatesOnly;
        return;
    }

    // Non-named query URL (e.g. `/download?version=1` or `/r/button.json?token=xyz`):
    // succeed ONLY when there is a single unambiguous tracked item across bare
    // `<redacted>` and `<redacted>#*`; if more than one exists, list all of them.
    *fragment_prefix = Some(format!("{redacted}#"));
    *fragment_mode = FragmentLookupMode::UniqueAcrossBaseAndFragments;
    *fallback_base_key = Some(redacted);
}

fn manifest_lookup_spec(package: &str) -> ManifestLookupSpec {
    let require_shadcn_origin = package.starts_with("shadcn:");
    let mut keys = Vec::new();
    let mut fragment_prefix = None;
    let mut fragment_mode = FragmentLookupMode::None;
    let mut fallback_base_key = None;
    let mut fragment_bare_fallback = None;
    let mut selector_conflict = RemoveUrlConflict::None;
    if !require_shadcn_origin {
        keys.push(package.to_string());
        if let Ok(name) = lpm_common::PackageName::parse(package) {
            let scoped = name.scoped();
            if scoped != package {
                keys.push(scoped);
            }
        }
    }
    if let Some(rest) = package.strip_prefix("shadcn:") {
        let trimmed = rest.trim();
        if starts_with_http_scheme_ci(trimmed) {
            push_url_lookup_keys(
                &mut keys,
                trimmed,
                &mut fragment_prefix,
                &mut fragment_mode,
                &mut fallback_base_key,
                &mut fragment_bare_fallback,
                &mut selector_conflict,
            );
        } else if trimmed.starts_with('@') {
            keys.push(trimmed.to_string());
        } else if !trimmed.is_empty() {
            keys.push(format!("@shadcn/{trimmed}"));
        }
    } else if starts_with_http_scheme_ci(package) {
        push_url_lookup_keys(
            &mut keys,
            package,
            &mut fragment_prefix,
            &mut fragment_mode,
            &mut fallback_base_key,
            &mut fragment_bare_fallback,
            &mut selector_conflict,
        );
    }
    ManifestLookupSpec {
        keys,
        require_shadcn_origin,
        fragment_prefix,
        fragment_mode,
        fallback_base_key,
        fragment_bare_fallback,
        selector_conflict,
    }
}

enum FileRemoval {
    Delete,
    Restore {
        backup: PathBuf,
        original_mode: Option<u32>,
    },
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct RemovalFileFingerprint {
    len: u64,
    sha256: [u8; 32],
    #[cfg(unix)]
    mode: Option<u32>,
}

impl RemovalFileFingerprint {
    fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            len: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
            #[cfg(unix)]
            mode: None,
        }
    }

    fn from_path(path: &Path) -> Result<Option<Self>, LpmError> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
            options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let mut file = match options.open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(LpmError::Io(error)),
        };
        let metadata = file.metadata().map_err(LpmError::Io)?;
        if lpm_common::is_symlink_or_junction(&metadata) || !metadata.is_file() {
            return Err(LpmError::SourcePackage(format!(
                "refusing source removal path that is not a regular file: {}",
                path.display()
            )));
        }
        let mut sha256 = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let read = file.read(&mut buffer).map_err(LpmError::Io)?;
            if read == 0 {
                break;
            }
            sha256.update(&buffer[..read]);
        }
        Ok(Some(Self {
            len: metadata.len(),
            sha256: sha256.finalize().into(),
            #[cfg(unix)]
            mode: Some({
                use std::os::unix::fs::PermissionsExt as _;
                metadata.permissions().mode()
            }),
        }))
    }

    fn content_digest(self) -> String {
        format!("sha256-{}", hex::encode(self.sha256))
    }

    fn matches_path(self, path: &Path) -> Result<bool, LpmError> {
        Ok(Self::from_path(path)?.is_some_and(|current| {
            current.len == self.len && current.sha256 == self.sha256 && {
                #[cfg(unix)]
                {
                    self.mode.is_none_or(|mode| current.mode == Some(mode))
                }
                #[cfg(not(unix))]
                {
                    true
                }
            }
        }))
    }
}

#[derive(Clone, Copy)]
enum PlannedDestinationState {
    Missing,
    File(RemovalFileFingerprint),
}

impl PlannedDestinationState {
    fn from_path(path: &Path) -> Result<Self, LpmError> {
        Ok(match RemovalFileFingerprint::from_path(path)? {
            Some(fingerprint) => Self::File(fingerprint),
            None => Self::Missing,
        })
    }

    fn matches_path(self, path: &Path) -> Result<bool, LpmError> {
        match self {
            Self::Missing => match std::fs::symlink_metadata(path) {
                Ok(_) => Ok(false),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
                Err(error) => Err(LpmError::Io(error)),
            },
            Self::File(expected) => expected.matches_path(path),
        }
    }
}

struct PlannedFileRemoval {
    manifest_path: PathBuf,
    destination: PathBuf,
    expected_destination: PlannedDestinationState,
    operation: FileRemoval,
}

enum PlannedBackupMutation {
    Delete {
        path: PathBuf,
        expected: RemovalFileFingerprint,
    },
    Promote {
        source: PathBuf,
        expected_source: RemovalFileFingerprint,
        destination: PathBuf,
        expected_destination: RemovalFileFingerprint,
    },
    /// Hands a copy to a name nothing holds yet.
    Move {
        source: PathBuf,
        expected_source: RemovalFileFingerprint,
        destination: PathBuf,
    },
}

struct MoveEntry {
    source: PathBuf,
    destination: PathBuf,
    destination_guard: Option<RemovalDestinationGuard>,
    #[cfg(unix)]
    source_permissions: Option<std::fs::Permissions>,
}

struct RemovalDestinationGuard {
    expected: RemovalFileFingerprint,
    #[cfg(unix)]
    file: std::fs::File,
}

impl RemovalDestinationGuard {
    fn from_path(path: &Path) -> Result<Self, LpmError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};

            let mut options = std::fs::OpenOptions::new();
            options
                .read(true)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
            let file = options.open(path).map_err(LpmError::Io)?;
            let metadata = file.metadata().map_err(LpmError::Io)?;
            if !metadata.is_file() {
                return Err(LpmError::SourcePackage(format!(
                    "refusing source removal guard that is not a regular file: {}",
                    path.display()
                )));
            }
            let mut sha256 = Sha256::new();
            let mut buffer = [0_u8; 64 * 1024];
            let mut offset = 0;
            loop {
                let read = file.read_at(&mut buffer, offset).map_err(LpmError::Io)?;
                if read == 0 {
                    break;
                }
                sha256.update(&buffer[..read]);
                offset += read as u64;
            }
            use std::os::unix::fs::PermissionsExt as _;
            let expected = RemovalFileFingerprint {
                len: metadata.len(),
                sha256: sha256.finalize().into(),
                mode: Some(metadata.permissions().mode()),
            };
            Ok(Self { expected, file })
        }
        #[cfg(not(unix))]
        {
            let expected = RemovalFileFingerprint::from_path(path)?.ok_or_else(|| {
                LpmError::ProjectFile(format!(
                    "source removal guard disappeared: {}",
                    path.display()
                ))
            })?;
            Ok(Self { expected })
        }
    }

    fn matches_path(&self, path: &Path) -> Result<bool, LpmError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileExt as _, MetadataExt as _, PermissionsExt as _};

            let path_metadata = std::fs::symlink_metadata(path).map_err(LpmError::Io)?;
            let file_metadata = self.file.metadata().map_err(LpmError::Io)?;
            if lpm_common::is_symlink_or_junction(&path_metadata)
                || !path_metadata.is_file()
                || path_metadata.dev() != file_metadata.dev()
                || path_metadata.ino() != file_metadata.ino()
                || path_metadata.len() != self.expected.len
                || self
                    .expected
                    .mode
                    .is_some_and(|mode| path_metadata.permissions().mode() != mode)
            {
                return Ok(false);
            }
            let mut sha256 = Sha256::new();
            let mut buffer = [0_u8; 64 * 1024];
            let mut offset = 0;
            loop {
                let read = self
                    .file
                    .read_at(&mut buffer, offset)
                    .map_err(LpmError::Io)?;
                if read == 0 {
                    break;
                }
                sha256.update(&buffer[..read]);
                offset += read as u64;
            }
            Ok(<[u8; 32]>::from(sha256.finalize()) == self.expected.sha256)
        }
        #[cfg(not(unix))]
        {
            self.expected.matches_path(path)
        }
    }
}

#[cfg(unix)]
fn regular_file_permissions(path: &Path) -> Result<std::fs::Permissions, LpmError> {
    let metadata = std::fs::symlink_metadata(path).map_err(LpmError::Io)?;
    if !metadata.is_file() {
        return Err(LpmError::SourcePackage(format!(
            "refusing source backup that is not a regular file: {}",
            path.display()
        )));
    }
    Ok(metadata.permissions())
}

#[cfg(unix)]
fn apply_recorded_file_permissions(
    path: &Path,
    permissions: std::fs::Permissions,
) -> Result<(), LpmError> {
    let metadata = std::fs::symlink_metadata(path).map_err(LpmError::Io)?;
    if !metadata.is_file() {
        return Err(LpmError::SourcePackage(format!(
            "refusing to set the mode of a non-file source backup: {}",
            path.display()
        )));
    }
    std::fs::set_permissions(path, permissions).map_err(LpmError::Io)
}

struct RemovalTransaction {
    project_dir: PathBuf,
    canonical_project: PathBuf,
    quarantine: tempfile::TempDir,
    moves: Vec<MoveEntry>,
    committed: bool,
    durable: bool,
}

impl RemovalTransaction {
    fn new(project_dir: &Path) -> Result<Self, LpmError> {
        let canonical_project = project_dir.canonicalize().map_err(LpmError::Io)?;
        lpm_common::ensure_project_state_dir(&canonical_project).map_err(LpmError::Io)?;
        let mut quarantine = tempfile::Builder::new()
            .prefix(".source-remove-")
            .tempdir_in(canonical_project.join(".lpm"))
            .map_err(LpmError::Io)?;
        let durable = crate::install_recovery::source_moves_active();
        if durable {
            crate::install_recovery::register_source_archive(quarantine.path())?;
            quarantine.disable_cleanup(true);
        }
        Ok(Self {
            project_dir: project_dir.to_path_buf(),
            canonical_project,
            quarantine,
            durable,
            moves: Vec::new(),
            committed: false,
        })
    }

    fn resolve_path(&self, path: &Path) -> Result<PathBuf, LpmError> {
        let relative = path
            .strip_prefix(&self.project_dir)
            .or_else(|_| path.strip_prefix(&self.canonical_project))
            .map_err(|_| {
                LpmError::SourcePackage(format!(
                    "source removal transaction path is outside the project: {}",
                    path.display()
                ))
            })?;
        if relative.as_os_str().is_empty()
            || !relative
                .components()
                .all(|component| matches!(component, std::path::Component::Normal(_)))
        {
            return Err(LpmError::SourcePackage(format!(
                "source removal transaction path is unsafe: {}",
                path.display()
            )));
        }
        Ok(self.canonical_project.join(relative))
    }

    fn validate_parent(&self, path: &Path) -> Result<(), LpmError> {
        let parent = path.parent().ok_or_else(|| {
            LpmError::SourcePackage(format!(
                "source removal transaction path has no parent: {}",
                path.display()
            ))
        })?;
        let relative_parent = parent.strip_prefix(&self.canonical_project).map_err(|_| {
            LpmError::SourcePackage(format!(
                "source removal transaction path is outside the project: {}",
                path.display()
            ))
        })?;
        let mut current = self.canonical_project.clone();
        let root_metadata = std::fs::symlink_metadata(&current).map_err(LpmError::Io)?;
        if lpm_common::is_symlink_or_junction(&root_metadata) || !root_metadata.is_dir() {
            return Err(LpmError::SourcePackage(format!(
                "source removal project root is linked or not a directory: {}",
                current.display()
            )));
        }
        for component in relative_parent.components() {
            current.push(component);
            let metadata = std::fs::symlink_metadata(&current).map_err(LpmError::Io)?;
            if lpm_common::is_symlink_or_junction(&metadata) || !metadata.is_dir() {
                return Err(LpmError::SourcePackage(format!(
                    "source removal transaction has a linked or non-directory parent: {}",
                    current.display()
                )));
            }
        }
        Ok(())
    }

    fn move_path(&mut self, source: &Path, destination: &Path) -> Result<(), LpmError> {
        let source = self.resolve_path(source)?;
        let destination = self.resolve_path(destination)?;
        self.validate_parent(&source)?;
        self.validate_parent(&destination)?;
        if self.durable {
            crate::install_recovery::move_source(&source, &destination, None)?;
        } else {
            std::fs::rename(&source, &destination).map_err(LpmError::Io)?;
        }
        self.moves.push(MoveEntry {
            source,
            destination,
            destination_guard: None,
            #[cfg(unix)]
            source_permissions: None,
        });
        Ok(())
    }

    fn restore_file(
        &mut self,
        source: &Path,
        destination: &Path,
        destination_mode: Option<u32>,
    ) -> Result<(), LpmError> {
        let source = self.resolve_path(source)?;
        let destination = self.resolve_path(destination)?;
        self.validate_parent(&source)?;
        self.validate_parent(&destination)?;
        if self.durable {
            crate::install_recovery::move_source(&source, &destination, destination_mode)?;
            self.moves.push(MoveEntry {
                source,
                destination,
                destination_guard: None,
                #[cfg(unix)]
                source_permissions: None,
            });
            return Ok(());
        }
        #[cfg(unix)]
        let source_permissions = regular_file_permissions(&source)?;
        let destination_guard = Some(RemovalDestinationGuard::from_path(&source)?);
        std::fs::rename(&source, &destination).map_err(LpmError::Io)?;
        self.moves.push(MoveEntry {
            source,
            destination,
            destination_guard,
            #[cfg(unix)]
            source_permissions: Some(source_permissions),
        });
        #[cfg(unix)]
        if let Some(mode) = destination_mode {
            use std::os::unix::fs::PermissionsExt as _;

            apply_recorded_file_permissions(
                &self
                    .moves
                    .last()
                    .expect("restore move was recorded above")
                    .destination,
                std::fs::Permissions::from_mode(mode),
            )?;
            let entry = self
                .moves
                .last_mut()
                .expect("restore move was recorded above");
            if let Some(guard) = entry.destination_guard.as_mut() {
                guard.expected.mode = Some(
                    std::fs::symlink_metadata(&entry.destination)
                        .map_err(LpmError::Io)?
                        .permissions()
                        .mode(),
                );
            }
        }
        #[cfg(not(unix))]
        let _ = destination_mode;
        Ok(())
    }

    fn quarantine_path(&mut self, path: &Path) -> Result<(), LpmError> {
        let destination = self
            .quarantine
            .path()
            .join(format!("entry-{}", self.moves.len()));
        self.move_path(path, &destination)
    }

    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for RemovalTransaction {
    fn drop(&mut self) {
        if self.durable || self.committed {
            return;
        }
        let mut rollback_incomplete = false;
        for entry in self.moves.iter().rev() {
            if let Err(error) = self.validate_parent(&entry.source) {
                tracing::error!(
                    "source removal rollback: could not validate the restore parent for {}: {error}",
                    entry.source.display()
                );
                rollback_incomplete = true;
                continue;
            }
            if let Err(error) = self.validate_parent(&entry.destination) {
                tracing::error!(
                    "source removal rollback: could not validate the quarantine parent for {}: {error}",
                    entry.destination.display()
                );
                rollback_incomplete = true;
                continue;
            }
            match std::fs::symlink_metadata(&entry.source) {
                Ok(_) => {
                    tracing::warn!(
                        "source removal rollback: preserved concurrently created {}",
                        entry.source.display()
                    );
                    rollback_incomplete = true;
                    continue;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    tracing::error!(
                        "source removal rollback: could not verify {} before restore; preserving it: {error}",
                        entry.source.display()
                    );
                    rollback_incomplete = true;
                    continue;
                }
            }
            if let Some(expected) = &entry.destination_guard {
                match expected.matches_path(&entry.destination) {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::warn!(
                            "source removal rollback: preserved concurrently changed {}",
                            entry.destination.display()
                        );
                        rollback_incomplete = true;
                        continue;
                    }
                    Err(error) => {
                        tracing::error!(
                            "source removal rollback: could not verify {} before restore; preserving it: {error}",
                            entry.destination.display()
                        );
                        rollback_incomplete = true;
                        continue;
                    }
                }
            }
            if let Err(error) = std::fs::rename(&entry.destination, &entry.source) {
                tracing::error!(
                    "source removal rollback: failed to restore {}: {error}",
                    entry.source.display()
                );
                rollback_incomplete = true;
                continue;
            }
            #[cfg(unix)]
            {
                if let Some(permissions) = &entry.source_permissions
                    && let Err(error) =
                        apply_recorded_file_permissions(&entry.source, permissions.clone())
                {
                    tracing::error!(
                        "source removal rollback: failed to restore the mode of {}: {error}",
                        entry.source.display()
                    );
                }
            }
        }
        if rollback_incomplete {
            self.quarantine.disable_cleanup(true);
            tracing::error!(
                "source removal rollback: retained recoverable content in {}",
                self.quarantine.path().display()
            );
        }
    }
}

struct SkillRemovalPlan {
    short: String,
    directory: Option<PlannedSkillDirectory>,
    editor_links: Vec<PlannedEditorLink>,
}

struct PlannedSkillDirectory {
    path: PathBuf,
    entries: Vec<(OsString, RemovalFileFingerprint)>,
}

enum EditorLinkFingerprint {
    File(RemovalFileFingerprint),
    Link(PathBuf),
}

struct PlannedEditorLink {
    path: PathBuf,
    fingerprint: EditorLinkFingerprint,
}

fn fingerprint_skill_directory(
    directory: &Path,
) -> Result<Vec<(OsString, RemovalFileFingerprint)>, LpmError> {
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(directory).map_err(LpmError::Io)? {
        let entry = entry.map_err(LpmError::Io)?;
        let path = entry.path();
        let fingerprint = RemovalFileFingerprint::from_path(&path)?.ok_or_else(|| {
            LpmError::ProjectFile(format!(
                "package skill entry disappeared during validation: {}",
                path.display()
            ))
        })?;
        entries.push((entry.file_name(), fingerprint));
    }
    entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

fn verify_skill_directory(plan: &PlannedSkillDirectory) -> Result<(), LpmError> {
    if !crate::commands::skills::package::is_materialized_directory(&plan.path)
        || fingerprint_skill_directory(&plan.path)? != plan.entries
    {
        return Err(LpmError::ProjectFile(format!(
            "package skill directory changed during source removal: {}",
            plan.path.display()
        )));
    }
    Ok(())
}

fn fingerprint_editor_link(path: &Path) -> Result<Option<EditorLinkFingerprint>, LpmError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(LpmError::Io(error)),
    };
    if lpm_common::is_symlink_or_junction(&metadata) {
        return std::fs::read_link(path)
            .map(EditorLinkFingerprint::Link)
            .map(Some)
            .map_err(LpmError::Io);
    }
    if !metadata.is_file() {
        return Err(LpmError::SourcePackage(format!(
            "refusing Cursor package skill entry that is not a file: {}",
            path.display()
        )));
    }
    RemovalFileFingerprint::from_path(path)?.map_or_else(
        || {
            Err(LpmError::ProjectFile(format!(
                "Cursor package skill entry disappeared during validation: {}",
                path.display()
            )))
        },
        |fingerprint| Ok(Some(EditorLinkFingerprint::File(fingerprint))),
    )
}

fn verify_editor_link(plan: &PlannedEditorLink) -> Result<(), LpmError> {
    let matches = match (&plan.fingerprint, fingerprint_editor_link(&plan.path)?) {
        (EditorLinkFingerprint::File(expected), Some(EditorLinkFingerprint::File(current))) => {
            expected == &current
        }
        (EditorLinkFingerprint::Link(expected), Some(EditorLinkFingerprint::Link(current))) => {
            expected == &current
        }
        _ => false,
    };
    if !matches {
        return Err(LpmError::ProjectFile(format!(
            "Cursor package skill entry changed during source removal: {}",
            plan.path.display()
        )));
    }
    Ok(())
}

fn contained_real_directory(
    canonical_project: &Path,
    path: &Path,
    label: &str,
) -> Result<bool, LpmError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(LpmError::Io(error)),
    };
    if lpm_common::is_symlink_or_junction(&metadata) || !metadata.is_dir() {
        return Err(LpmError::SourcePackage(format!(
            "refusing {label} that is not a real directory: {}",
            path.display()
        )));
    }
    let canonical = path.canonicalize().map_err(LpmError::Io)?;
    if !canonical.starts_with(canonical_project) {
        return Err(LpmError::SourcePackage(format!(
            "refusing {label} outside the project: {}",
            path.display()
        )));
    }
    Ok(true)
}

fn plan_skill_removal(
    project_dir: &Path,
    canonical_project: &Path,
    package_key: &str,
    recorded_short: Option<&str>,
) -> Result<Option<SkillRemovalPlan>, LpmError> {
    let Some(recorded_short) = recorded_short else {
        return Ok(None);
    };
    let expected_short = package_key
        .strip_prefix("@lpm.dev/")
        .and_then(|_| lpm_common::PackageName::parse(package_key).ok())
        .map(|package| package.short());
    if expected_short.as_deref() != Some(recorded_short) {
        return Err(LpmError::SourcePackage(format!(
            "source state skill identity '{recorded_short}' does not match package '{package_key}'"
        )));
    }

    let skills_root = project_dir.join(".lpm/skills");
    let mut skill_names = Vec::new();
    let directory = if contained_real_directory(
        canonical_project,
        &skills_root,
        "package skill root",
    )? {
        let directory = skills_root.join(recorded_short);
        if contained_real_directory(canonical_project, &directory, "package skill directory")? {
            if !crate::commands::skills::package::is_materialized_directory(&directory) {
                return Err(LpmError::SourcePackage(format!(
                    "refusing package skill directory without complete materialization provenance: {}",
                    directory.display()
                )));
            }
            skill_names = crate::commands::skills::package::materialized_skill_names(&directory)
                .ok_or_else(|| {
                    LpmError::ProjectFile(format!(
                        "package skill directory changed during validation: {}",
                        directory.display()
                    ))
                })?;
            let entries = fingerprint_skill_directory(&directory)?;
            Some(PlannedSkillDirectory {
                path: directory,
                entries,
            })
        } else {
            None
        }
    } else {
        None
    };

    let mut editor_links = Vec::new();
    let cursor_root = project_dir.join(".cursor");
    if contained_real_directory(canonical_project, &cursor_root, "Cursor state directory")? {
        let rules = cursor_root.join("rules");
        if contained_real_directory(canonical_project, &rules, "Cursor rules directory")? {
            editor_links.reserve(skill_names.len());
            for skill_name in &skill_names {
                let path = rules.join(format!("{recorded_short}--{skill_name}.md"));
                match std::fs::symlink_metadata(&path) {
                    Ok(metadata) if lpm_common::is_symlink_or_junction(&metadata) => {}
                    Ok(_) => continue,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(LpmError::Io(error)),
                }
                if let Some(EditorLinkFingerprint::Link(target)) = fingerprint_editor_link(&path)?
                    && crate::editor_skills::is_package_skill_target(
                        project_dir,
                        recorded_short,
                        &format!("{skill_name}.md"),
                        &rules,
                        &target,
                    )
                {
                    editor_links.push(PlannedEditorLink {
                        path,
                        fingerprint: EditorLinkFingerprint::Link(target),
                    });
                }
            }
        }
    }

    Ok(Some(SkillRemovalPlan {
        short: recorded_short.to_string(),
        directory,
        editor_links,
    }))
}

/// Where the file a recorded overwrite replaced is kept.
#[derive(Debug)]
enum RecordedBackup {
    /// The record isn't an overwrite.
    NotOverwritten,
    /// The verified copy on this machine.
    Here(PathBuf),
    /// The add ran in another checkout, and its copy isn't here.
    Elsewhere,
}

impl RecordedBackup {
    fn here(self) -> Option<PathBuf> {
        match self {
            Self::Here(path) => Some(path),
            Self::NotOverwritten | Self::Elsewhere => None,
        }
    }
}

fn validate_file_record(
    project_dir: &Path,
    package_key: &str,
    manifest_path: &Path,
    file: &AddedSourceFile,
    pending_backup_sources: &HashMap<PathBuf, Option<PathBuf>>,
) -> Result<RecordedBackup, LpmError> {
    if file.layer == Some(0) {
        return Err(LpmError::SourcePackage(format!(
            "source state for '{}' has an invalid layer 0",
            manifest_path.display()
        )));
    }
    match file.action {
        None if file.installed_digest.is_none()
            && file.backup_path.is_none()
            && file.backup_digest.is_none()
            && file.backup_mode.is_none() =>
        {
            Ok(RecordedBackup::NotOverwritten)
        }
        None => Err(LpmError::SourcePackage(format!(
            "source state for '{}' has incomplete file provenance",
            manifest_path.display()
        ))),
        Some(AddedSourceFileAction::Create) => {
            if file.installed_digest.is_none()
                || file.backup_path.is_some()
                || file.backup_digest.is_some()
                || file.backup_mode.is_some()
            {
                return Err(LpmError::SourcePackage(format!(
                    "source state for '{}' has invalid create provenance",
                    manifest_path.display()
                )));
            }
            Ok(RecordedBackup::NotOverwritten)
        }
        Some(AddedSourceFileAction::Overwrite) => {
            if file.backup_mode.is_some_and(|mode| mode & !0o7777 != 0) {
                return Err(LpmError::SourcePackage(format!(
                    "source state for '{}' has an invalid backup mode",
                    manifest_path.display()
                )));
            }
            if file.installed_digest.is_none() {
                return Err(LpmError::SourcePackage(format!(
                    "source state for '{}' has no installed integrity",
                    manifest_path.display()
                )));
            }
            let recorded_backup = file.backup_path.as_deref().ok_or_else(|| {
                LpmError::SourcePackage(format!(
                    "source state for '{}' has no overwrite backup",
                    manifest_path.display()
                ))
            })?;
            let relative_backup = crate::added_sources_state::validate_recorded_backup_path(
                package_key,
                manifest_path,
                recorded_backup,
            )?;
            let Some(expected_digest) = file.backup_digest.as_deref() else {
                return Err(LpmError::SourcePackage(format!(
                    "source overwrite backup '{}' has no recorded backup integrity",
                    relative_backup.display()
                )));
            };
            let planned_abs = project_dir.join(&relative_backup);
            match pending_backup_sources.get(&planned_abs) {
                Some(Some(actual_on_disk)) => {
                    let actual_digest = crate::added_sources_state::digest_file(actual_on_disk)?;
                    if actual_digest != expected_digest {
                        return Err(LpmError::ProjectFile(format!(
                            "source overwrite backup changed during removal: {}",
                            actual_on_disk.display()
                        )));
                    }
                    return Ok(RecordedBackup::Here(planned_abs));
                }
                Some(None) => return Ok(RecordedBackup::Elsewhere),
                None => {}
            }
            Ok(crate::added_sources_state::local_backup(
                project_dir,
                &relative_backup,
                Some(expected_digest),
            )?
            .map_or(RecordedBackup::Elsewhere, RecordedBackup::Here))
        }
    }
}

struct FileRemovalPlan {
    removed_paths: Vec<PathBuf>,
    backup_mutations: Vec<PlannedBackupMutation>,
    retained: AddedSourceRecord,
    preserved: Vec<String>,
    /// Files an add in another checkout overwrote, kept because their
    /// originals aren't here.
    originals_elsewhere: Vec<String>,
}

enum PendingDiskFileState {
    Restored {
        removal_index: usize,
        restored_digest: String,
        backup_path: PathBuf,
    },
    Deleted {
        removal_index: usize,
    },
}

#[expect(
    clippy::too_many_arguments,
    reason = "file removal planning coordinates project paths, remaining state, and cross-cascade pending mutations"
)]
fn plan_file_removals(
    project_dir: &Path,
    canonical_project: &Path,
    package_key: &str,
    remaining_state: &mut AddedSourcesState,
    record: &AddedSourceRecord,
    all_file_removals: &mut Vec<PlannedFileRemoval>,
    pending_backup_sources: &mut HashMap<PathBuf, Option<PathBuf>>,
    pending_disk_files: &mut HashMap<String, Vec<(PathBuf, PendingDiskFileState)>>,
) -> Result<FileRemovalPlan, LpmError> {
    let mut remaining_by_id: HashMap<String, Vec<(String, PathBuf)>> = HashMap::new();
    for (candidate_package, candidate_record) in &remaining_state.packages {
        for path in candidate_record.files.keys() {
            remaining_by_id
                .entry(crate::commands::add::shadcn::adapter::portable_manifest_identity(path))
                .or_default()
                .push((candidate_package.clone(), path.clone()));
        }
    }

    type ProvenanceTransfer = (String, PathBuf, Option<(String, Option<u32>)>);
    let mut removed_paths = Vec::with_capacity(record.files.len());
    let mut backup_mutations = Vec::new();
    let mut transfers: Vec<ProvenanceTransfer> = Vec::new();
    let mut peer_upgrades: Vec<(String, PathBuf, PathBuf, String, Option<u32>)> = Vec::new();
    let mut retained = AddedSourceRecord::default();
    let mut preserved = Vec::new();
    let mut originals_elsewhere = Vec::new();

    for (manifest_path, file) in &record.files {
        let destination = crate::added_sources_state::resolve_tracked_manifest_path_from_root(
            canonical_project,
            manifest_path,
        )?;
        let backup = validate_file_record(
            project_dir,
            package_key,
            manifest_path,
            file,
            pending_backup_sources,
        )?;
        let destination_state = PlannedDestinationState::from_path(&destination)?;
        let disk_exists = matches!(destination_state, PlannedDestinationState::File(_));

        // Find all remaining owners of the exact same physical file (exact path
        // OR case/normalization alias on case-insensitive volumes).
        let manifest_id =
            crate::commands::add::shadcn::adapter::portable_manifest_identity(manifest_path);
        let mut physical_others: Vec<(String, PathBuf, AddedSourceFile)> = Vec::new();
        if let Some(cands) = remaining_by_id.get(&manifest_id) {
            for (other_pkg, other_path) in cands {
                let Some(other_file) = remaining_state
                    .packages
                    .get(other_pkg)
                    .and_then(|rec| rec.files.get(other_path))
                else {
                    continue;
                };
                if crate::commands::add::shadcn::adapter::same_physical_manifest_file(
                    canonical_project,
                    other_path,
                    manifest_path,
                )? {
                    physical_others.push((
                        other_pkg.clone(),
                        other_path.clone(),
                        other_file.clone(),
                    ));
                }
            }
        }
        physical_others.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        let shared = !physical_others.is_empty();

        // Check whether an earlier package in this same cascade already planned
        // a Delete or Restore on this physical file.
        let mut prior_pending_pos: Option<usize> = None;
        if let Some(bucket) = pending_disk_files.get(&manifest_id) {
            for (idx, (p, _)) in bucket.iter().enumerate() {
                if crate::commands::add::shadcn::adapter::same_physical_manifest_file(
                    canonical_project,
                    p,
                    manifest_path,
                )? {
                    prior_pending_pos = Some(idx);
                    break;
                }
            }
        }
        let (exists, current_digest) = match prior_pending_pos
            .and_then(|idx| pending_disk_files.get(&manifest_id).map(|b| &b[idx].1))
        {
            Some(PendingDiskFileState::Deleted { .. }) => (false, None),
            Some(PendingDiskFileState::Restored {
                restored_digest, ..
            }) => (true, Some(restored_digest.clone())),
            None => (
                disk_exists,
                match &destination_state {
                    PlannedDestinationState::File(fp) => Some(fp.content_digest()),
                    PlannedDestinationState::Missing => None,
                },
            ),
        };

        if file.action.is_none() {
            if exists {
                retained.files.insert(manifest_path.clone(), file.clone());
                preserved.push(crate::added_sources_state::display_manifest_path(
                    manifest_path,
                ));
            }
            continue;
        }

        let action = file.action.expect("validated above");
        let installed_digest = file.installed_digest.as_deref().expect("validated above");
        let current_matches = current_digest.as_deref() == Some(installed_digest);
        let fingerprint = |path: &Path, pending: &HashMap<PathBuf, Option<PathBuf>>| {
            let disk_path = pending.get(path).and_then(Option::as_deref).unwrap_or(path);
            RemovalFileFingerprint::from_path(disk_path)?.ok_or_else(|| {
                LpmError::ProjectFile(format!(
                    "source overwrite backup disappeared during planning: {}",
                    disk_path.display()
                ))
            })
        };

        // Helper to emit or coalesce a Delete / Restore operation so cascading
        // removals on the same physical file always execute ONE atomic
        // PlannedFileRemoval guarded by the real pre-execution fingerprint.
        let mut emit_disk_removal =
            |op: FileRemoval,
             restored_digest_for_pending: Option<String>,
             backup_mutations: &mut Vec<PlannedBackupMutation>,
             pending_backup_sources: &mut HashMap<PathBuf, Option<PathBuf>>|
             -> Result<(), LpmError> {
                removed_paths.push(manifest_path.clone());
                let prior_entry = prior_pending_pos.and_then(|idx| {
                    pending_disk_files
                        .get_mut(&manifest_id)
                        .map(|b| &mut b[idx].1)
                });
                match (prior_entry, op) {
                    (Some(state @ PendingDiskFileState::Restored { .. }), FileRemoval::Delete) => {
                        let PendingDiskFileState::Restored {
                            removal_index,
                            backup_path: old_backup,
                            ..
                        } = std::mem::replace(
                            state,
                            PendingDiskFileState::Deleted { removal_index: 0 },
                        )
                        else {
                            unreachable!()
                        };
                        *state = PendingDiskFileState::Deleted { removal_index };
                        let expected = fingerprint(&old_backup, pending_backup_sources)?;
                        pending_backup_sources.insert(old_backup.clone(), None);
                        backup_mutations.push(PlannedBackupMutation::Delete {
                            path: old_backup,
                            expected,
                        });
                        all_file_removals[removal_index].operation = FileRemoval::Delete;
                    }
                    (
                        Some(state @ PendingDiskFileState::Restored { .. }),
                        FileRemoval::Restore {
                            backup: new_backup,
                            original_mode,
                        },
                    ) => {
                        let new_digest = restored_digest_for_pending.unwrap_or_default();
                        let PendingDiskFileState::Restored {
                            removal_index,
                            backup_path: old_backup,
                            ..
                        } = std::mem::replace(
                            state,
                            PendingDiskFileState::Restored {
                                removal_index: 0,
                                restored_digest: new_digest.clone(),
                                backup_path: new_backup.clone(),
                            },
                        )
                        else {
                            unreachable!()
                        };
                        *state = PendingDiskFileState::Restored {
                            removal_index,
                            restored_digest: new_digest,
                            backup_path: new_backup.clone(),
                        };
                        let expected = fingerprint(&old_backup, pending_backup_sources)?;
                        pending_backup_sources.insert(old_backup.clone(), None);
                        backup_mutations.push(PlannedBackupMutation::Delete {
                            path: old_backup,
                            expected,
                        });
                        all_file_removals[removal_index].operation = FileRemoval::Restore {
                            backup: new_backup,
                            original_mode,
                        };
                    }
                    (Some(PendingDiskFileState::Deleted { .. }), FileRemoval::Delete) => {}
                    (
                        Some(state @ PendingDiskFileState::Deleted { .. }),
                        FileRemoval::Restore {
                            backup: new_backup,
                            original_mode,
                        },
                    ) => {
                        let PendingDiskFileState::Deleted { removal_index } = *state else {
                            unreachable!()
                        };
                        all_file_removals[removal_index].operation = FileRemoval::Restore {
                            backup: new_backup.clone(),
                            original_mode,
                        };
                        *state = PendingDiskFileState::Restored {
                            removal_index,
                            restored_digest: restored_digest_for_pending.unwrap_or_default(),
                            backup_path: new_backup,
                        };
                    }
                    (None, FileRemoval::Delete) => {
                        let removal_index = all_file_removals.len();
                        all_file_removals.push(PlannedFileRemoval {
                            manifest_path: manifest_path.clone(),
                            destination: destination.clone(),
                            expected_destination: destination_state,
                            operation: FileRemoval::Delete,
                        });
                        pending_disk_files
                            .entry(manifest_id.clone())
                            .or_default()
                            .push((
                                manifest_path.clone(),
                                PendingDiskFileState::Deleted { removal_index },
                            ));
                    }
                    (
                        None,
                        FileRemoval::Restore {
                            backup: new_backup,
                            original_mode,
                        },
                    ) => {
                        let removal_index = all_file_removals.len();
                        all_file_removals.push(PlannedFileRemoval {
                            manifest_path: manifest_path.clone(),
                            destination: destination.clone(),
                            expected_destination: destination_state,
                            operation: FileRemoval::Restore {
                                backup: new_backup.clone(),
                                original_mode,
                            },
                        });
                        pending_disk_files
                            .entry(manifest_id.clone())
                            .or_default()
                            .push((
                                manifest_path.clone(),
                                PendingDiskFileState::Restored {
                                    removal_index,
                                    restored_digest: restored_digest_for_pending
                                        .unwrap_or_default(),
                                    backup_path: new_backup,
                                },
                            ));
                    }
                }
                Ok(())
            };

        // Total-order layer stack unwinding when this record and every
        // remaining active owner of the physical file carry explicit `layer`
        // numbers. Eliminates all repeated-digest / cycle ambiguities.
        let active_others: Vec<&(String, PathBuf, AddedSourceFile)> = physical_others
            .iter()
            .filter(|(_, _, f)| f.action.is_some())
            .collect();
        let all_layered =
            file.layer.is_some() && active_others.iter().all(|(_, _, f)| f.layer.is_some());

        if all_layered {
            let my_l = file.layer.expect("checked above");
            let same_layer_peers: Vec<&(String, PathBuf, AddedSourceFile)> = active_others
                .iter()
                .copied()
                .filter(|(_, _, f)| f.layer == Some(my_l))
                .collect();
            let next_layer = active_others
                .iter()
                .filter_map(|(_, _, f)| f.layer.filter(|&l| l > my_l))
                .min();

            if !same_layer_peers.is_empty() {
                // Case A: other owners remain at the exact same layer `my_l`.
                match action {
                    AddedSourceFileAction::Create => {
                        if exists {
                            preserved.push(crate::added_sources_state::display_manifest_path(
                                manifest_path,
                            ));
                        }
                        continue;
                    }
                    AddedSourceFileAction::Overwrite => {
                        if let Some((peer_pkg, peer_path, peer_file)) = same_layer_peers
                            .iter()
                            .find(|(_, _, f)| f.action == Some(AddedSourceFileAction::Create))
                        {
                            let _ = validate_file_record(
                                project_dir,
                                peer_pkg,
                                peer_path,
                                peer_file,
                                pending_backup_sources,
                            )?;
                            let new_backup_rel = crate::added_sources_state::backup_path_for_file(
                                peer_pkg, peer_path,
                            );
                            if let Some(source) = backup.here() {
                                let expected_source = fingerprint(&source, pending_backup_sources)?;
                                let dest = project_dir.join(&new_backup_rel);
                                let actual_disk = pending_backup_sources
                                    .remove(&source)
                                    .flatten()
                                    .unwrap_or_else(|| source.clone());
                                pending_backup_sources.insert(dest.clone(), Some(actual_disk));
                                backup_mutations.push(PlannedBackupMutation::Move {
                                    source,
                                    expected_source,
                                    destination: dest,
                                });
                            }
                            peer_upgrades.push((
                                peer_pkg.clone(),
                                peer_path.clone(),
                                new_backup_rel,
                                file.backup_digest
                                    .clone()
                                    .expect("validated overwrite backup digest"),
                                file.backup_mode,
                            ));
                            if exists {
                                preserved.push(crate::added_sources_state::display_manifest_path(
                                    manifest_path,
                                ));
                            }
                            continue;
                        }
                        if let Some((peer_pkg, peer_path, peer_file)) =
                            same_layer_peers.iter().find(|(_, _, f)| {
                                f.action == Some(AddedSourceFileAction::Overwrite)
                                    && f.backup_digest == file.backup_digest
                            })
                        {
                            let peer_backup = validate_file_record(
                                project_dir,
                                peer_pkg,
                                peer_path,
                                peer_file,
                                pending_backup_sources,
                            )?
                            .here();
                            match (backup.here(), peer_backup) {
                                (Some(source), None) => {
                                    let expected_source =
                                        fingerprint(&source, pending_backup_sources)?;
                                    let destination = project_dir.join(
                                        crate::added_sources_state::backup_path_for_file(
                                            peer_pkg, peer_path,
                                        ),
                                    );
                                    let actual_disk = pending_backup_sources
                                        .remove(&source)
                                        .flatten()
                                        .unwrap_or_else(|| source.clone());
                                    pending_backup_sources
                                        .insert(destination.clone(), Some(actual_disk));
                                    backup_mutations.push(PlannedBackupMutation::Move {
                                        source,
                                        expected_source,
                                        destination,
                                    });
                                }
                                (Some(source), Some(_)) => {
                                    let expected = fingerprint(&source, pending_backup_sources)?;
                                    pending_backup_sources.insert(source.clone(), None);
                                    backup_mutations.push(PlannedBackupMutation::Delete {
                                        path: source,
                                        expected,
                                    });
                                }
                                (None, _) => {}
                            }
                            if peer_file.backup_mode.is_none() && file.backup_mode.is_some() {
                                transfers.push((
                                    peer_pkg.clone(),
                                    peer_path.clone(),
                                    Some((
                                        file.backup_digest
                                            .clone()
                                            .expect("validated overwrite backup digest"),
                                        file.backup_mode,
                                    )),
                                ));
                            }
                            if exists {
                                preserved.push(crate::added_sources_state::display_manifest_path(
                                    manifest_path,
                                ));
                            }
                            continue;
                        }
                        retained.files.insert(manifest_path.clone(), file.clone());
                        if exists {
                            preserved.push(crate::added_sources_state::display_manifest_path(
                                manifest_path,
                            ));
                        }
                        continue;
                    }
                }
            }

            if let Some(next_l) = next_layer {
                // Case B: last owner at `my_l < max_layer`; splice into the
                // unique `Overwrite` at `next_l` when no manual edit separates
                // the two layers (`succ.backup_digest == file.installed_digest`).
                let next_overwrites: Vec<&(String, PathBuf, AddedSourceFile)> = active_others
                    .iter()
                    .copied()
                    .filter(|(_, _, f)| {
                        f.layer == Some(next_l)
                            && f.action == Some(AddedSourceFileAction::Overwrite)
                    })
                    .collect();
                if next_overwrites.len() > 1 {
                    return Err(LpmError::SourcePackage(format!(
                        "source state has an ambiguous overwrite chain for '{}'",
                        manifest_path.display()
                    )));
                }
                if let Some((succ_pkg, succ_path, succ_file)) = next_overwrites.first()
                    && succ_file.backup_digest.as_deref() == Some(installed_digest)
                {
                    let succ_backup = validate_file_record(
                        project_dir,
                        succ_pkg,
                        succ_path,
                        succ_file,
                        pending_backup_sources,
                    )?
                    .here();
                    match action {
                        AddedSourceFileAction::Create => {
                            if let Some(succ_backup) = succ_backup {
                                let expected = fingerprint(&succ_backup, pending_backup_sources)?;
                                pending_backup_sources.insert(succ_backup.clone(), None);
                                backup_mutations.push(PlannedBackupMutation::Delete {
                                    path: succ_backup,
                                    expected,
                                });
                            }
                            transfers.push((succ_pkg.clone(), succ_path.clone(), None));
                        }
                        AddedSourceFileAction::Overwrite => {
                            match (backup.here(), succ_backup) {
                                (Some(source), Some(destination)) => {
                                    let expected_source =
                                        fingerprint(&source, pending_backup_sources)?;
                                    let expected_destination =
                                        fingerprint(&destination, pending_backup_sources)?;
                                    let actual_disk = pending_backup_sources
                                        .remove(&source)
                                        .flatten()
                                        .unwrap_or_else(|| source.clone());
                                    pending_backup_sources
                                        .insert(destination.clone(), Some(actual_disk));
                                    backup_mutations.push(PlannedBackupMutation::Promote {
                                        source,
                                        expected_source,
                                        destination,
                                        expected_destination,
                                    });
                                }
                                (Some(source), None) => {
                                    let expected_source =
                                        fingerprint(&source, pending_backup_sources)?;
                                    let destination = project_dir.join(
                                        crate::added_sources_state::backup_path_for_file(
                                            succ_pkg, succ_path,
                                        ),
                                    );
                                    let actual_disk = pending_backup_sources
                                        .remove(&source)
                                        .flatten()
                                        .unwrap_or_else(|| source.clone());
                                    pending_backup_sources
                                        .insert(destination.clone(), Some(actual_disk));
                                    backup_mutations.push(PlannedBackupMutation::Move {
                                        source,
                                        expected_source,
                                        destination,
                                    });
                                }
                                (None, Some(stale))
                                    if succ_file.backup_digest != file.backup_digest =>
                                {
                                    let expected = fingerprint(&stale, pending_backup_sources)?;
                                    pending_backup_sources.insert(stale.clone(), None);
                                    backup_mutations.push(PlannedBackupMutation::Delete {
                                        path: stale,
                                        expected,
                                    });
                                }
                                (None, Some(_) | None) => {}
                            }
                            let merged_mode = if succ_file.backup_digest == file.backup_digest {
                                file.backup_mode.or(succ_file.backup_mode)
                            } else {
                                file.backup_mode
                            };
                            transfers.push((
                                succ_pkg.clone(),
                                succ_path.clone(),
                                Some((
                                    file.backup_digest
                                        .clone()
                                        .expect("validated overwrite backup digest"),
                                    merged_mode,
                                )),
                            ));
                        }
                    }
                    if exists {
                        preserved.push(crate::added_sources_state::display_manifest_path(
                            manifest_path,
                        ));
                    }
                    continue;
                }
                if let Some((succ_pkg, succ_path, succ_file)) = next_overwrites.first()
                    && action == AddedSourceFileAction::Overwrite
                    && succ_file.backup_digest == file.backup_digest
                {
                    // Both layers backed up the exact same pre-existing user
                    // original (e.g. after a manual revert between `--force`
                    // installs): retire this redundant lower layer cleanly,
                    // handing our local backup to `succ` if `succ`'s is missing.
                    let succ_backup = validate_file_record(
                        project_dir,
                        succ_pkg,
                        succ_path,
                        succ_file,
                        pending_backup_sources,
                    )?
                    .here();
                    match (backup.here(), succ_backup) {
                        (Some(source), None) => {
                            let expected_source = fingerprint(&source, pending_backup_sources)?;
                            let destination =
                                project_dir.join(crate::added_sources_state::backup_path_for_file(
                                    succ_pkg, succ_path,
                                ));
                            let actual_disk = pending_backup_sources
                                .remove(&source)
                                .flatten()
                                .unwrap_or_else(|| source.clone());
                            pending_backup_sources.insert(destination.clone(), Some(actual_disk));
                            backup_mutations.push(PlannedBackupMutation::Move {
                                source,
                                expected_source,
                                destination,
                            });
                        }
                        (Some(source), Some(_)) => {
                            let expected = fingerprint(&source, pending_backup_sources)?;
                            pending_backup_sources.insert(source.clone(), None);
                            backup_mutations.push(PlannedBackupMutation::Delete {
                                path: source,
                                expected,
                            });
                        }
                        (None, _) => {}
                    }
                    if succ_file.backup_mode.is_none() && file.backup_mode.is_some() {
                        transfers.push((
                            succ_pkg.clone(),
                            succ_path.clone(),
                            Some((
                                file.backup_digest
                                    .clone()
                                    .expect("validated overwrite backup digest"),
                                file.backup_mode,
                            )),
                        ));
                    }
                    if exists {
                        preserved.push(crate::added_sources_state::display_manifest_path(
                            manifest_path,
                        ));
                    }
                    continue;
                }
                // A manual user edit sits between `my_l` and `next_l`: retain
                // this record without touching `next_l`'s backup of the edit.
                retained.files.insert(manifest_path.clone(), file.clone());
                if exists {
                    preserved.push(crate::added_sources_state::display_manifest_path(
                        manifest_path,
                    ));
                }
                continue;
            }

            // Case C: sole top-layer owner (`my_l == max_layer`, no same-layer
            // peers, no higher layers).
            if exists && !current_matches {
                // If disk ALREADY equals this Overwrite's backed-up original
                // (e.g. user manually reverted to the original or to the
                // immediate lower layer's content, or an upper same-backup
                // layer already restored it), retire this record cleanly
                // without touching disk.
                let all_same_backup = active_others.iter().all(|(_, _, f)| {
                    f.action == Some(AddedSourceFileAction::Overwrite)
                        && f.backup_digest == file.backup_digest
                });
                let immediate_lower_matches = !all_same_backup && {
                    let prev_layer = active_others
                        .iter()
                        .filter_map(|(_, _, f)| f.layer.filter(|&l| l < my_l))
                        .max();
                    prev_layer.is_some_and(|pl| {
                        active_others
                            .iter()
                            .filter(|(_, _, f)| f.layer == Some(pl))
                            .all(|(_, _, f)| f.installed_digest == current_digest)
                    })
                };
                if action == AddedSourceFileAction::Overwrite
                    && current_digest.is_some()
                    && current_digest == file.backup_digest
                    && (all_same_backup || immediate_lower_matches)
                {
                    if let Some(source) = backup.here() {
                        let mut peer_needing_copy = None;
                        if all_same_backup {
                            for (peer_pkg, peer_path, peer_file) in &active_others {
                                let peer_bak = validate_file_record(
                                    project_dir,
                                    peer_pkg,
                                    peer_path,
                                    peer_file,
                                    pending_backup_sources,
                                )?;
                                if peer_bak.here().is_none() {
                                    peer_needing_copy = Some((peer_pkg.clone(), peer_path.clone()));
                                    break;
                                }
                            }
                        }
                        if let Some((peer_pkg, peer_path)) = peer_needing_copy {
                            let expected_source = fingerprint(&source, pending_backup_sources)?;
                            let destination =
                                project_dir.join(crate::added_sources_state::backup_path_for_file(
                                    &peer_pkg, &peer_path,
                                ));
                            let actual_disk = pending_backup_sources
                                .remove(&source)
                                .flatten()
                                .unwrap_or_else(|| source.clone());
                            pending_backup_sources.insert(destination.clone(), Some(actual_disk));
                            backup_mutations.push(PlannedBackupMutation::Move {
                                source,
                                expected_source,
                                destination,
                            });
                        } else {
                            let expected = fingerprint(&source, pending_backup_sources)?;
                            pending_backup_sources.insert(source.clone(), None);
                            backup_mutations.push(PlannedBackupMutation::Delete {
                                path: source,
                                expected,
                            });
                        }
                    }
                    if all_same_backup && file.backup_mode.is_some() {
                        for (peer_pkg, peer_path, peer_file) in &active_others {
                            if peer_file.backup_mode.is_none() {
                                let _ = validate_file_record(
                                    project_dir,
                                    peer_pkg,
                                    peer_path,
                                    peer_file,
                                    pending_backup_sources,
                                )?;
                                transfers.push((
                                    peer_pkg.clone(),
                                    peer_path.clone(),
                                    Some((
                                        file.backup_digest
                                            .clone()
                                            .expect("validated overwrite backup digest"),
                                        file.backup_mode,
                                    )),
                                ));
                            }
                        }
                    }
                    preserved.push(crate::added_sources_state::display_manifest_path(
                        manifest_path,
                    ));
                    continue;
                }
                retained.files.insert(manifest_path.clone(), file.clone());
                preserved.push(crate::added_sources_state::display_manifest_path(
                    manifest_path,
                ));
                continue;
            }
            match action {
                AddedSourceFileAction::Create if exists => {
                    emit_disk_removal(
                        FileRemoval::Delete,
                        None,
                        &mut backup_mutations,
                        pending_backup_sources,
                    )?;
                }
                AddedSourceFileAction::Create => {}
                AddedSourceFileAction::Overwrite => match backup {
                    RecordedBackup::Here(backup_path) => {
                        emit_disk_removal(
                            FileRemoval::Restore {
                                backup: backup_path,
                                original_mode: file.backup_mode,
                            },
                            file.backup_digest.clone(),
                            &mut backup_mutations,
                            pending_backup_sources,
                        )?;
                    }
                    RecordedBackup::Elsewhere if exists => originals_elsewhere.push(
                        crate::added_sources_state::display_manifest_path(manifest_path),
                    ),
                    RecordedBackup::Elsewhere | RecordedBackup::NotOverwritten => {}
                },
            }
            continue;
        }

        // Legacy fallback for unlayered (`layer: None`) native or pre-v4 records,
        // matching physical files across exact paths and case aliases.
        let mut managed_digests: HashSet<&str> = HashSet::new();
        let mut active_same_digest_peers = false;
        let mut non_successor_same_digest_peers = false;
        let mut same_digest_create_peers: Vec<(String, PathBuf, AddedSourceFile)> = Vec::new();
        let mut successors: Vec<(String, PathBuf, AddedSourceFile)> = Vec::new();
        for (other_pkg, other_path, other_file) in &physical_others {
            if let Some(digest) = other_file.installed_digest.as_deref() {
                managed_digests.insert(digest);
                if other_file.action.is_some() && digest == installed_digest {
                    active_same_digest_peers = true;
                    let is_self_same_digest_overwrite = other_file.action
                        == Some(AddedSourceFileAction::Overwrite)
                        && other_file.backup_digest.as_deref() == Some(digest);
                    if !is_self_same_digest_overwrite {
                        non_successor_same_digest_peers = true;
                    }
                    if other_file.action == Some(AddedSourceFileAction::Create) {
                        same_digest_create_peers.push((
                            other_pkg.clone(),
                            other_path.clone(),
                            other_file.clone(),
                        ));
                    }
                }
            }
            if other_file.action == Some(AddedSourceFileAction::Overwrite)
                && other_file.backup_digest.as_deref() == Some(installed_digest)
            {
                successors.push((other_pkg.clone(), other_path.clone(), other_file.clone()));
            }
        }

        let has_create_peer = if record.source.is_some() {
            active_same_digest_peers
        } else {
            non_successor_same_digest_peers
        };
        if action == AddedSourceFileAction::Create && has_create_peer {
            if exists {
                preserved.push(crate::added_sources_state::display_manifest_path(
                    manifest_path,
                ));
            }
            continue;
        }
        if record.source.is_some()
            && action == AddedSourceFileAction::Overwrite
            && let Some((peer_package, peer_path, peer_file)) = same_digest_create_peers.first()
        {
            let _ = validate_file_record(
                project_dir,
                peer_package,
                peer_path,
                peer_file,
                pending_backup_sources,
            )?;
            let new_backup_rel =
                crate::added_sources_state::backup_path_for_file(peer_package, peer_path);
            if let Some(source) = backup.here() {
                let expected_source = fingerprint(&source, pending_backup_sources)?;
                let dest = project_dir.join(&new_backup_rel);
                let actual_disk = pending_backup_sources
                    .remove(&source)
                    .flatten()
                    .unwrap_or_else(|| source.clone());
                pending_backup_sources.insert(dest.clone(), Some(actual_disk));
                backup_mutations.push(PlannedBackupMutation::Move {
                    source,
                    expected_source,
                    destination: dest,
                });
            }
            peer_upgrades.push((
                peer_package.clone(),
                peer_path.clone(),
                new_backup_rel,
                file.backup_digest
                    .clone()
                    .expect("validated overwrite backup digest"),
                file.backup_mode,
            ));
            if exists {
                preserved.push(crate::added_sources_state::display_manifest_path(
                    manifest_path,
                ));
            }
            continue;
        }
        if action == AddedSourceFileAction::Overwrite
            && non_successor_same_digest_peers
            && file.backup_digest.as_deref() != Some(installed_digest)
            && successors.is_empty()
        {
            let same_backup_peer = physical_others
                .iter()
                .find(|(_, _, f)| {
                    f.action == Some(AddedSourceFileAction::Overwrite)
                        && f.installed_digest.as_deref() == Some(installed_digest)
                        && f.backup_digest == file.backup_digest
                })
                .cloned();
            if let Some((peer_package, peer_path, peer_file)) = same_backup_peer {
                let peer_backup = validate_file_record(
                    project_dir,
                    &peer_package,
                    &peer_path,
                    &peer_file,
                    pending_backup_sources,
                )?
                .here();
                match (backup.here(), peer_backup) {
                    (Some(source), None) => {
                        let expected_source = fingerprint(&source, pending_backup_sources)?;
                        let destination =
                            project_dir.join(crate::added_sources_state::backup_path_for_file(
                                &peer_package,
                                &peer_path,
                            ));
                        let actual_disk = pending_backup_sources
                            .remove(&source)
                            .flatten()
                            .unwrap_or_else(|| source.clone());
                        pending_backup_sources.insert(destination.clone(), Some(actual_disk));
                        backup_mutations.push(PlannedBackupMutation::Move {
                            source,
                            expected_source,
                            destination,
                        });
                    }
                    (Some(source), Some(_)) => {
                        let expected = fingerprint(&source, pending_backup_sources)?;
                        pending_backup_sources.insert(source.clone(), None);
                        backup_mutations.push(PlannedBackupMutation::Delete {
                            path: source,
                            expected,
                        });
                    }
                    (None, _) => {}
                }
                if peer_file.backup_mode.is_none() && file.backup_mode.is_some() {
                    transfers.push((
                        peer_package,
                        peer_path,
                        Some((
                            file.backup_digest
                                .clone()
                                .expect("validated overwrite backup digest"),
                            file.backup_mode,
                        )),
                    ));
                }
                if exists {
                    preserved.push(crate::added_sources_state::display_manifest_path(
                        manifest_path,
                    ));
                }
                continue;
            }
            retained.files.insert(manifest_path.clone(), file.clone());
            if exists {
                preserved.push(crate::added_sources_state::display_manifest_path(
                    manifest_path,
                ));
            }
            continue;
        }

        let filtered_successors: Vec<&(String, PathBuf, AddedSourceFile)> = successors
            .iter()
            .filter(|(_, _, cf)| {
                if action != AddedSourceFileAction::Overwrite || !current_matches {
                    return true;
                }
                let is_cycle_predecessor = cf.installed_digest.as_deref() != Some(installed_digest)
                    && cf.installed_digest == file.backup_digest;
                !is_cycle_predecessor
            })
            .collect();

        if !filtered_successors.is_empty() {
            let (candidate_package, candidate_path, candidate_file) =
                if filtered_successors.len() == 1 {
                    filtered_successors[0]
                } else {
                    let mut self_same_digest_successors = Vec::new();
                    let mut real_successors = Vec::new();
                    for cand in &filtered_successors {
                        if cand.2.installed_digest != cand.2.backup_digest {
                            real_successors.push(*cand);
                        } else {
                            self_same_digest_successors.push(*cand);
                        }
                    }
                    if real_successors.len() > 1 {
                        let first_sig = (
                            &real_successors[0].2.installed_digest,
                            &real_successors[0].2.backup_digest,
                        );
                        let all_identical_sig = real_successors.iter().all(|cand| {
                            (&cand.2.installed_digest, &cand.2.backup_digest) == first_sig
                        });
                        if !all_identical_sig {
                            return Err(LpmError::SourcePackage(format!(
                                "source state has an ambiguous overwrite chain for '{}'",
                                manifest_path.display()
                            )));
                        }
                        if let Some(first_self) = self_same_digest_successors.first() {
                            *first_self
                        } else {
                            real_successors[0]
                        }
                    } else if let Some(first_self) = self_same_digest_successors.first() {
                        *first_self
                    } else if let Some(only_real) = real_successors.first() {
                        *only_real
                    } else {
                        filtered_successors[0]
                    }
                };
            let candidate_backup = validate_file_record(
                project_dir,
                candidate_package,
                candidate_path,
                candidate_file,
                pending_backup_sources,
            )?
            .here();

            match action {
                AddedSourceFileAction::Create => {
                    if let Some(candidate_backup) = candidate_backup {
                        let expected = fingerprint(&candidate_backup, pending_backup_sources)?;
                        pending_backup_sources.insert(candidate_backup.clone(), None);
                        backup_mutations.push(PlannedBackupMutation::Delete {
                            path: candidate_backup,
                            expected,
                        });
                    }
                    transfers.push((candidate_package.clone(), candidate_path.clone(), None));
                }
                AddedSourceFileAction::Overwrite => {
                    match (backup.here(), candidate_backup) {
                        (Some(source), Some(destination)) => {
                            let expected_source = fingerprint(&source, pending_backup_sources)?;
                            let expected_destination =
                                fingerprint(&destination, pending_backup_sources)?;
                            let actual_disk = pending_backup_sources
                                .remove(&source)
                                .flatten()
                                .unwrap_or_else(|| source.clone());
                            pending_backup_sources.insert(destination.clone(), Some(actual_disk));
                            backup_mutations.push(PlannedBackupMutation::Promote {
                                source,
                                expected_source,
                                destination,
                                expected_destination,
                            });
                        }
                        (Some(source), None)
                            if candidate_file.action == Some(AddedSourceFileAction::Overwrite) =>
                        {
                            let expected_source = fingerprint(&source, pending_backup_sources)?;
                            let destination =
                                project_dir.join(crate::added_sources_state::backup_path_for_file(
                                    candidate_package,
                                    candidate_path,
                                ));
                            let actual_disk = pending_backup_sources
                                .remove(&source)
                                .flatten()
                                .unwrap_or_else(|| source.clone());
                            pending_backup_sources.insert(destination.clone(), Some(actual_disk));
                            backup_mutations.push(PlannedBackupMutation::Move {
                                source,
                                expected_source,
                                destination,
                            });
                        }
                        (None, Some(stale))
                            if candidate_file.backup_digest != file.backup_digest =>
                        {
                            let expected = fingerprint(&stale, pending_backup_sources)?;
                            pending_backup_sources.insert(stale.clone(), None);
                            backup_mutations.push(PlannedBackupMutation::Delete {
                                path: stale,
                                expected,
                            });
                        }
                        (Some(_) | None, Some(_) | None) => {}
                    }
                    let merged_mode = if candidate_file.backup_digest == file.backup_digest {
                        file.backup_mode.or(candidate_file.backup_mode)
                    } else {
                        file.backup_mode
                    };
                    transfers.push((
                        candidate_package.clone(),
                        candidate_path.clone(),
                        Some((
                            file.backup_digest
                                .clone()
                                .expect("validated overwrite backup digest"),
                            merged_mode,
                        )),
                    ));
                }
            }
            if exists {
                preserved.push(crate::added_sources_state::display_manifest_path(
                    manifest_path,
                ));
            }
            continue;
        }

        if shared && action == AddedSourceFileAction::Create {
            if exists {
                preserved.push(crate::added_sources_state::display_manifest_path(
                    manifest_path,
                ));
            }
            continue;
        }

        if exists && !current_matches {
            if action == AddedSourceFileAction::Overwrite {
                let superseded_by_same_backup_owner =
                    current_digest.as_deref().and_then(|disk_d| {
                        physical_others
                            .iter()
                            .find(|(_, _, f)| {
                                f.action == Some(AddedSourceFileAction::Overwrite)
                                    && f.installed_digest.as_deref() == Some(disk_d)
                                    && f.backup_digest == file.backup_digest
                            })
                            .cloned()
                    });
                if let Some((peer_package, peer_path, peer_file)) = superseded_by_same_backup_owner
                {
                    let peer_backup = validate_file_record(
                        project_dir,
                        &peer_package,
                        &peer_path,
                        &peer_file,
                        pending_backup_sources,
                    )?
                    .here();
                    match (backup.here(), peer_backup) {
                        (Some(source), None) => {
                            let expected_source = fingerprint(&source, pending_backup_sources)?;
                            let destination =
                                project_dir.join(crate::added_sources_state::backup_path_for_file(
                                    &peer_package,
                                    &peer_path,
                                ));
                            let actual_disk = pending_backup_sources
                                .remove(&source)
                                .flatten()
                                .unwrap_or_else(|| source.clone());
                            pending_backup_sources.insert(destination.clone(), Some(actual_disk));
                            backup_mutations.push(PlannedBackupMutation::Move {
                                source,
                                expected_source,
                                destination,
                            });
                        }
                        (Some(source), Some(_)) => {
                            let expected = fingerprint(&source, pending_backup_sources)?;
                            pending_backup_sources.insert(source.clone(), None);
                            backup_mutations.push(PlannedBackupMutation::Delete {
                                path: source,
                                expected,
                            });
                        }
                        (None, _) => {}
                    }
                    if peer_file.backup_mode.is_none() && file.backup_mode.is_some() {
                        transfers.push((
                            peer_package,
                            peer_path,
                            Some((
                                file.backup_digest
                                    .clone()
                                    .expect("validated overwrite backup digest"),
                                file.backup_mode,
                            )),
                        ));
                    }
                    preserved.push(crate::added_sources_state::display_manifest_path(
                        manifest_path,
                    ));
                    continue;
                }
                let all_others_same_backup = physical_others.iter().all(|(_, _, f)| {
                    f.action == Some(AddedSourceFileAction::Overwrite)
                        && f.backup_digest == file.backup_digest
                });
                if (!shared || all_others_same_backup)
                    && current_digest.is_some()
                    && current_digest == file.backup_digest
                {
                    if let Some(source) = backup.here() {
                        let peer_needing_copy = if shared {
                            let mut target = None;
                            for (peer_pkg, peer_path, peer_file) in &physical_others {
                                let peer_bak = validate_file_record(
                                    project_dir,
                                    peer_pkg,
                                    peer_path,
                                    peer_file,
                                    pending_backup_sources,
                                )?;
                                if peer_bak.here().is_none() {
                                    target = Some((peer_pkg.clone(), peer_path.clone()));
                                    break;
                                }
                            }
                            target
                        } else {
                            None
                        };
                        if let Some((peer_pkg, peer_path)) = peer_needing_copy {
                            let expected_source = fingerprint(&source, pending_backup_sources)?;
                            let destination =
                                project_dir.join(crate::added_sources_state::backup_path_for_file(
                                    &peer_pkg, &peer_path,
                                ));
                            let actual_disk = pending_backup_sources
                                .remove(&source)
                                .flatten()
                                .unwrap_or_else(|| source.clone());
                            pending_backup_sources.insert(destination.clone(), Some(actual_disk));
                            backup_mutations.push(PlannedBackupMutation::Move {
                                source,
                                expected_source,
                                destination,
                            });
                        } else {
                            let expected = fingerprint(&source, pending_backup_sources)?;
                            pending_backup_sources.insert(source.clone(), None);
                            backup_mutations.push(PlannedBackupMutation::Delete {
                                path: source,
                                expected,
                            });
                        }
                    }
                    if shared && all_others_same_backup && file.backup_mode.is_some() {
                        for (peer_pkg, peer_path, peer_file) in &physical_others {
                            if peer_file.backup_mode.is_none() {
                                let _ = validate_file_record(
                                    project_dir,
                                    peer_pkg,
                                    peer_path,
                                    peer_file,
                                    pending_backup_sources,
                                )?;
                                transfers.push((
                                    peer_pkg.clone(),
                                    peer_path.clone(),
                                    Some((
                                        file.backup_digest
                                            .clone()
                                            .expect("validated overwrite backup digest"),
                                        file.backup_mode,
                                    )),
                                ));
                            }
                        }
                    }
                    preserved.push(crate::added_sources_state::display_manifest_path(
                        manifest_path,
                    ));
                    continue;
                }
            }
            retained.files.insert(manifest_path.clone(), file.clone());
            preserved.push(crate::added_sources_state::display_manifest_path(
                manifest_path,
            ));
            continue;
        }
        if shared && action == AddedSourceFileAction::Overwrite {
            let backup_digest = file.backup_digest.as_deref().expect("validated above");
            let all_others_stale_same_backup = physical_others.iter().all(|(_, _, f)| {
                f.action == Some(AddedSourceFileAction::Overwrite)
                    && f.backup_digest.as_deref() == Some(backup_digest)
                    && f.installed_digest.as_deref() != Some(installed_digest)
            });
            if !current_matches
                || (!managed_digests.contains(backup_digest) && !all_others_stale_same_backup)
            {
                retained.files.insert(manifest_path.clone(), file.clone());
                if exists {
                    preserved.push(crate::added_sources_state::display_manifest_path(
                        manifest_path,
                    ));
                }
                continue;
            }
        }

        match action {
            AddedSourceFileAction::Create if exists => {
                emit_disk_removal(
                    FileRemoval::Delete,
                    None,
                    &mut backup_mutations,
                    pending_backup_sources,
                )?;
            }
            AddedSourceFileAction::Create => {}
            AddedSourceFileAction::Overwrite => match backup {
                RecordedBackup::Here(backup_path) => {
                    emit_disk_removal(
                        FileRemoval::Restore {
                            backup: backup_path,
                            original_mode: file.backup_mode,
                        },
                        file.backup_digest.clone(),
                        &mut backup_mutations,
                        pending_backup_sources,
                    )?;
                }
                RecordedBackup::Elsewhere if exists => originals_elsewhere.push(
                    crate::added_sources_state::display_manifest_path(manifest_path),
                ),
                RecordedBackup::Elsewhere | RecordedBackup::NotOverwritten => {}
            },
        }
    }

    for (owner, target_path, new_backup_rel, backup_digest, backup_mode) in peer_upgrades {
        let file = remaining_state
            .packages
            .get_mut(&owner)
            .and_then(|record| record.files.get_mut(&target_path))
            .expect("planned peer upgrade references an existing owner");
        file.action = Some(AddedSourceFileAction::Overwrite);
        file.backup_path = Some(new_backup_rel);
        file.backup_digest = Some(backup_digest);
        file.backup_mode = backup_mode;
    }
    for (owner, target_path, inherited_backup) in transfers {
        let file = remaining_state
            .packages
            .get_mut(&owner)
            .and_then(|record| record.files.get_mut(&target_path))
            .expect("planned provenance transfer references an existing owner");
        match inherited_backup {
            Some((backup_digest, backup_mode)) => {
                file.backup_digest = Some(backup_digest);
                file.backup_mode = backup_mode;
            }
            None => {
                file.action = Some(AddedSourceFileAction::Create);
                file.backup_path = None;
                file.backup_digest = None;
                file.backup_mode = None;
            }
        }
    }

    Ok(FileRemovalPlan {
        removed_paths,
        backup_mutations,
        retained,
        preserved,
        originals_elsewhere,
    })
}

fn apply_planned_file_removal(
    transaction: &mut RemovalTransaction,
    canonical_project: &Path,
    planned: PlannedFileRemoval,
) -> Result<Option<String>, LpmError> {
    let current_destination = crate::added_sources_state::resolve_tracked_manifest_path_from_root(
        canonical_project,
        &planned.manifest_path,
    )?;
    if current_destination != planned.destination
        || !planned
            .expected_destination
            .matches_path(&planned.destination)?
    {
        return Err(LpmError::ProjectFile(format!(
            "tracked source path changed during removal: {}",
            planned.manifest_path.display()
        )));
    }
    match planned.operation {
        FileRemoval::Delete => {
            if !matches!(
                planned.expected_destination,
                PlannedDestinationState::File(_)
            ) {
                return Ok(None);
            }
            transaction.quarantine_path(&planned.destination)?;
        }
        FileRemoval::Restore {
            backup,
            original_mode,
        } => {
            if matches!(
                planned.expected_destination,
                PlannedDestinationState::File(_)
            ) {
                transaction.quarantine_path(&planned.destination)?;
            }
            transaction.restore_file(&backup, &planned.destination, original_mode)?;
        }
    }
    Ok(Some(crate::added_sources_state::display_manifest_path(
        &planned.manifest_path,
    )))
}

fn plan_owned_directory_cleanup(
    canonical_project: &Path,
    record: &AddedSourceRecord,
    remaining_state: &mut AddedSourcesState,
    removable_files: &HashSet<PathBuf>,
) -> Result<Vec<PathBuf>, LpmError> {
    let still_owned: HashSet<PathBuf> = remaining_state
        .packages
        .values()
        .flat_map(|candidate| candidate.created_directories.iter().cloned())
        .collect();
    let tracked_ancestors = crate::added_sources_state::tracked_file_ancestor_directories(
        record.files.keys().map(PathBuf::as_path),
    );
    let removable_ancestors = crate::added_sources_state::tracked_file_ancestor_directories(
        removable_files.iter().map(PathBuf::as_path),
    );
    let candidate_dirs: HashSet<&Path> = record
        .created_directories
        .iter()
        .filter(|directory| !still_owned.contains(*directory))
        .map(PathBuf::as_path)
        .collect();
    let mut descendant_owners = HashMap::<PathBuf, String>::with_capacity(candidate_dirs.len());
    if !candidate_dirs.is_empty() {
        'packages: for (package, candidate) in &remaining_state.packages {
            for file in candidate.files.keys() {
                let mut parent = file.parent();
                while let Some(directory) =
                    parent.filter(|directory| !directory.as_os_str().is_empty())
                {
                    if candidate_dirs.contains(directory)
                        && !descendant_owners.contains_key(directory)
                    {
                        descendant_owners.insert(directory.to_path_buf(), package.clone());
                        if descendant_owners.len() == candidate_dirs.len() {
                            break 'packages;
                        }
                    }
                    parent = directory.parent();
                }
            }
        }
    }
    let mut directories = Vec::with_capacity(record.created_directories.len());
    for directory in &record.created_directories {
        if still_owned.contains(directory) {
            continue;
        }
        if !tracked_ancestors.contains(directory) {
            return Err(LpmError::SourcePackage(format!(
                "added-source owned directory '{}' is not an ancestor of a tracked file",
                directory.display()
            )));
        }
        crate::added_sources_state::resolve_tracked_directory_path_from_root(
            canonical_project,
            directory,
        )?;
        if let Some(owner) = descendant_owners.get(directory) {
            remaining_state
                .packages
                .get_mut(owner)
                .expect("descendant owner was indexed above")
                .created_directories
                .insert(directory.clone());
        } else if removable_ancestors.contains(directory) {
            directories.push(directory.clone());
        }
    }
    validate_owned_directory_tree(canonical_project, &owned_directory_tree(&directories)?)?;
    Ok(directories)
}

#[derive(Default)]
struct OwnedDirectoryTree {
    nodes: Vec<OwnedDirectoryNode>,
    roots: Vec<usize>,
}

struct OwnedDirectoryNode {
    relative: PathBuf,
    name: OsString,
    parent: Option<usize>,
    children: Vec<usize>,
    owned: bool,
    removed_security: Option<DirectorySecurity>,
}

#[cfg(unix)]
struct DirectorySecurity {
    mode: u32,
    acl: UnixDirectoryAcl,
}

#[cfg(target_os = "linux")]
struct UnixDirectoryAcl {
    access: Option<Vec<u8>>,
    default: Option<Vec<u8>>,
}

#[cfg(target_os = "macos")]
struct UnixDirectoryAcl(Option<Vec<u8>>);

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
struct UnixDirectoryAcl;

#[cfg(windows)]
struct DirectorySecurity {
    dacl: windows_directory_security::DirectoryDacl,
}

#[cfg(not(any(unix, windows)))]
struct DirectorySecurity;

pub(crate) struct OwnedDirectoryCleanup {
    removed: usize,
    rollback: Option<OwnedDirectoryRollback>,
}

struct OwnedDirectoryRollback {
    canonical_project: PathBuf,
    tree: OwnedDirectoryTree,
}

impl OwnedDirectoryCleanup {
    pub(crate) fn removed(&self) -> usize {
        self.removed
    }

    pub(crate) fn stage_in(mut self, transaction: &mut crate::manifest_tx::ManifestTransaction) {
        if let Some(rollback) = self.rollback.take() {
            transaction.on_rollback(move || rollback.restore_best_effort());
        }
    }

    pub(crate) fn commit(mut self) {
        self.rollback.take();
    }
}

impl Drop for OwnedDirectoryCleanup {
    fn drop(&mut self) {
        if let Some(rollback) = self.rollback.take() {
            rollback.restore_best_effort();
        }
    }
}

impl OwnedDirectoryRollback {
    fn restore_best_effort(self) {
        match open_removal_root_directory(&self.canonical_project) {
            Ok(root) => {
                if let Err(incomplete) = restore_pruned_directories(&root, &self.tree) {
                    tracing::error!("owned-directory rollback was incomplete: {incomplete}");
                }
            }
            Err(error) => {
                tracing::error!("owned-directory rollback could not open the project: {error}");
            }
        }
    }
}

fn owned_directory_tree(directories: &[PathBuf]) -> Result<OwnedDirectoryTree, LpmError> {
    let mut tree = OwnedDirectoryTree::default();
    let mut indices = HashMap::<PathBuf, usize>::new();
    for directory in directories {
        let mut relative = PathBuf::new();
        let mut parent = None;
        for component in directory.components() {
            let std::path::Component::Normal(name) = component else {
                return Err(LpmError::SourcePackage(format!(
                    "source removal directory path is unsafe: {}",
                    directory.display()
                )));
            };
            relative.push(name);
            let index = if let Some(&index) = indices.get(&relative) {
                index
            } else {
                let index = tree.nodes.len();
                tree.nodes.push(OwnedDirectoryNode {
                    relative: relative.clone(),
                    name: name.to_os_string(),
                    parent,
                    children: Vec::new(),
                    owned: false,
                    removed_security: None,
                });
                if let Some(parent) = parent {
                    tree.nodes[parent].children.push(index);
                } else {
                    tree.roots.push(index);
                }
                indices.insert(relative.clone(), index);
                index
            };
            parent = Some(index);
        }
        let Some(index) = parent else {
            return Err(LpmError::SourcePackage(
                "source removal directory path is empty".to_string(),
            ));
        };
        tree.nodes[index].owned = true;
    }
    let names = tree
        .nodes
        .iter()
        .map(|node| node.name.clone())
        .collect::<Vec<_>>();
    tree.roots
        .sort_unstable_by(|left, right| names[*left].cmp(&names[*right]));
    for node in &mut tree.nodes {
        node.children
            .sort_unstable_by(|left, right| names[*left].cmp(&names[*right]));
    }
    Ok(tree)
}

fn validate_owned_directory_tree(
    canonical_project: &Path,
    tree: &OwnedDirectoryTree,
) -> Result<(), LpmError> {
    let root = open_removal_root_directory(canonical_project)?;
    validate_owned_directory_children(&root, tree)
}

fn validate_owned_directory_children(
    root: &Dir,
    tree: &OwnedDirectoryTree,
) -> Result<(), LpmError> {
    for &root_index in &tree.roots {
        let Some(mut current) = open_owned_directory_child(root, &tree.nodes[root_index])? else {
            continue;
        };
        let mut skipped_depth = 0usize;
        for operation in owned_directory_traversal(tree, root_index) {
            if skipped_depth != 0 {
                match operation {
                    OwnedDirectoryTraversal::Down(_) => skipped_depth += 1,
                    OwnedDirectoryTraversal::Up(_) => skipped_depth -= 1,
                }
                continue;
            }
            match operation {
                OwnedDirectoryTraversal::Down(child) => {
                    let Some(opened) = open_owned_directory_child(&current, &tree.nodes[child])?
                    else {
                        skipped_depth = 1;
                        continue;
                    };
                    current = opened;
                }
                OwnedDirectoryTraversal::Up(_) => {
                    current = crate::directory_transaction::open_directory_parent(&current)
                        .map_err(LpmError::Io)?;
                }
            }
        }
    }
    Ok(())
}

fn open_owned_directory_child(
    parent: &Dir,
    node: &OwnedDirectoryNode,
) -> Result<Option<Dir>, LpmError> {
    let child = match open_owned_directory_component(parent, &node.name) {
        Ok(child) => child,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) if is_link_or_non_directory_refusal(&error) => {
            return Err(LpmError::SourcePackage(format!(
                "added-source owned directory is linked or not a directory: {}: {error}",
                node.relative.display()
            )));
        }
        Err(error) => {
            return Err(LpmError::Io(std::io::Error::new(
                error.kind(),
                format!(
                    "could not open added-source owned directory {}: {error}",
                    node.relative.display()
                ),
            )));
        }
    };
    let metadata = child.dir_metadata().map_err(LpmError::Io)?;
    if !metadata.is_dir() || cap_metadata_is_link_or_reparse(&metadata) {
        return Err(LpmError::SourcePackage(format!(
            "added-source owned directory is linked or not a directory: {}",
            node.relative.display()
        )));
    }
    Ok(Some(child))
}

/// Whether a no-follow directory open failed because a link or a
/// non-directory stands at the path, rather than for access or I/O.
fn is_link_or_non_directory_refusal(error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::NotADirectory {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(error.raw_os_error(), Some(libc::ELOOP | libc::EMLINK))
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[cfg(not(windows))]
fn open_owned_directory_component(parent: &Dir, name: &std::ffi::OsStr) -> std::io::Result<Dir> {
    #[cfg(test)]
    OWNED_DIRECTORY_COMPONENT_OPENS.with(|opens| opens.set(opens.get() + 1));
    parent.open_dir_nofollow(name)
}

#[cfg(windows)]
fn open_owned_directory_component(parent: &Dir, name: &std::ffi::OsStr) -> std::io::Result<Dir> {
    #[cfg(test)]
    OWNED_DIRECTORY_COMPONENT_OPENS.with(|opens| opens.set(opens.get() + 1));
    crate::directory_transaction::open_directory_for_publication(parent, name)
}

#[cfg(test)]
thread_local! {
    static OWNED_DIRECTORY_COMPONENT_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Copy)]
enum OwnedDirectoryTraversal {
    Down(usize),
    Up(usize),
}

fn owned_directory_traversal(
    tree: &OwnedDirectoryTree,
    root_index: usize,
) -> Vec<OwnedDirectoryTraversal> {
    let mut traversal = Vec::with_capacity(tree.nodes[root_index].children.len().saturating_mul(2));
    let mut pending = vec![(root_index, 0usize)];
    while let Some((index, next_child)) = pending.last_mut() {
        if let Some(&child) = tree.nodes[*index].children.get(*next_child) {
            *next_child += 1;
            traversal.push(OwnedDirectoryTraversal::Down(child));
            pending.push((child, 0));
        } else {
            let (completed, _) = pending.pop().expect("pending traversal frame");
            if !pending.is_empty() {
                traversal.push(OwnedDirectoryTraversal::Up(completed));
            }
        }
    }
    traversal
}

pub(crate) fn prune_owned_empty_directories(
    canonical_project: &Path,
    directories: Vec<PathBuf>,
) -> Result<OwnedDirectoryCleanup, LpmError> {
    prune_owned_empty_directories_with(
        canonical_project,
        directories,
        |_parent, _name, _directory| Ok(()),
        |_| {},
    )
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PruneDirectoryOperation {
    Quarantine,
    SecuritySnapshot,
    StagedDirectoryDelete,
    RestoreHandleClone,
    PrivateDirectoryDelete,
}

fn prune_owned_empty_directories_with(
    canonical_project: &Path,
    directories: Vec<PathBuf>,
    mut remove_directory: impl FnMut(&Dir, &std::ffi::OsStr, &Path) -> std::io::Result<()>,
    on_restore_operation: impl FnMut(RestoreDirectoryOperation),
) -> Result<OwnedDirectoryCleanup, LpmError> {
    prune_owned_empty_directories_with_operations(
        canonical_project,
        directories,
        |operation, parent, name, directory| {
            if operation == PruneDirectoryOperation::Quarantine {
                remove_directory(parent, name, directory)
            } else {
                Ok(())
            }
        },
        on_restore_operation,
    )
}

fn prune_owned_empty_directories_with_operations(
    canonical_project: &Path,
    directories: Vec<PathBuf>,
    mut on_prune_operation: impl FnMut(
        PruneDirectoryOperation,
        &Dir,
        &std::ffi::OsStr,
        &Path,
    ) -> std::io::Result<()>,
    mut on_restore_operation: impl FnMut(RestoreDirectoryOperation),
) -> Result<OwnedDirectoryCleanup, LpmError> {
    let mut tree = owned_directory_tree(&directories)?;
    let root = open_removal_root_directory(canonical_project)?;
    validate_owned_directory_children(&root, &tree)?;
    match prune_owned_directory_children(
        canonical_project,
        &root,
        &mut tree,
        &mut on_prune_operation,
    ) {
        Ok(removed) => Ok(OwnedDirectoryCleanup {
            removed,
            rollback: (!crate::install_recovery::source_moves_active()).then(|| {
                OwnedDirectoryRollback {
                    canonical_project: canonical_project.to_path_buf(),
                    tree,
                }
            }),
        }),
        Err(error) if crate::install_recovery::source_moves_active() => Err(error),
        Err(error) => Err(
            match restore_pruned_directories_with(&root, &tree, &mut on_restore_operation) {
                Ok(()) => {
                    with_cleanup_note(error, "owned-directory cleanup failed and was rolled back")
                }
                Err(rollback_error) => with_cleanup_note(
                    error,
                    format_args!(
                        "owned-directory cleanup failed and its directory rollback was incomplete: {rollback_error}"
                    ),
                ),
            },
        ),
    }
}

fn prune_owned_directory_children(
    canonical_project: &Path,
    root: &Dir,
    tree: &mut OwnedDirectoryTree,
    on_operation: &mut impl FnMut(
        PruneDirectoryOperation,
        &Dir,
        &std::ffi::OsStr,
        &Path,
    ) -> std::io::Result<()>,
) -> Result<usize, LpmError> {
    let mut removed = 0;
    let mut parent_identities = vec![None; tree.nodes.len()];
    for root_index in tree.roots.clone() {
        let Some(mut current) = open_owned_directory_child(root, &tree.nodes[root_index])? else {
            continue;
        };
        let mut skipped_depth = 0usize;
        for operation in owned_directory_traversal(tree, root_index) {
            if skipped_depth != 0 {
                match operation {
                    OwnedDirectoryTraversal::Down(_) => skipped_depth += 1,
                    OwnedDirectoryTraversal::Up(_) => skipped_depth -= 1,
                }
                continue;
            }
            match operation {
                OwnedDirectoryTraversal::Down(child) => {
                    let parent_identity = directory_identity(&current).map_err(LpmError::Io)?;
                    let Some(opened) = open_owned_directory_child(&current, &tree.nodes[child])?
                    else {
                        skipped_depth = 1;
                        continue;
                    };
                    parent_identities[child] = Some(parent_identity);
                    current = opened;
                }
                OwnedDirectoryTraversal::Up(child) => {
                    let parent = crate::directory_transaction::open_directory_parent(&current)
                        .map_err(LpmError::Io)?;
                    if parent_identities[child].as_ref()
                        != Some(&directory_identity(&parent).map_err(LpmError::Io)?)
                    {
                        return Err(LpmError::ProjectFile(format!(
                            "owned directory parent changed during cleanup: {}",
                            tree.nodes[child].relative.display()
                        )));
                    }
                    if quarantine_and_prune_owned_directory(
                        canonical_project,
                        &parent,
                        current,
                        &mut tree.nodes[child],
                        on_operation,
                    )? {
                        removed += 1;
                    }
                    current = parent;
                }
            }
        }
        if quarantine_and_prune_owned_directory(
            canonical_project,
            root,
            current,
            &mut tree.nodes[root_index],
            on_operation,
        )? {
            removed += 1;
        }
    }
    Ok(removed)
}

fn quarantine_and_prune_owned_directory(
    canonical_project: &Path,
    parent: &Dir,
    opened: Dir,
    node: &mut OwnedDirectoryNode,
    on_operation: &mut impl FnMut(
        PruneDirectoryOperation,
        &Dir,
        &std::ffi::OsStr,
        &Path,
    ) -> std::io::Result<()>,
) -> Result<bool, LpmError> {
    if !node.owned {
        return Ok(false);
    }
    if crate::install_recovery::source_moves_active() {
        return crate::install_recovery::prune_source_directory(
            canonical_project,
            &node.relative,
            &opened,
        )
        .map_err(LpmError::Io);
    }
    let expected_identity = directory_identity(&opened).map_err(LpmError::Io)?;
    let (private_name, private_directory) =
        crate::directory_transaction::create_private_directory_in_project(parent, "prune")
            .map_err(|error| {
                LpmError::Io(std::io::Error::new(
                    error.kind(),
                    format!(
                        "could not stage owned directory '{}': {error}",
                        node.relative.display()
                    ),
                ))
            })?;
    if let Err(error) = on_operation(
        PruneDirectoryOperation::Quarantine,
        parent,
        &node.name,
        &node.relative,
    ) {
        let failure = LpmError::Io(std::io::Error::new(
            error.kind(),
            format!(
                "could not prune owned directory '{}': {error}",
                node.relative.display()
            ),
        ));
        return Err(discard_private_prune_directory_after_failure(
            private_directory,
            node,
            failure,
        ));
    }
    if let Err(error) = parent.rename(
        &node.name,
        &private_directory,
        std::ffi::OsStr::new("directory"),
    ) {
        let cleanup = discard_private_prune_directory(private_directory, node);
        if error.kind() == std::io::ErrorKind::NotFound {
            cleanup?;
            return Ok(false);
        }
        let failure = LpmError::Io(std::io::Error::new(
            error.kind(),
            format!(
                "could not quarantine owned directory '{}': {error}",
                node.relative.display()
            ),
        ));
        return Err(match cleanup {
            Ok(()) => failure,
            Err(cleanup_error) => with_cleanup_note(
                failure,
                format_args!("discarding its private prune directory also failed: {cleanup_error}"),
            ),
        });
    }
    let quarantined = match crate::directory_transaction::open_directory_for_publication(
        &private_directory,
        std::ffi::OsStr::new("directory"),
    ) {
        Ok(directory) => directory,
        Err(error) => {
            drop(opened);
            restore_quarantined_owned_entry(parent, &private_name, private_directory, None, node)?;
            tracing::debug!(
                path = %node.relative.display(),
                "preserved a linked or non-directory replacement during owned-directory cleanup: {error}"
            );
            return Ok(false);
        }
    };
    let same_identity =
        directory_identity(&quarantined).is_ok_and(|identity| identity == expected_identity);
    let empty = quarantined
        .entries()
        .and_then(|mut entries| entries.next().transpose().map(|entry| entry.is_none()))
        .unwrap_or(false);
    if !same_identity || !empty {
        drop(opened);
        restore_quarantined_owned_entry(
            parent,
            &private_name,
            private_directory,
            Some(quarantined),
            node,
        )?;
        return Ok(false);
    }
    if let Err(error) = on_operation(
        PruneDirectoryOperation::SecuritySnapshot,
        parent,
        &node.name,
        &node.relative,
    ) {
        drop(opened);
        return Err(restore_owned_entry_after_prune_failure(
            parent,
            &private_name,
            private_directory,
            quarantined,
            node,
            LpmError::Io(std::io::Error::new(
                error.kind(),
                format!(
                    "could not snapshot security for owned directory '{}': {error}",
                    node.relative.display()
                ),
            )),
        ));
    }
    let security = match snapshot_directory_security(&quarantined) {
        Ok(security) => security,
        Err(error) => {
            drop(opened);
            return Err(restore_owned_entry_after_prune_failure(
                parent,
                &private_name,
                private_directory,
                quarantined,
                node,
                error,
            ));
        }
    };
    drop(opened);
    if let Err(error) = on_operation(
        PruneDirectoryOperation::StagedDirectoryDelete,
        parent,
        &node.name,
        &node.relative,
    ) {
        return Err(restore_owned_entry_after_prune_failure(
            parent,
            &private_name,
            private_directory,
            quarantined,
            node,
            LpmError::Io(std::io::Error::new(
                error.kind(),
                format!(
                    "could not prune quarantined owned directory '{}': {error}",
                    node.relative.display()
                ),
            )),
        ));
    }
    let restore_handle = match on_operation(
        PruneDirectoryOperation::RestoreHandleClone,
        parent,
        &node.name,
        &node.relative,
    )
    .and_then(|()| quarantined.try_clone())
    {
        Ok(handle) => handle,
        Err(error) => {
            return Err(restore_owned_entry_after_prune_failure(
                parent,
                &private_name,
                private_directory,
                quarantined,
                node,
                LpmError::Io(std::io::Error::new(
                    error.kind(),
                    format!(
                        "could not retain quarantined owned directory '{}': {error}",
                        node.relative.display()
                    ),
                )),
            ));
        }
    };
    if let Err(error) = crate::directory_transaction::discard_private_directory(quarantined) {
        return Err(restore_owned_entry_after_prune_failure(
            parent,
            &private_name,
            private_directory,
            restore_handle,
            node,
            LpmError::Io(std::io::Error::new(
                error.kind(),
                format!(
                    "could not prune quarantined owned directory '{}': {error}",
                    node.relative.display()
                ),
            )),
        ));
    }
    drop(restore_handle);
    node.removed_security = Some(security);
    if let Err(error) = on_operation(
        PruneDirectoryOperation::PrivateDirectoryDelete,
        parent,
        &node.name,
        &node.relative,
    ) {
        let failure = LpmError::Io(std::io::Error::new(
            error.kind(),
            format!(
                "could not discard private prune directory for '{}': {error}",
                node.relative.display()
            ),
        ));
        return Err(discard_private_prune_directory_after_failure(
            private_directory,
            node,
            failure,
        ));
    }
    discard_private_prune_directory(private_directory, node)?;
    Ok(true)
}

fn discard_private_prune_directory(
    directory: Dir,
    node: &OwnedDirectoryNode,
) -> std::io::Result<()> {
    crate::directory_transaction::discard_private_directory(directory).map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!(
                "could not discard private prune directory for '{}': {error}",
                node.relative.display()
            ),
        )
    })
}

fn discard_private_prune_directory_after_failure(
    directory: Dir,
    node: &OwnedDirectoryNode,
    failure: LpmError,
) -> LpmError {
    match discard_private_prune_directory(directory, node) {
        Ok(()) => failure,
        Err(cleanup_error) => with_cleanup_note(
            failure,
            format_args!("discarding its private prune directory also failed: {cleanup_error}"),
        ),
    }
}

fn restore_owned_entry_after_prune_failure(
    parent: &Dir,
    private_name: &std::ffi::OsStr,
    private_directory: Dir,
    quarantined: Dir,
    node: &OwnedDirectoryNode,
    failure: LpmError,
) -> LpmError {
    match restore_quarantined_owned_entry(
        parent,
        private_name,
        private_directory,
        Some(quarantined),
        node,
    ) {
        Ok(()) => failure,
        Err(rollback_error) => with_cleanup_note(
            failure,
            format_args!("restoring the quarantined owned directory also failed: {rollback_error}"),
        ),
    }
}

/// `failure` with a cleanup that failed after it, or the rollback that
/// followed it, joined to its message under its own code; warned instead
/// when the error can't carry text.
fn with_cleanup_note(failure: LpmError, note: impl std::fmt::Display) -> LpmError {
    let (error, unreported) = failure.with_note(note);
    if let Some(note) = unreported {
        crate::output::warn(&note);
    }
    error
}

fn restore_quarantined_owned_entry(
    parent: &Dir,
    private_name: &std::ffi::OsStr,
    private_directory: Dir,
    quarantined: Option<Dir>,
    node: &OwnedDirectoryNode,
) -> std::io::Result<()> {
    let publication = if let Some(quarantined) = quarantined.as_ref() {
        crate::directory_transaction::publish_directory_noreplace(
            &private_directory,
            quarantined,
            std::ffi::OsStr::new("directory"),
            parent,
            &node.name,
        )
    } else {
        crate::directory_transaction::publish_entry_noreplace(
            &private_directory,
            std::ffi::OsStr::new("directory"),
            parent,
            &node.name,
        )
    };
    publication.map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!(
                "could not restore quarantined replacement for '{}': {error}",
                node.relative.display()
            ),
        )
    })?;
    drop(quarantined);
    let _ = private_name;
    discard_private_prune_directory(private_directory, node)
}

#[derive(Clone, Copy)]
enum RestoreDirectoryOperation {
    Open,
    Create,
    BeforePublish,
}

fn restore_pruned_directories(
    root: &Dir,
    tree: &OwnedDirectoryTree,
) -> Result<(), IncompleteDirectoryRollback> {
    restore_pruned_directories_with(root, tree, &mut |_| {})
}

/// What a rollback of owned-directory pruning left unrestored, one entry
/// for each directory it couldn't put back.
struct IncompleteDirectoryRollback(Vec<String>);

impl std::fmt::Display for IncompleteDirectoryRollback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.join(", "))
    }
}

fn restore_pruned_directories_with(
    root: &Dir,
    tree: &OwnedDirectoryTree,
    on_operation: &mut impl FnMut(RestoreDirectoryOperation),
) -> Result<(), IncompleteDirectoryRollback> {
    let mut errors = Vec::new();
    let mut parent_identities = vec![None; tree.nodes.len()];
    for &root_index in &tree.roots {
        let Some(mut current) = restore_or_open_owned_directory(
            root,
            &tree.nodes[root_index],
            on_operation,
            &mut errors,
        ) else {
            continue;
        };
        let mut skipped_depth = 0usize;
        for operation in owned_directory_traversal(tree, root_index) {
            if skipped_depth != 0 {
                match operation {
                    OwnedDirectoryTraversal::Down(_) => skipped_depth += 1,
                    OwnedDirectoryTraversal::Up(_) => skipped_depth -= 1,
                }
                continue;
            }
            match operation {
                OwnedDirectoryTraversal::Down(child) => {
                    let parent_identity = match directory_identity(&current) {
                        Ok(identity) => identity,
                        Err(error) => {
                            errors.push(format!(
                                "could not identify {}: {error}",
                                tree.nodes[child].relative.display()
                            ));
                            skipped_depth = 1;
                            continue;
                        }
                    };
                    let Some(opened) = restore_or_open_owned_directory(
                        &current,
                        &tree.nodes[child],
                        on_operation,
                        &mut errors,
                    ) else {
                        skipped_depth = 1;
                        continue;
                    };
                    parent_identities[child] = Some(parent_identity);
                    current = opened;
                }
                OwnedDirectoryTraversal::Up(child) => {
                    debug_assert!(tree.nodes[child].parent.is_some());
                    let parent = match crate::directory_transaction::open_directory_parent(&current)
                    {
                        Ok(parent) => parent,
                        Err(error) => {
                            errors.push(format!(
                                "could not ascend from {}: {error}",
                                tree.nodes[child].relative.display()
                            ));
                            break;
                        }
                    };
                    match directory_identity(&parent) {
                        Ok(identity) if parent_identities[child].as_ref() == Some(&identity) => {
                            current = parent;
                        }
                        Ok(_) => {
                            errors.push(format!(
                                "preserved a branch whose parent changed during rollback: {}",
                                tree.nodes[child].relative.display()
                            ));
                            break;
                        }
                        Err(error) => {
                            errors.push(format!(
                                "could not identify the parent of {}: {error}",
                                tree.nodes[child].relative.display()
                            ));
                            break;
                        }
                    }
                }
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(IncompleteDirectoryRollback(errors))
    }
}

fn restore_or_open_owned_directory(
    parent: &Dir,
    node: &OwnedDirectoryNode,
    on_operation: &mut impl FnMut(RestoreDirectoryOperation),
    errors: &mut Vec<String>,
) -> Option<Dir> {
    if node.removed_security.is_some() {
        on_operation(RestoreDirectoryOperation::Open);
    }
    match open_owned_directory_component(parent, &node.name) {
        Ok(directory) => {
            if node.removed_security.is_some() {
                errors.push(format!(
                    "preserved concurrently recreated directory {}",
                    node.relative.display()
                ));
                None
            } else {
                Some(directory)
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let Some(security) = node.removed_security.as_ref() else {
                errors.push(format!(
                    "could not open unpruned ancestor {}",
                    node.relative.display()
                ));
                return None;
            };
            on_operation(RestoreDirectoryOperation::Create);
            let (private_name, child) =
                match crate::directory_transaction::create_private_directory_in_project(
                    parent, "restore",
                ) {
                    Ok(created) => created,
                    Err(error) => {
                        errors.push(format!(
                            "could not stage {}: {error}",
                            node.relative.display()
                        ));
                        return None;
                    }
                };
            if let Err(error) = restore_directory_security(&child, security) {
                errors.push(format!(
                    "could not restore security for {}: {error}",
                    node.relative.display()
                ));
                discard_private_restore_directory(child, &node.relative, errors);
                return None;
            }
            on_operation(RestoreDirectoryOperation::BeforePublish);
            if let Err(error) = crate::directory_transaction::publish_directory_noreplace(
                parent,
                &child,
                &private_name,
                parent,
                &node.name,
            ) {
                errors.push(format!(
                    "preserved concurrently recreated directory {}: {error}",
                    node.relative.display()
                ));
                discard_private_restore_directory(child, &node.relative, errors);
                None
            } else {
                Some(child)
            }
        }
        Err(error) => {
            errors.push(format!(
                "could not open {}: {error}",
                node.relative.display()
            ));
            None
        }
    }
}

fn discard_private_restore_directory(
    directory: Dir,
    display_path: &Path,
    errors: &mut Vec<String>,
) {
    if let Err(error) = crate::directory_transaction::discard_private_directory(directory) {
        errors.push(format!(
            "could not discard private rollback directory for {}: {error}",
            display_path.display()
        ));
    }
}

#[cfg(unix)]
fn snapshot_directory_security(directory: &Dir) -> Result<DirectorySecurity, LpmError> {
    use cap_std::fs::PermissionsExt as _;

    Ok(DirectorySecurity {
        mode: directory.dir_metadata()?.permissions().mode() & 0o7777,
        acl: snapshot_unix_directory_acl(directory)?,
    })
}

#[cfg(unix)]
fn restore_directory_security(
    directory: &Dir,
    security: &DirectorySecurity,
) -> Result<(), LpmError> {
    use cap_std::fs::PermissionsExt as _;

    directory
        .set_permissions(".", cap_std::fs::Permissions::from_mode(security.mode))
        .map_err(LpmError::Io)?;
    restore_unix_directory_acl(directory, &security.acl).map_err(LpmError::Io)
}

#[cfg(target_os = "linux")]
fn snapshot_unix_directory_acl(directory: &Dir) -> std::io::Result<UnixDirectoryAcl> {
    use std::os::fd::AsRawFd as _;

    let directory = open_linux_xattr_directory(directory)?;
    Ok(UnixDirectoryAcl {
        access: read_linux_xattr(directory.as_raw_fd(), c"system.posix_acl_access")?,
        default: read_linux_xattr(directory.as_raw_fd(), c"system.posix_acl_default")?,
    })
}

#[cfg(target_os = "linux")]
fn restore_unix_directory_acl(directory: &Dir, acl: &UnixDirectoryAcl) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;

    let directory = open_linux_xattr_directory(directory)?;
    write_linux_xattr(
        directory.as_raw_fd(),
        c"system.posix_acl_access",
        acl.access.as_deref(),
    )?;
    write_linux_xattr(
        directory.as_raw_fd(),
        c"system.posix_acl_default",
        acl.default.as_deref(),
    )
}

#[cfg(target_os = "linux")]
fn open_linux_xattr_directory(directory: &Dir) -> std::io::Result<std::os::fd::OwnedFd> {
    rustix::fs::openat(
        directory,
        c".",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(Into::into)
}

#[cfg(target_os = "linux")]
fn read_linux_xattr(
    fd: std::os::fd::RawFd,
    name: &std::ffi::CStr,
) -> std::io::Result<Option<Vec<u8>>> {
    // SAFETY: `name` is NUL-terminated and the null buffer requests the exact value length.
    let length = unsafe { libc::fgetxattr(fd, name.as_ptr(), std::ptr::null_mut(), 0) };
    if length < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENODATA) {
            return Ok(None);
        }
        return Err(error);
    }
    let mut value = vec![0; length as usize];
    // SAFETY: `value` owns a writable allocation of the length returned by `fgetxattr`.
    let read =
        unsafe { libc::fgetxattr(fd, name.as_ptr(), value.as_mut_ptr().cast(), value.len()) };
    if read < 0 {
        return Err(std::io::Error::last_os_error());
    }
    value.truncate(read as usize);
    Ok(Some(value))
}

#[cfg(target_os = "linux")]
fn write_linux_xattr(
    fd: std::os::fd::RawFd,
    name: &std::ffi::CStr,
    value: Option<&[u8]>,
) -> std::io::Result<()> {
    let status = if let Some(value) = value {
        // SAFETY: `name` and `value` remain valid for the duration of the syscall.
        unsafe { libc::fsetxattr(fd, name.as_ptr(), value.as_ptr().cast(), value.len(), 0) }
    } else {
        // SAFETY: `name` is a valid NUL-terminated extended-attribute name.
        unsafe { libc::fremovexattr(fd, name.as_ptr()) }
    };
    if status == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if value.is_none() && error.raw_os_error() == Some(libc::ENODATA) {
        Ok(())
    } else {
        Err(error)
    }
}

#[cfg(target_os = "macos")]
fn snapshot_unix_directory_acl(directory: &Dir) -> std::io::Result<UnixDirectoryAcl> {
    use std::os::fd::AsRawFd as _;

    macos_directory_acl::snapshot(directory.as_raw_fd()).map(UnixDirectoryAcl)
}

#[cfg(target_os = "macos")]
fn restore_unix_directory_acl(directory: &Dir, acl: &UnixDirectoryAcl) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;

    macos_directory_acl::restore(directory.as_raw_fd(), acl.0.as_deref())
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn snapshot_unix_directory_acl(_directory: &Dir) -> std::io::Result<UnixDirectoryAcl> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "full directory ACL snapshots are unavailable on this platform",
    ))
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn restore_unix_directory_acl(_directory: &Dir, _acl: &UnixDirectoryAcl) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "full directory ACL restoration is unavailable on this platform",
    ))
}

#[cfg(target_os = "macos")]
mod macos_directory_acl {
    use std::ffi::c_void;

    const ACL_TYPE_EXTENDED: libc::c_int = 0x0000_0100;

    struct Acl(*mut c_void);

    impl Drop for Acl {
        fn drop(&mut self) {
            // SAFETY: every `Acl` is constructed from an ACL API that transfers ownership.
            unsafe {
                let _ = acl_free(self.0);
            }
        }
    }

    pub(super) fn snapshot(fd: libc::c_int) -> std::io::Result<Option<Vec<u8>>> {
        // SAFETY: `fd` references an open directory for the duration of this call.
        let acl = Acl(unsafe { acl_get_fd_np(fd, ACL_TYPE_EXTENDED) });
        if acl.0.is_null() {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err(error);
        }
        let mut entry = std::ptr::null_mut();
        // SAFETY: `acl.0` is a valid ACL object and `entry` points to writable storage.
        if unsafe { acl_get_entry(acl.0, 0, &mut entry) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINVAL) {
                return Ok(None);
            }
            return Err(error);
        }
        // SAFETY: `acl.0` remains owned and valid until this function returns.
        let size = unsafe { acl_size(acl.0) };
        if size < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut bytes = vec![0; size as usize];
        // SAFETY: the destination allocation has exactly the size reported by `acl_size`.
        let copied = unsafe { acl_copy_ext(bytes.as_mut_ptr().cast(), acl.0, size) };
        if copied < 0 {
            return Err(std::io::Error::last_os_error());
        }
        bytes.truncate(copied as usize);
        Ok(Some(bytes))
    }

    pub(super) fn restore(fd: libc::c_int, bytes: Option<&[u8]>) -> std::io::Result<()> {
        let Some(bytes) = bytes else {
            // SAFETY: `fd` references the recreated directory for the duration of this call.
            let status = unsafe { acl_delete_fd_np(fd, ACL_TYPE_EXTENDED) };
            if status == 0 {
                return Ok(());
            }
            let error = std::io::Error::last_os_error();
            return if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOTSUP)) {
                Ok(())
            } else {
                Err(error)
            };
        };
        // SAFETY: `bytes` contains the complete external representation returned by `acl_copy_ext`.
        let acl = Acl(unsafe { acl_copy_int(bytes.as_ptr().cast()) });
        if acl.0.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` and `acl.0` remain valid for the duration of the call.
        let status = unsafe { acl_set_fd_np(fd, acl.0, ACL_TYPE_EXTENDED) };
        if status == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    unsafe extern "C" {
        fn acl_free(object: *mut c_void) -> libc::c_int;
        fn acl_delete_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> libc::c_int;
        fn acl_get_entry(
            acl: *mut c_void,
            entry_id: libc::c_int,
            entry: *mut *mut c_void,
        ) -> libc::c_int;
        fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> *mut c_void;
        fn acl_set_fd_np(fd: libc::c_int, acl: *mut c_void, acl_type: libc::c_int) -> libc::c_int;
        fn acl_size(acl: *mut c_void) -> libc::ssize_t;
        fn acl_copy_ext(
            buffer: *mut c_void,
            acl: *mut c_void,
            size: libc::ssize_t,
        ) -> libc::ssize_t;
        fn acl_copy_int(buffer: *const c_void) -> *mut c_void;
    }
}

#[cfg(windows)]
fn snapshot_directory_security(directory: &Dir) -> Result<DirectorySecurity, LpmError> {
    Ok(DirectorySecurity {
        dacl: windows_directory_security::snapshot(directory)?,
    })
}

#[cfg(windows)]
fn restore_directory_security(
    directory: &Dir,
    security: &DirectorySecurity,
) -> Result<(), LpmError> {
    windows_directory_security::restore(directory, &security.dacl).map_err(LpmError::Io)
}

#[cfg(not(any(unix, windows)))]
fn snapshot_directory_security(_directory: &Dir) -> Result<DirectorySecurity, LpmError> {
    Ok(DirectorySecurity)
}

#[cfg(not(any(unix, windows)))]
fn restore_directory_security(
    _directory: &Dir,
    _security: &DirectorySecurity,
) -> Result<(), LpmError> {
    Ok(())
}

#[cfg(windows)]
pub(crate) mod windows_directory_security {
    use std::os::windows::io::AsRawHandle as _;
    use std::ptr::null_mut;

    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _, OsMetadataExt as _};
    use cap_std::fs::{Dir, OpenOptions, OpenOptionsExt as _};
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW,
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_FILE_OBJECT, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED,
        UNPROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, WRITE_DAC,
    };

    pub(super) struct DirectoryDacl {
        sddl: String,
        protected: bool,
    }

    struct LocalSecurityDescriptor(PSECURITY_DESCRIPTOR);

    impl Drop for LocalSecurityDescriptor {
        fn drop(&mut self) {
            // SAFETY: the Win32 security APIs allocated this descriptor with `LocalAlloc`.
            unsafe {
                let _ = LocalFree(self.0.cast());
            }
        }
    }

    pub(super) fn snapshot(directory: &Dir) -> std::io::Result<DirectoryDacl> {
        let handle = open_security_handle(directory, READ_CONTROL)?;
        let mut descriptor = null_mut();
        // SAFETY: the handle remains open and the initialized output receives a LocalFree-owned
        // descriptor on success.
        let status = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle().cast(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
        let descriptor = LocalSecurityDescriptor(descriptor);
        let mut control = 0;
        let mut revision = 0;
        // SAFETY: `descriptor` owns a valid security descriptor and both outputs are initialized.
        if unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut text = null_mut();
        let mut text_len = 0;
        // SAFETY: the descriptor remains valid and the output allocation is released below.
        if unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor.0,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                &mut text_len,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: successful conversion returned `text_len` initialized UTF-16 code units.
        let sddl = String::from_utf16_lossy(unsafe {
            std::slice::from_raw_parts(text, text_len as usize)
        })
        .trim_end_matches('\0')
        .to_owned();
        // SAFETY: the conversion API allocated `text`; it is released exactly once here.
        unsafe {
            let _ = LocalFree(text.cast());
        }
        Ok(DirectoryDacl {
            sddl,
            protected: control & SE_DACL_PROTECTED != 0,
        })
    }

    pub(super) fn restore(directory: &Dir, dacl: &DirectoryDacl) -> std::io::Result<()> {
        let handle = open_security_handle(directory, READ_CONTROL | WRITE_DAC)?;
        apply_sddl(handle.as_raw_handle().cast(), &dacl.sddl, dacl.protected)
    }

    fn open_security_handle(
        directory: &Dir,
        access_mode: u32,
    ) -> std::io::Result<cap_std::fs::File> {
        let mut options = OpenOptions::new();
        options
            .access_mode(access_mode)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .follow(FollowSymlinks::No);
        let file = directory.open_with(".", &options)?;
        let metadata = file.metadata()?;
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(std::io::Error::other(
                "owned-directory rollback handle is linked or not a directory",
            ));
        }
        Ok(file)
    }

    fn apply_sddl(handle: HANDLE, sddl: &str, protected: bool) -> std::io::Result<()> {
        let encoded = sddl
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let mut descriptor = null_mut();
        // SAFETY: `encoded` is NUL-terminated and the output becomes LocalFree-owned on success.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                encoded.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let descriptor = LocalSecurityDescriptor(descriptor);
        let security_information = DACL_SECURITY_INFORMATION
            | if protected {
                PROTECTED_DACL_SECURITY_INFORMATION
            } else {
                UNPROTECTED_DACL_SECURITY_INFORMATION
            };
        let mut present = 0;
        let mut defaulted = 0;
        let mut acl = null_mut();
        // SAFETY: the descriptor is valid and owns the DACL for the complete operation.
        if unsafe {
            GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut acl, &mut defaulted)
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        if present == 0 {
            return Err(std::io::Error::other("the saved directory DACL is absent"));
        }
        // SetSecurityInfo applies the inheritance/protection flags that the
        // native setter does not. Production calls this on an empty, private
        // rollback directory before publication, so no existing tree is walked.
        // SAFETY: the handle has WRITE_DAC and the borrowed DACL remains valid.
        let status = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                security_information,
                null_mut(),
                null_mut(),
                acl,
                null_mut(),
            )
        };
        if status == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(std::io::Error::from_raw_os_error(status as i32))
        }
    }

    #[cfg(test)]
    pub(super) fn apply_test_dacl(directory: &Dir) -> std::io::Result<()> {
        let handle = open_security_handle(directory, READ_CONTROL | WRITE_DAC)?;
        apply_sddl(
            handle.as_raw_handle().cast(),
            "D:(A;OICI;GR;;;WD)(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)",
            false,
        )
    }

    #[cfg(test)]
    pub(crate) fn test_sddl(directory: &Dir) -> std::io::Result<String> {
        snapshot(directory).map(|snapshot| snapshot.sddl)
    }

    #[test]
    fn directory_rollback_preserves_protected_and_unprotected_dacls() {
        for protected in [false, true] {
            let temporary = tempfile::tempdir().unwrap();
            let parent =
                Dir::open_ambient_dir(temporary.path(), cap_std::ambient_authority()).unwrap();
            parent.create_dir("original").unwrap();
            let original = parent.open_dir("original").unwrap();
            let handle = open_security_handle(&original, READ_CONTROL | WRITE_DAC).unwrap();
            apply_sddl(
                handle.as_raw_handle(),
                "D:(A;OICI;GR;;;WD)(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)",
                protected,
            )
            .unwrap();
            let expected = snapshot(&original).unwrap();
            assert_eq!(expected.protected, protected);
            assert!(!expected.sddl.contains('\0'));
            let (private_name, restored) =
                crate::directory_transaction::create_private_directory_in_project(
                    &parent,
                    "restore-test",
                )
                .unwrap();
            restore(&restored, &expected).unwrap();
            crate::directory_transaction::publish_directory_noreplace(
                &parent,
                &restored,
                &private_name,
                &parent,
                std::ffi::OsStr::new("restored"),
            )
            .unwrap();
            let actual = snapshot(&restored).unwrap();
            assert_eq!(actual.protected, protected);
            assert_eq!(actual.sddl, expected.sddl);
        }
    }
}

#[cfg(unix)]
fn open_removal_root_directory(path: &Path) -> Result<Dir, LpmError> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    options
        .open(path)
        .map(Dir::from_std_file)
        .map_err(LpmError::Io)
}

#[cfg(windows)]
fn open_removal_root_directory(path: &Path) -> Result<Dir, LpmError> {
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(LpmError::Io)?;
    let metadata = file.metadata().map_err(LpmError::Io)?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(LpmError::SourcePackage(format!(
            "source removal project root is linked or not a directory: {}",
            path.display()
        )));
    }
    Ok(Dir::from_std_file(file))
}

#[cfg(not(any(unix, windows)))]
fn open_removal_root_directory(path: &Path) -> Result<Dir, LpmError> {
    Dir::open_ambient_dir(path, cap_std::ambient_authority()).map_err(LpmError::Io)
}

#[cfg(not(windows))]
fn cap_metadata_is_link_or_reparse(metadata: &cap_std::fs::Metadata) -> bool {
    metadata.is_symlink()
}

#[cfg(windows)]
fn cap_metadata_is_link_or_reparse(metadata: &cap_std::fs::Metadata) -> bool {
    use cap_std::fs::MetadataExt as _;

    metadata.file_attributes() & 0x400 != 0
}

struct DependencyUpdatePlan {
    original: Vec<u8>,
    body: Vec<u8>,
    removed: Vec<String>,
}

/// Whether the manifest this removal leaves behind still depends on the
/// `@lpm.dev` package `short`, so its install keeps the package's skills.
fn still_a_dependency(
    project_dir: &Path,
    dependency_plan: Option<&DependencyUpdatePlan>,
    short: &str,
) -> Result<bool, LpmError> {
    let manifest = match dependency_plan {
        Some(plan) => Cow::Borrowed(plan.body.as_slice()),
        None => match lpm_common::read_file_capped(
            &project_dir.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) {
            Ok(bytes) => Cow::Owned(bytes),
            Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(false),
            Err(error) => {
                return Err(LpmError::PackageJson(format!(
                    "failed to read package.json: {error}"
                )));
            }
        },
    };
    let manifest: serde_json::Value =
        serde_json::from_slice(lpm_common::strip_utf8_bom_bytes(&manifest)).map_err(|error| {
            LpmError::PackageJson(format!("failed to parse package.json: {error}"))
        })?;
    Ok(crate::commands::skills::package::direct_lpm_dependencies(&manifest)?.contains(short))
}

fn plan_dependency_update(
    project_dir: &Path,
    state: &mut AddedSourcesState,
    record: &AddedSourceRecord,
) -> Result<Option<DependencyUpdatePlan>, LpmError> {
    let target_names: HashSet<&str> = record.dependencies.keys().map(String::as_str).collect();
    let mut owners: HashMap<&str, Vec<(&str, &crate::added_sources_state::AddedSourceDependency)>> =
        HashMap::with_capacity(target_names.len());
    for (package, candidate_record) in &state.packages {
        for (name, dependency) in &candidate_record.dependencies {
            if target_names.contains(name.as_str()) {
                owners
                    .entry(name.as_str())
                    .or_default()
                    .push((package.as_str(), dependency));
            }
        }
    }

    let mut exclusive = Vec::new();
    let mut replacements = Vec::new();
    for (name, dependency) in &record.dependencies {
        if !dependency.inserted {
            continue;
        }
        let candidates = owners.get(name.as_str());
        if let Some((replacement, _)) = candidates.and_then(|candidates| {
            candidates.iter().find(|(_, candidate)| {
                candidate.spec == dependency.spec && candidate.section == dependency.section
            })
        }) {
            replacements.push((
                (*replacement).to_string(),
                name.clone(),
                dependency.created_section,
            ));
        } else if candidates.is_none() {
            exclusive.push((name, dependency));
        }
    }
    drop(owners);
    for (replacement, name, created_section) in replacements {
        let dep = state
            .packages
            .get_mut(&replacement)
            .and_then(|record| record.dependencies.get_mut(&name))
            .expect("replacement dependency was indexed above");
        dep.inserted = true;
        if created_section {
            dep.created_section = true;
        }
    }
    if exclusive.is_empty() {
        return Ok(None);
    }

    let manifest_path = project_dir.join("package.json");
    let metadata = match std::fs::symlink_metadata(&manifest_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => return Err(LpmError::Io(error)),
    };
    if lpm_common::is_symlink_or_junction(&metadata) || !metadata.is_file() {
        return Err(LpmError::PackageJson(format!(
            "refusing package manifest that is not a regular file: {}",
            manifest_path.display()
        )));
    }
    let original =
        lpm_common::read_file_capped(&manifest_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .map_err(|error| {
                LpmError::PackageJson(format!("failed to read package.json: {error}"))
            })?;
    let mut manifest: serde_json::Value =
        serde_json::from_slice(lpm_common::strip_utf8_bom_bytes(&original)).map_err(|error| {
            LpmError::PackageJson(format!("failed to parse package.json: {error}"))
        })?;
    let object = manifest.as_object_mut().ok_or_else(|| {
        LpmError::PackageJson("package.json root must be a JSON object".to_string())
    })?;
    let mut removed = Vec::new();
    let mut created_sections_touched: HashSet<String> = HashSet::new();
    for (name, dependency) in exclusive {
        let Some(section) = object
            .get_mut(&dependency.section)
            .and_then(serde_json::Value::as_object_mut)
        else {
            continue;
        };
        if section.get(name).and_then(serde_json::Value::as_str) == Some(dependency.spec.as_str()) {
            section.shift_remove(name);
            if dependency.created_section {
                created_sections_touched.insert(dependency.section.clone());
            }
            removed.push(name.clone());
        }
    }
    if removed.is_empty() {
        return Ok(None);
    }
    for section_name in created_sections_touched {
        if object
            .get(&section_name)
            .and_then(serde_json::Value::as_object)
            .is_some_and(serde_json::Map::is_empty)
        {
            object.shift_remove(&section_name);
        } else {
            // Section still has entries — transfer `created_section` ownership
            // to a surviving tracked dependency in the same section so removing
            // the final tracked source package also cleans up the empty section.
            'transfer: for record in state.packages.values_mut() {
                for dep in record.dependencies.values_mut() {
                    if dep.inserted && dep.section == section_name {
                        dep.created_section = true;
                        break 'transfer;
                    }
                }
            }
        }
    }
    let mut body = serde_json::to_vec_pretty(&manifest).map_err(|error| {
        LpmError::PackageJson(format!("failed to serialize package.json: {error}"))
    })?;
    body.push(b'\n');
    Ok(Some(DependencyUpdatePlan {
        original,
        body,
        removed,
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RemoveResult<'a> {
    success: bool,
    package: &'a str,
    removed: &'a [String],
    #[serde(skip_serializing_if = "string_slice_is_empty")]
    preserved: &'a [String],
    #[serde(skip_serializing_if = "string_slice_is_empty")]
    originals_elsewhere: &'a [String],
    #[serde(skip_serializing_if = "string_slice_is_empty")]
    dependencies_removed: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    kept_skills: Option<&'a str>,
}

fn string_slice_is_empty(values: &&[String]) -> bool {
    values.is_empty()
}

struct LockedRemoveResult {
    found: bool,
    removed: Vec<String>,
    preserved: Vec<String>,
    originals_elsewhere: Vec<String>,
    dependencies_removed: Vec<String>,
    cleaned_directories: usize,
    /// The skill directory left in place because the package is still a
    /// dependency.
    kept_skills: Option<String>,
    /// Whether the removed source recorded LPM.dev skills, so the links
    /// agents see need reconciling, whether or not their set was still in
    /// `.lpm/skills`.
    removed_package_skills: bool,
    /// Package keys whose `requiredBy` lock was released during this removal.
    released_keys: Vec<String>,
}

impl LockedRemoveResult {
    fn empty() -> Self {
        Self {
            found: false,
            removed: Vec::new(),
            preserved: Vec::new(),
            originals_elsewhere: Vec::new(),
            dependencies_removed: Vec::new(),
            cleaned_directories: 0,
            kept_skills: None,
            removed_package_skills: false,
            released_keys: Vec::new(),
        }
    }
}

fn ensure_no_selector_conflict(lookup: &ManifestLookupSpec, package: &str) -> Result<(), LpmError> {
    match lookup.selector_conflict {
        RemoveUrlConflict::MultipleQuerySelectors => Err(LpmError::SourcePackage(format!(
            "conflicting 'name=' / 'item=' query selectors in '{}'; specify a single item with #<name>",
            lpm_common::sanitize_terminal_inline(&display_remove_package(package))
        ))),
        RemoveUrlConflict::FragmentVsQuerySelector => Err(LpmError::SourcePackage(format!(
            "conflicting '#fragment' and 'name=' / 'item=' query selector in '{}'; specify a single item with #<name>",
            lpm_common::sanitize_terminal_inline(&display_remove_package(package))
        ))),
        RemoveUrlConflict::None => Ok(()),
    }
}

enum MemberLookupMatch {
    Exact(String),
    Candidates(Vec<String>),
    None,
}

fn is_shadcn_record(record: &AddedSourceRecord) -> bool {
    record
        .source
        .as_ref()
        .is_some_and(|origin| origin.kind == "shadcn")
}

/// Inspects `state` for `lookup` without prematurely erroring on
/// `ListCandidatesOnly` or partial ambiguity, so multi-member operations can
/// aggregate exact matches and candidates across the project and all routed
/// sibling members before deciding.
fn inspect_lookup_package_key(
    state: &crate::added_sources_state::AddedSourcesState,
    lookup: &ManifestLookupSpec,
    require_shadcn_only: bool,
) -> MemberLookupMatch {
    let require_shadcn = require_shadcn_only || lookup.require_shadcn_origin;
    let matches_origin = |record: &AddedSourceRecord| !require_shadcn || is_shadcn_record(record);
    if let Some(key) = lookup
        .keys
        .iter()
        .find(|key| state.package(key).is_some_and(matches_origin))
    {
        return MemberLookupMatch::Exact(key.clone());
    }
    if let Some((base, expected_name)) = &lookup.fragment_bare_fallback
        && state.package(base).is_some_and(|record| {
            matches_origin(record)
                && record
                    .source
                    .as_ref()
                    .and_then(|src| src.item_name.as_deref())
                    == Some(expected_name.as_str())
        })
    {
        return MemberLookupMatch::Exact(base.clone());
    }
    if let Some(prefix) = &lookup.fragment_prefix {
        let mut candidates: Vec<String> = state
            .packages
            .iter()
            .filter(|(k, record)| k.starts_with(prefix) && matches_origin(record))
            .map(|(k, _)| k.clone())
            .collect();
        if lookup.fragment_mode == FragmentLookupMode::UniqueAcrossBaseAndFragments
            && let Some(base) = &lookup.fallback_base_key
            && state.package(base).is_some_and(matches_origin)
        {
            candidates.push(base.clone());
        }
        candidates.sort();
        candidates.dedup();
        if !candidates.is_empty() {
            return MemberLookupMatch::Candidates(candidates);
        }
    }
    MemberLookupMatch::None
}

struct RoutedSiblingTarget {
    member_root: PathBuf,
    slot_dirs: Vec<PathBuf>,
    routes_css: bool,
    css_rel: Option<PathBuf>,
}

fn build_member_shadcn_routing_checked(
    member_dir: &Path,
    canonical_ws: &Path,
) -> Result<Option<crate::commands::add::shadcn::workspace::WorkspaceRoutingTable>, LpmError> {
    let (components_json, warning) =
        crate::commands::add::slots::load_components_json_for_paths(member_dir);
    if let Some(err_msg) = warning {
        return Err(LpmError::SourcePackage(format!(
            "failed to read components.json in '{}': {err_msg}",
            member_dir.display()
        )));
    }
    let Some(components_json) = components_json else {
        return Ok(None);
    };
    let canonical_member = member_dir.canonicalize().map_err(LpmError::Io)?;
    let tsconfig =
        crate::commands::add::slots::load_tsconfig_paths(&canonical_member, Some(canonical_ws));
    let routing = crate::commands::add::shadcn::workspace::WorkspaceRoutingTable::build(
        &canonical_member,
        Some(canonical_ws),
        Some(&components_json),
        tsconfig.as_ref(),
    )?;
    Ok(Some(routing))
}

/// Conservatively checks whether `member_dir` routes any shadcn slot or CSS
/// into `target_member`. Fails closed (`true`) when `member_dir` has an
/// unreadable, malformed, or broken `components.json` so shared sibling items
/// are never deleted while another member's routing cannot be ruled out.
fn member_routes_to_target_conservative(
    member_dir: &Path,
    canonical_ws: &Path,
    target_member: &Path,
) -> bool {
    match build_member_shadcn_routing_checked(member_dir, canonical_ws) {
        Ok(Some(routing)) => {
            if !routing.slot_errors.is_empty() || routing.css_error.is_some() {
                return true;
            }
            let routes_slot = routing
                .slot_targets
                .values()
                .any(|t| t.member_root == target_member);
            let routes_css = routing
                .css_target
                .as_ref()
                .is_some_and(|c| c.member_root == target_member);
            routes_slot || routes_css
        }
        Ok(None) => false,
        Err(_) => true,
    }
}

/// Returns `true` when `member_a` and `member_b` can share shadcn dependency
/// edges: `member_a` routes to `member_b`, `member_b` routes to `member_a`, or
/// a third workspace member routes to both `member_a` and `member_b`.
fn members_are_shadcn_coupled(
    member_a: &Path,
    member_b: &Path,
    canonical_ws: &Path,
    all_members: &[PathBuf],
) -> bool {
    if member_routes_to_target_conservative(member_a, canonical_ws, member_b)
        || member_routes_to_target_conservative(member_b, canonical_ws, member_a)
    {
        return true;
    }
    for third in all_members {
        if third == member_a || third == member_b {
            continue;
        }
        if member_routes_to_target_conservative(third, canonical_ws, member_a)
            && member_routes_to_target_conservative(third, canonical_ws, member_b)
        {
            return true;
        }
    }
    false
}

/// Returns `(canonical_workspace_root, routed_sibling_targets)` containing ONLY
/// the sibling workspace members that `project_dir`'s `components.json`
/// (`WorkspaceRoutingTable`) actually routes shadcn aliases or CSS into, along
/// with the exact routed slot directories and CSS target for each sibling.
fn routed_shadcn_sibling_members(
    project_dir: &Path,
) -> Result<(Option<PathBuf>, Vec<RoutedSiblingTarget>), LpmError> {
    let Some(ws_root) = lpm_workspace::find_workspace_root(project_dir)
        .map_err(|e| LpmError::Workspace(format!("workspace discovery failed: {e}")))?
    else {
        return Ok((None, Vec::new()));
    };
    let canonical_project = project_dir.canonicalize().map_err(LpmError::Io)?;
    let canonical_ws = ws_root.canonicalize().map_err(LpmError::Io)?;

    let Some(routing) = build_member_shadcn_routing_checked(&canonical_project, &canonical_ws)?
    else {
        return Ok((Some(canonical_ws), Vec::new()));
    };

    let mut siblings: std::collections::BTreeMap<PathBuf, RoutedSiblingTarget> =
        std::collections::BTreeMap::new();
    for target in routing.slot_targets.values() {
        if target.member_root != canonical_project {
            let entry = siblings
                .entry(target.member_root.clone())
                .or_insert_with(|| RoutedSiblingTarget {
                    member_root: target.member_root.clone(),
                    slot_dirs: Vec::new(),
                    routes_css: false,
                    css_rel: None,
                });
            if !entry.slot_dirs.contains(&target.abs_dir) {
                entry.slot_dirs.push(target.abs_dir.clone());
            }
        }
    }
    if let Some(css) = &routing.css_target
        && css.member_root != canonical_project
    {
        let entry =
            siblings
                .entry(css.member_root.clone())
                .or_insert_with(|| RoutedSiblingTarget {
                    member_root: css.member_root.clone(),
                    slot_dirs: Vec::new(),
                    routes_css: false,
                    css_rel: None,
                });
        entry.routes_css = true;
        entry.css_rel = Some(css.rel_in_member.clone());
    }
    Ok((Some(canonical_ws), siblings.into_values().collect()))
}

enum SiblingRemovalDecision {
    Allow,
    Refused(String),
}

fn format_member_label(canonical_ws: &Path, member_root: &Path) -> String {
    member_root
        .strip_prefix(canonical_ws)
        .unwrap_or(member_root)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Checks whether the sibling's record can safely be removed on behalf of
/// `project_dir`:
/// 1. Every tracked file in `sib_record` falls inside a slot directory that
///    `project_dir` routes to `sibling`.
/// 2. Any tracked CSS injection targets the stylesheet routed from `project_dir`
///    (and dep-only sibling records without routed CSS are never deleted).
/// 3. No OTHER workspace member (besides `project_dir` and `sibling`) tracks
///    the same shadcn key while routing (or failing closed on malformed config)
///    to `sibling`.
fn can_remove_routed_sibling_record(
    canonical_ws: &Path,
    canonical_project_dir: &Path,
    sibling: &RoutedSiblingTarget,
    sib_record: &AddedSourceRecord,
    matched_key: &str,
) -> Result<SiblingRemovalDecision, LpmError> {
    let sibling_label = format_member_label(canonical_ws, &sibling.member_root);
    if !sib_record.files.is_empty() {
        for rel_file in sib_record.files.keys() {
            let abs_file = sibling.member_root.join(rel_file);
            if !sibling
                .slot_dirs
                .iter()
                .any(|slot_dir| abs_file.starts_with(slot_dir))
            {
                let rel_display = rel_file.to_string_lossy().replace('\\', "/");
                return Ok(SiblingRemovalDecision::Refused(format!(
                    "'{sibling_label}/{rel_display}' is outside slots routed from this project; run `lpm remove` inside '{sibling_label}' instead"
                )));
            }
        }
    }
    if let Some(css) = &sib_record.css_injection
        && (!sibling.routes_css || sibling.css_rel.as_deref() != Some(css.file.as_path()))
    {
        let css_display = css.file.to_string_lossy().replace('\\', "/");
        return Ok(SiblingRemovalDecision::Refused(format!(
            "CSS injection in '{sibling_label}/{css_display}' is not routed from this project; run `lpm remove` inside '{sibling_label}' instead"
        )));
    }
    if sib_record.files.is_empty() && sib_record.css_injection.is_none() {
        return Ok(SiblingRemovalDecision::Refused(format!(
            "record in '{sibling_label}' has no files or CSS routed from this project; run `lpm remove` inside '{sibling_label}' instead"
        )));
    }

    if let Some(ws) = lpm_workspace::discover_workspace(canonical_ws)
        .map_err(|e| LpmError::Workspace(format!("workspace discovery failed: {e}")))?
    {
        for other_member in ws.members {
            let other_canonical = other_member.path.canonicalize().map_err(LpmError::Io)?;
            if other_canonical == canonical_project_dir || other_canonical == sibling.member_root {
                continue;
            }
            let (other_state, other_snap) =
                crate::added_sources_state::load_state_with_snapshot(&other_canonical)?;
            if !other_snap.exists() {
                continue;
            }
            if other_state
                .package(matched_key)
                .is_some_and(is_shadcn_record)
                && member_routes_to_target_conservative(
                    &other_canonical,
                    canonical_ws,
                    &sibling.member_root,
                )
            {
                let other_label = format_member_label(canonical_ws, &other_canonical);
                return Ok(SiblingRemovalDecision::Refused(format!(
                    "shared record in '{sibling_label}' is still used by '{other_label}'"
                )));
            }
        }
    }
    Ok(SiblingRemovalDecision::Allow)
}

/// Checks whether any entry in `required_by` is still actively tracked in
/// `current_state` OR in any shadcn-coupled workspace member (bidirectional
/// routing or coupled via a third app routing to both, excluding `(member, key)`
/// pairs being removed in the same operation). Fails closed on workspace
/// discovery or malformed routing config errors.
fn find_active_required_by_dependents(
    member_dir: &Path,
    current_state: &crate::added_sources_state::AddedSourcesState,
    root_package_key: &str,
    removing_member_keys: &HashSet<(PathBuf, String)>,
) -> Result<Vec<String>, LpmError> {
    let Some(root_record) = current_state.package(root_package_key) else {
        return Ok(Vec::new());
    };
    if root_record.required_by.is_empty() {
        return Ok(Vec::new());
    }

    let canonical_member = member_dir.canonicalize().map_err(LpmError::Io)?;
    let mut active: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for dep in &root_record.required_by {
        if current_state.package(dep).is_some()
            && !removing_member_keys.contains(&(canonical_member.clone(), dep.clone()))
        {
            active.insert(dep.clone());
        }
    }

    // Also inspect sibling workspace members coupled via shadcn routing
    // (either direction or via a shared app routing to both).
    if let Some(ws_root) = lpm_workspace::find_workspace_root(member_dir)
        .map_err(|e| LpmError::Workspace(format!("workspace discovery failed: {e}")))?
    {
        let canonical_ws = ws_root.canonicalize().map_err(LpmError::Io)?;
        if let Some(ws) = lpm_workspace::discover_workspace(&canonical_ws)
            .map_err(|e| LpmError::Workspace(format!("workspace discovery failed: {e}")))?
        {
            let all_members: Vec<PathBuf> = ws
                .members
                .iter()
                .map(|m| m.path.canonicalize().map_err(LpmError::Io))
                .collect::<Result<_, _>>()?;
            for other_canonical in &all_members {
                if other_canonical == &canonical_member {
                    continue;
                }
                let (other_state, other_snap) =
                    crate::added_sources_state::load_state_with_snapshot(other_canonical)?;
                if !other_snap.exists() {
                    continue;
                }
                let matching_deps: Vec<&String> = root_record
                    .required_by
                    .iter()
                    .filter(|dep| {
                        other_state.package(dep).is_some_and(is_shadcn_record)
                            && !removing_member_keys
                                .contains(&(other_canonical.clone(), (*dep).clone()))
                    })
                    .collect();
                if !matching_deps.is_empty()
                    && members_are_shadcn_coupled(
                        other_canonical,
                        &canonical_member,
                        &canonical_ws,
                        &all_members,
                    )
                {
                    for dep in matching_deps {
                        active.insert(dep.clone());
                    }
                }
            }
        }
    }

    Ok(active.into_iter().collect())
}

/// Removes stale `requiredBy` back-references to `released_keys` from routed
/// sibling members once neither the sibling itself nor any coupled workspace
/// member still tracks the released parent key.
fn cleanup_stale_sibling_required_by(
    canonical_ws: &Path,
    routed_siblings: &[RoutedSiblingTarget],
    released_keys: &[String],
) -> Result<(), LpmError> {
    if routed_siblings.is_empty() || released_keys.is_empty() {
        return Ok(());
    }
    let Some(ws) = lpm_workspace::discover_workspace(canonical_ws)
        .map_err(|e| LpmError::Workspace(format!("workspace discovery failed: {e}")))?
    else {
        return Ok(());
    };
    let all_members: Vec<PathBuf> = ws
        .members
        .iter()
        .map(|m| m.path.canonicalize().map_err(LpmError::Io))
        .collect::<Result<_, _>>()?;
    let mut member_states_cache: Vec<(PathBuf, crate::added_sources_state::AddedSourcesState)> =
        Vec::new();
    for canonical in &all_members {
        let (st, snap) = crate::added_sources_state::load_state_with_snapshot(canonical)?;
        if snap.exists() {
            member_states_cache.push((canonical.clone(), st));
        }
    }

    for sibling in routed_siblings {
        let (mut sib_state, sib_snap) =
            crate::added_sources_state::load_state_with_snapshot(&sibling.member_root)?;
        if !sib_snap.exists() {
            continue;
        }
        let mut modified = false;
        for key in released_keys {
            // Keep `key` in `requiredBy` if `sibling` itself still owns a
            // surviving shadcn record for `key`.
            if sib_state.package(key).is_some_and(is_shadcn_record) {
                continue;
            }
            let mut still_tracked_by_coupled_member = false;
            for (other_root, other_state) in &member_states_cache {
                if other_root == &sibling.member_root {
                    continue;
                }
                if other_state.package(key).is_some_and(is_shadcn_record)
                    && members_are_shadcn_coupled(
                        other_root,
                        &sibling.member_root,
                        canonical_ws,
                        &all_members,
                    )
                {
                    still_tracked_by_coupled_member = true;
                    break;
                }
            }
            if still_tracked_by_coupled_member {
                continue;
            }
            for rec in sib_state.packages.values_mut() {
                if is_shadcn_record(rec) && rec.required_by.remove(key) {
                    modified = true;
                }
            }
        }
        if modified {
            let bytes = crate::added_sources_state::serialize_primary_state(&sib_state)?;
            crate::added_sources_state::write_primary_state_bytes(
                &sibling.member_root,
                bytes.as_deref(),
            )?;
        }
    }
    Ok(())
}

fn prefix_sibling_path(ws_root: Option<&Path>, member_root: &Path, rel: String) -> String {
    let prefix = ws_root
        .and_then(|ws| member_root.strip_prefix(ws).ok())
        .unwrap_or(member_root)
        .to_string_lossy()
        .replace('\\', "/");
    if prefix.is_empty() || prefix == "." {
        rel
    } else {
        format!("{prefix}/{rel}")
    }
}

pub async fn run(project_dir: &Path, package: &str, json_output: bool) -> Result<(), LpmError> {
    #[cfg(windows)]
    let canonical_project = project_dir.canonicalize().map_err(LpmError::Io)?;
    #[cfg(windows)]
    let project_dir = canonical_project.as_path();
    let start = Instant::now();
    let display_package = display_remove_package(package);
    if !json_output {
        install_ui::phase_line(crate::install_ui::terminal_line!(
            "Removing tracked source files for {}",
            install_ui::yellow(&lpm_common::sanitize_terminal_inline(&display_package))
        ));
    }
    let (skill_dirs_to_reconcile, result) =
        crate::commands::install::workspace_lockfile::scope_member_project_mutation(
            project_dir,
            async {
                let lookup = manifest_lookup_spec(package);
                ensure_no_selector_conflict(&lookup, package)?;

                let canonical_project_dir = project_dir.canonicalize().map_err(LpmError::Io)?;
                let (direct_state, _) =
                    crate::added_sources_state::load_state_with_snapshot(project_dir)?;
                let direct_match = inspect_lookup_package_key(&direct_state, &lookup, false);

                let direct_exact_is_shadcn = match &direct_match {
                    MemberLookupMatch::Exact(key) => {
                        direct_state.package(key).is_some_and(is_shadcn_record)
                    }
                    _ => false,
                };

                // Only probe routed shadcn sibling targets (from `components.json`
                // `WorkspaceRoutingTable`) when removing a shadcn item or when no
                // exact local match exists.
                let (canonical_ws, routed_siblings) = match &direct_match {
                    MemberLookupMatch::Exact(_) if !direct_exact_is_shadcn => (None, Vec::new()),
                    _ => routed_shadcn_sibling_members(project_dir)?,
                };

                let mut owning_targets: Vec<(PathBuf, String, bool)> = Vec::new();
                let mut refused_siblings: Vec<String> = Vec::new();
                match direct_match {
                    MemberLookupMatch::Exact(direct_key) => {
                        owning_targets.push((canonical_project_dir.clone(), direct_key.clone(), true));
                        if direct_exact_is_shadcn
                            && let Some(ws_root) = canonical_ws.as_deref()
                        {
                            // Exact local match: probe routed siblings ONLY by that
                            // exact key (never fuzzy re-matching per sibling).
                            for sibling in &routed_siblings {
                                let (sib_state, sib_snap) =
                                    crate::added_sources_state::load_state_with_snapshot(
                                        &sibling.member_root,
                                    )?;
                                if !sib_snap.exists() {
                                    continue;
                                }
                                if let Some(sib_rec) = sib_state
                                    .package(&direct_key)
                                    .filter(|rec| is_shadcn_record(rec))
                                {
                                    match can_remove_routed_sibling_record(
                                        ws_root,
                                        &canonical_project_dir,
                                        sibling,
                                        sib_rec,
                                        &direct_key,
                                    )? {
                                        SiblingRemovalDecision::Allow => {
                                            owning_targets.push((
                                                sibling.member_root.clone(),
                                                direct_key.clone(),
                                                false,
                                            ));
                                        }
                                        SiblingRemovalDecision::Refused(reason) => {
                                            refused_siblings.push(reason);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    local_non_exact => {
                        // Aggregate exact matches and prefix/base candidates across
                        // `project_dir` AND all routed siblings together before
                        // resolving ambiguity or `ListCandidatesOnly`.
                        let mut exact_matches: Vec<(Option<usize>, String)> = Vec::new();
                        let mut candidate_keys: std::collections::BTreeSet<String> =
                            std::collections::BTreeSet::new();
                        if let MemberLookupMatch::Candidates(local_cands) = local_non_exact {
                            candidate_keys.extend(local_cands);
                        }
                        let mut loaded_siblings: Vec<
                            Option<crate::added_sources_state::AddedSourcesState>,
                        > = Vec::with_capacity(routed_siblings.len());
                        for (sib_idx, sibling) in routed_siblings.iter().enumerate() {
                            let (sib_state, sib_snap) =
                                crate::added_sources_state::load_state_with_snapshot(
                                    &sibling.member_root,
                                )?;
                            if !sib_snap.exists() {
                                loaded_siblings.push(None);
                                continue;
                            }
                            match inspect_lookup_package_key(&sib_state, &lookup, true) {
                                MemberLookupMatch::Exact(k) => {
                                    exact_matches.push((Some(sib_idx), k));
                                }
                                MemberLookupMatch::Candidates(cands) => {
                                    candidate_keys.extend(cands);
                                }
                                MemberLookupMatch::None => {}
                            }
                            loaded_siblings.push(Some(sib_state));
                        }

                        if !exact_matches.is_empty() {
                            let distinct_exact: std::collections::BTreeSet<&str> =
                                exact_matches.iter().map(|(_, k)| k.as_str()).collect();
                            if distinct_exact.len() > 1 {
                                return Err(LpmError::SourcePackage(format!(
                                    "multiple tracked shadcn items match '{}': {}; specify the exact item key",
                                    lpm_common::sanitize_terminal_inline(&display_remove_package(
                                        package
                                    )),
                                    distinct_exact
                                        .iter()
                                        .map(|c| {
                                            lpm_common::sanitize_terminal_inline(c).into_owned()
                                        })
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                )));
                            }
                            let ws_root = canonical_ws
                                .as_deref()
                                .expect("routed siblings require workspace root");
                            for (sib_idx_opt, exact_key) in exact_matches {
                                if let Some(sib_idx) = sib_idx_opt
                                    && let Some(sib_state) = loaded_siblings[sib_idx].as_ref()
                                    && let Some(sib_rec) = sib_state.package(&exact_key)
                                {
                                    match can_remove_routed_sibling_record(
                                        ws_root,
                                        &canonical_project_dir,
                                        &routed_siblings[sib_idx],
                                        sib_rec,
                                        &exact_key,
                                    )? {
                                        SiblingRemovalDecision::Allow => {
                                            owning_targets.push((
                                                routed_siblings[sib_idx].member_root.clone(),
                                                exact_key,
                                                false,
                                            ));
                                        }
                                        SiblingRemovalDecision::Refused(reason) => {
                                            refused_siblings.push(reason);
                                        }
                                    }
                                }
                            }
                        } else if !candidate_keys.is_empty() {
                            let candidates: Vec<String> = candidate_keys.into_iter().collect();
                            match (lookup.fragment_mode, candidates.len()) {
                                (FragmentLookupMode::UniqueAcrossBaseAndFragments, 1) => {
                                    let matched_key = candidates.into_iter().next().unwrap();
                                    let require_local_shadcn = lookup.require_shadcn_origin;
                                    if direct_state
                                        .package(&matched_key)
                                        .is_some_and(|rec| !require_local_shadcn || is_shadcn_record(rec))
                                    {
                                        owning_targets.push((
                                            canonical_project_dir.clone(),
                                            matched_key.clone(),
                                            true,
                                        ));
                                    }
                                    if let Some(ws_root) = canonical_ws.as_deref() {
                                        for (sib_idx, sib_state_opt) in
                                            loaded_siblings.iter().enumerate()
                                        {
                                            let Some(sib_state) = sib_state_opt.as_ref() else {
                                                continue;
                                            };
                                            if let Some(sib_rec) = sib_state
                                                .package(&matched_key)
                                                .filter(|rec| is_shadcn_record(rec))
                                            {
                                                match can_remove_routed_sibling_record(
                                                    ws_root,
                                                    &canonical_project_dir,
                                                    &routed_siblings[sib_idx],
                                                    sib_rec,
                                                    &matched_key,
                                                )? {
                                                    SiblingRemovalDecision::Allow => {
                                                        owning_targets.push((
                                                            routed_siblings[sib_idx]
                                                                .member_root
                                                                .clone(),
                                                            matched_key.clone(),
                                                            false,
                                                        ));
                                                    }
                                                    SiblingRemovalDecision::Refused(reason) => {
                                                        refused_siblings.push(reason);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                (FragmentLookupMode::UniqueAcrossBaseAndFragments, _) => {
                                    let prefix = lookup
                                        .fragment_prefix
                                        .as_deref()
                                        .unwrap_or(package)
                                        .trim_end_matches('#');
                                    return Err(LpmError::SourcePackage(format!(
                                        "multiple tracked shadcn items match '{}': {}; specify the exact item key",
                                        lpm_common::sanitize_terminal_inline(prefix),
                                        candidates
                                            .iter()
                                            .map(|c| {
                                                lpm_common::sanitize_terminal_inline(c).into_owned()
                                            })
                                            .collect::<Vec<_>>()
                                            .join(", ")
                                    )));
                                }
                                (FragmentLookupMode::ListCandidatesOnly, _) => {
                                    return Err(LpmError::SourcePackage(format!(
                                        "no exact tracked shadcn item matched '{}'; found: {}; specify the exact item with #<name>",
                                        lpm_common::sanitize_terminal_inline(&display_remove_package(
                                            package
                                        )),
                                        candidates
                                            .iter()
                                            .map(|c| {
                                                lpm_common::sanitize_terminal_inline(c).into_owned()
                                            })
                                            .collect::<Vec<_>>()
                                            .join(", ")
                                    )));
                                }
                                (FragmentLookupMode::None, _) => {}
                            }
                        }
                    }
                }

                if owning_targets.is_empty() {
                    if !refused_siblings.is_empty() {
                        let sanitized: Vec<String> = refused_siblings
                            .iter()
                            .map(|reason| {
                                lpm_common::sanitize_terminal_inline(reason).into_owned()
                            })
                            .collect();
                        return Err(LpmError::SourcePackage(format!(
                            "cannot remove '{}': {}",
                            lpm_common::sanitize_terminal_inline(&display_remove_package(package)),
                            sanitized.join("; ")
                        )));
                    }
                    return Ok::<_, LpmError>((Vec::new(), LockedRemoveResult::empty()));
                }

                let removing_member_keys: HashSet<(PathBuf, String)> = owning_targets
                    .iter()
                    .map(|(root, key, _)| (root.clone(), key.clone()))
                    .collect();

                // Preflight cross-member `requiredBy` across ALL owning targets
                // before mutating any workspace member.
                for (member_root, key, _) in &owning_targets {
                    let (st, _) =
                        crate::added_sources_state::load_state_with_snapshot(member_root)?;
                    let active_dependents = find_active_required_by_dependents(
                        member_root,
                        &st,
                        key,
                        &removing_member_keys,
                    )?;
                    if !active_dependents.is_empty() {
                        return Err(LpmError::SourcePackage(format!(
                            "cannot remove '{}' because it is still required by: {}; remove those first",
                            lpm_common::sanitize_terminal_inline(key),
                            active_dependents
                                .iter()
                                .map(|d| lpm_common::sanitize_terminal_inline(d).into_owned())
                                .collect::<Vec<_>>()
                                .join(", ")
                        )));
                    }
                }

                let mut combined = LockedRemoveResult::empty();
                let mut skill_dirs: Vec<PathBuf> = Vec::new();
                let mut all_released_keys: Vec<String> = Vec::new();
                for (member_root, key, is_local) in owning_targets {
                    let target_path: &Path = if is_local { project_dir } else { &member_root };
                    let part =
                        run_locked(target_path, &key, &removing_member_keys).await?;
                    if !part.found {
                        continue;
                    }
                    combined.found = true;
                    all_released_keys.extend(part.released_keys);
                    if part.removed_package_skills {
                        combined.removed_package_skills = true;
                        skill_dirs.push(member_root.clone());
                    }
                    if is_local {
                        combined.removed.extend(part.removed);
                        combined.preserved.extend(part.preserved);
                        combined
                            .originals_elsewhere
                            .extend(part.originals_elsewhere);
                        if combined.kept_skills.is_none() {
                            combined.kept_skills = part.kept_skills;
                        }
                    } else {
                        combined.removed.extend(part.removed.into_iter().map(|p| {
                            prefix_sibling_path(canonical_ws.as_deref(), &member_root, p)
                        }));
                        combined
                            .preserved
                            .extend(part.preserved.into_iter().map(|p| {
                                prefix_sibling_path(canonical_ws.as_deref(), &member_root, p)
                            }));
                        combined.originals_elsewhere.extend(
                            part.originals_elsewhere.into_iter().map(|p| {
                                prefix_sibling_path(canonical_ws.as_deref(), &member_root, p)
                            }),
                        );
                        if combined.kept_skills.is_none() {
                            combined.kept_skills = part.kept_skills.map(|p| {
                                prefix_sibling_path(canonical_ws.as_deref(), &member_root, p)
                            });
                        }
                    }
                    for dep in part.dependencies_removed {
                        if !combined.dependencies_removed.contains(&dep) {
                            combined.dependencies_removed.push(dep);
                        }
                    }
                    combined.cleaned_directories += part.cleaned_directories;
                }

                if let Some(ws_root) = canonical_ws.as_deref()
                    && !all_released_keys.is_empty()
                {
                    all_released_keys.sort();
                    all_released_keys.dedup();
                    cleanup_stale_sibling_required_by(
                        ws_root,
                        &routed_siblings,
                        &all_released_keys,
                    )?;
                }

                Ok((skill_dirs, combined))
            },
        )
        .await?;
    let mut dependency_skills: Option<crate::dependency_skills::ReconcileReport> = None;
    for skill_dir in &skill_dirs_to_reconcile {
        let report = crate::commands::install_host::reconcile_dependency_skills(
            skill_dir,
            crate::lpm_skills_config::LpmSkillsPreference::Config,
            crate::commands::install::InstallOmitPolicy::default(),
            false,
        );
        if dependency_skills.is_none() {
            dependency_skills = Some(report);
        }
    }
    render_result(
        project_dir,
        start,
        &display_package,
        json_output,
        result,
        dependency_skills.as_ref(),
    )
}

/// A guarded file that changed since this command read it is a project
/// file error; any other failure to check it is an IO error of its kind.
fn guarded_file_error(kind: std::io::ErrorKind, message: String) -> LpmError {
    if kind == std::io::ErrorKind::InvalidData {
        LpmError::ProjectFile(message)
    } else {
        LpmError::Io(std::io::Error::new(kind, message))
    }
}

async fn run_locked(
    project_dir: &Path,
    resolved_package_key: &str,
    removing_member_keys: &HashSet<(PathBuf, String)>,
) -> Result<LockedRemoveResult, LpmError> {
    crate::install_recovery::enable_source_recovery();
    let (mut state, state_snapshot) =
        crate::added_sources_state::load_state_with_snapshot(project_dir)?;
    if state.package(resolved_package_key).is_none() {
        return Ok(LockedRemoveResult::empty());
    }
    let root_package_key = resolved_package_key.to_string();
    if !state_snapshot.exists() {
        return Err(LpmError::ProjectFile(format!(
            "the source package record disappeared while locating '{root_package_key}'"
        )));
    }

    // Refuse removing an item while other tracked items (locally or across
    // workspace members) still depend on it.
    let active_dependents = find_active_required_by_dependents(
        project_dir,
        &state,
        &root_package_key,
        removing_member_keys,
    )?;
    if !active_dependents.is_empty() {
        return Err(LpmError::SourcePackage(format!(
            "cannot remove '{}' because it is still required by: {}; remove those first",
            lpm_common::sanitize_terminal_inline(&root_package_key),
            active_dependents
                .iter()
                .map(|d| lpm_common::sanitize_terminal_inline(d).into_owned())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }

    let mut manifest_transaction =
        crate::manifest_tx::ManifestTransaction::snapshot_install_state(&[], &[], &[]).map_err(
            |error| {
                LpmError::Io(std::io::Error::new(
                    error.kind(),
                    format!("failed to snapshot source removal state: {error}"),
                ))
            },
        )?;
    let [primary_state_path, legacy_state_path] =
        crate::added_sources_state::state_paths(project_dir);
    let mut had_primary_state = false;
    let mut had_legacy_state = false;
    for (path, bytes) in state_snapshot.files {
        if path == primary_state_path && bytes.is_some() {
            had_primary_state = true;
        }
        if path == legacy_state_path && bytes.is_some() {
            had_legacy_state = true;
        }
        let snapshot = match bytes {
            Some(bytes) => {
                let guard_bytes = bytes.clone();
                manifest_transaction
                    .snapshot_path_with_bytes_if_unchanged(&path, bytes)
                    .and_then(|()| {
                        manifest_transaction.restore_only_if_unchanged(&path, &guard_bytes)
                    })
            }
            None => manifest_transaction.snapshot_missing_path_if_unchanged(&path),
        };
        snapshot.map_err(|error| {
            guarded_file_error(
                error.kind(),
                format!(
                    "failed to snapshot source package record '{}': {error}",
                    path.display()
                ),
            )
        })?;
    }

    let canonical_project = project_dir.canonicalize().map_err(LpmError::Io)?;

    // Plan the root package and all cascading orphaned transitive packages
    // inside ONE atomic transaction so any failure rolls back the entire cascade.
    let mut queue = std::collections::VecDeque::from([root_package_key.clone()]);
    let mut processed: HashSet<String> = HashSet::new();
    let mut all_file_removals: Vec<PlannedFileRemoval> = Vec::new();
    let mut all_backup_mutations: Vec<PlannedBackupMutation> = Vec::new();
    let mut pending_backup_sources: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();
    let mut pending_disk_files: HashMap<String, Vec<(PathBuf, PendingDiskFileState)>> =
        HashMap::new();
    let mut all_preserved: Vec<String> = Vec::new();
    let mut all_originals_elsewhere: Vec<String> = Vec::new();
    let mut all_removable_files: HashSet<PathBuf> = HashSet::new();
    let mut css_removals: Vec<(String, crate::added_sources_state::AddedSourceCssInjection)> =
        Vec::new();
    let mut combined_removed_record = AddedSourceRecord::default();
    let mut skill_candidates: Vec<(String, String)> = Vec::new();
    let mut released_keys: Vec<String> = Vec::new();

    while let Some(current_key) = queue.pop_front() {
        if !processed.insert(current_key.clone()) {
            continue;
        }
        let Some(record) = state.take_package(&current_key) else {
            continue;
        };
        let FileRemovalPlan {
            removed_paths,
            backup_mutations,
            mut retained,
            preserved,
            originals_elsewhere,
        } = plan_file_removals(
            project_dir,
            &canonical_project,
            &current_key,
            &mut state,
            &record,
            &mut all_file_removals,
            &mut pending_backup_sources,
            &mut pending_disk_files,
        )?;
        for path in removed_paths {
            all_removable_files.insert(path);
        }
        all_backup_mutations.extend(backup_mutations);
        all_preserved.extend(preserved);
        all_originals_elsewhere.extend(originals_elsewhere);

        for (dep_name, dep) in &record.dependencies {
            combined_removed_record
                .dependencies
                .entry(dep_name.clone())
                .and_modify(|existing| {
                    if dep.inserted {
                        existing.inserted = true;
                        existing.spec.clone_from(&dep.spec);
                        existing.section.clone_from(&dep.section);
                    }
                })
                .or_insert_with(|| dep.clone());
        }
        combined_removed_record
            .files
            .extend(record.files.iter().map(|(k, v)| (k.clone(), v.clone())));
        combined_removed_record
            .created_directories
            .extend(record.created_directories.iter().cloned());
        if let Some(short) = &record.skill_package_short {
            skill_candidates.push((current_key.clone(), short.clone()));
        }
        if let Some(css_inj) = record.css_injection.clone() {
            css_removals.push((current_key.clone(), css_inj));
        }

        if !retained.files.is_empty() {
            let retained_ancestors = crate::added_sources_state::tracked_file_ancestor_directories(
                retained.files.keys().map(PathBuf::as_path),
            );
            retained.created_directories = record
                .created_directories
                .iter()
                .filter(|directory| retained_ancestors.contains(*directory))
                .cloned()
                .collect();
            retained.dependencies.clear();
            retained.skill_package_short = None;
            retained.source = record.source.clone();
            retained.required_by = record.required_by.clone();
            retained.transitive = record.transitive;
            // When the user explicitly removed this retained root package,
            // release its `requiredBy` lock on other records so it cannot
            // permanently deadlock removing its dependencies manually. During
            // transitive cascade, keep the retained item's `requiredBy` edges
            // intact so shared dependencies it still imports are never deleted.
            if current_key == root_package_key {
                released_keys.push(current_key.clone());
                for other_record in state.packages.values_mut() {
                    other_record.required_by.remove(&current_key);
                }
            }
            state.packages.insert(current_key, retained);
        } else {
            released_keys.push(current_key.clone());
            for (other_key, other_record) in &mut state.packages {
                if other_record.required_by.remove(&current_key)
                    && other_record.transitive
                    && other_record.required_by.is_empty()
                {
                    queue.push_back(other_key.clone());
                }
            }
        }
    }

    // Deduplicate `preserved` / `originals_elsewhere` across cascaded packages
    // using identity-bucketed physical-file equivalence in O(N). Only a final
    // `Delete` supersedes an `originals_elsewhere` notice (an upper-layer
    // `Restore` into a lower-layer `Elsewhere` backup still leaves the lower
    // layer's original missing).
    let mut deleted_by_id: HashMap<String, Vec<PathBuf>> = HashMap::new();
    let mut mutated_by_id: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for r in &all_file_removals {
        let id =
            crate::commands::add::shadcn::adapter::portable_manifest_identity(&r.manifest_path);
        if matches!(r.operation, FileRemoval::Delete) {
            deleted_by_id
                .entry(id.clone())
                .or_default()
                .push(r.manifest_path.clone());
        }
        mutated_by_id
            .entry(id)
            .or_default()
            .push(r.manifest_path.clone());
    }
    let matches_in_index = |cand_id: &str,
                            cand_path: &Path,
                            index: &HashMap<String, Vec<PathBuf>>|
     -> Result<bool, LpmError> {
        let Some(bucket) = index.get(cand_id) else {
            return Ok(false);
        };
        for p in bucket {
            if crate::commands::add::shadcn::adapter::same_physical_manifest_file(
                &canonical_project,
                p,
                cand_path,
            )? {
                return Ok(true);
            }
        }
        Ok(false)
    };
    let mut kept_elsewhere_by_id: HashMap<String, Vec<PathBuf>> = HashMap::new();
    let mut deduped_elsewhere: Vec<String> = Vec::new();
    for path in all_originals_elsewhere {
        let cand_path = Path::new(&path);
        let cand_id = crate::commands::add::shadcn::adapter::portable_manifest_identity(cand_path);
        if matches_in_index(&cand_id, cand_path, &deleted_by_id)?
            || matches_in_index(&cand_id, cand_path, &kept_elsewhere_by_id)?
        {
            continue;
        }
        kept_elsewhere_by_id
            .entry(cand_id)
            .or_default()
            .push(PathBuf::from(&path));
        deduped_elsewhere.push(path);
    }
    let all_originals_elsewhere = deduped_elsewhere;
    let mut kept_preserved_by_id: HashMap<String, Vec<PathBuf>> = HashMap::new();
    let mut deduped_preserved: Vec<String> = Vec::new();
    for path in all_preserved {
        let cand_path = Path::new(&path);
        let cand_id = crate::commands::add::shadcn::adapter::portable_manifest_identity(cand_path);
        if matches_in_index(&cand_id, cand_path, &mutated_by_id)?
            || matches_in_index(&cand_id, cand_path, &kept_elsewhere_by_id)?
            || matches_in_index(&cand_id, cand_path, &kept_preserved_by_id)?
        {
            continue;
        }
        kept_preserved_by_id
            .entry(cand_id)
            .or_default()
            .push(PathBuf::from(&path));
        deduped_preserved.push(path);
    }
    let mut all_preserved = deduped_preserved;

    let dependency_plan =
        plan_dependency_update(project_dir, &mut state, &combined_removed_record)?;
    let mut kept_skills: Option<String> = None;
    let mut skill_plans: Vec<SkillRemovalPlan> = Vec::new();
    for (pkg_key, short) in skill_candidates {
        let kept_skill_package = still_a_dependency(project_dir, dependency_plan.as_ref(), &short)?;
        if kept_skill_package {
            if kept_skills.is_none() && project_dir.join(".lpm/skills").join(&short).is_dir() {
                kept_skills = Some(format!(".lpm/skills/{short}/"));
            }
        } else if let Some(plan) =
            plan_skill_removal(project_dir, &canonical_project, &pkg_key, Some(&short))?
        {
            skill_plans.push(plan);
        }
    }

    let manifest_path = project_dir.join("package.json");
    let install_hash = project_dir.join(".lpm/install-hash");
    let (manifest_body, manifest_original, dependencies_removed) =
        if let Some(dependency_plan) = dependency_plan {
            let original = RemovalFileFingerprint::from_bytes(&dependency_plan.original);
            manifest_transaction
                .snapshot_path_with_bytes_if_unchanged(&manifest_path, dependency_plan.original)
                .map_err(|error| {
                    guarded_file_error(
                        error.kind(),
                        format!(
                            "failed to snapshot source removal manifest '{}': {error}",
                            manifest_path.display()
                        ),
                    )
                })?;
            manifest_transaction.invalidate_path_on_rollback(install_hash.clone());
            (
                Some(dependency_plan.body),
                Some(original),
                dependency_plan.removed,
            )
        } else {
            (None, None, Vec::new())
        };
    let owned_directory_cleanup = plan_owned_directory_cleanup(
        &canonical_project,
        &combined_removed_record,
        &mut state,
        &all_removable_files,
    )?;

    let mut css_file_edits: Vec<(PathBuf, PathBuf, Vec<u8>, Vec<u8>)> = Vec::new();
    let mut preserved_css_paths: Vec<String> = Vec::new();
    if !css_removals.is_empty() {
        let removed_file_abs: HashSet<PathBuf> = all_file_removals
            .iter()
            .filter_map(|p| {
                p.destination
                    .canonicalize()
                    .ok()
                    .or_else(|| Some(p.destination.clone()))
            })
            .collect();
        let mut pending_css_bytes: std::collections::BTreeMap<
            PathBuf,
            (PathBuf, Vec<u8>, Vec<u8>),
        > = std::collections::BTreeMap::new();
        for (pkg_key, css_inj) in &css_removals {
            let raw_path = css_inj.file.to_string_lossy();
            let resolved = match crate::commands::add::css_inject::resolve_existing_css_target(
                &canonical_project,
                &raw_path,
            ) {
                Ok(Some(pair)) => pair,
                Ok(None) => continue,
                Err(_) => {
                    // Preserve unremovable/oversized/symlinked stylesheet rather than blocking `lpm remove`.
                    preserved_css_paths.push(crate::added_sources_state::display_manifest_path(
                        &css_inj.file,
                    ));
                    if let Some(retained_rec) = state.packages.get_mut(pkg_key) {
                        retained_rec.css_injection = Some(css_inj.clone());
                    }
                    continue;
                }
            };
            let (rel, abs_path) = resolved;
            // If this removal is already deleting or restoring the CSS file itself, do not resurrect/edit it.
            if removed_file_abs.contains(&abs_path) {
                continue;
            }
            let (_, _, current_bytes) = if let Some(entry) = pending_css_bytes.get_mut(&abs_path) {
                entry
            } else {
                let Ok(bytes) = std::fs::read(&abs_path) else {
                    preserved_css_paths
                        .push(crate::added_sources_state::display_manifest_path(&rel));
                    if let Some(retained_rec) = state.packages.get_mut(pkg_key) {
                        retained_rec.css_injection = Some(css_inj.clone());
                    }
                    continue;
                };
                pending_css_bytes.insert(abs_path.clone(), (rel.clone(), bytes.clone(), bytes));
                pending_css_bytes.get_mut(&abs_path).unwrap()
            };
            match crate::commands::add::css_inject::remove_css_block_from_bytes(
                current_bytes,
                &rel,
                css_inj,
            ) {
                crate::commands::add::css_inject::CssRemovalBytes::Removed(updated) => {
                    *current_bytes = updated;
                }
                crate::commands::add::css_inject::CssRemovalBytes::PreserveEdited => {
                    preserved_css_paths
                        .push(crate::added_sources_state::display_manifest_path(&rel));
                    if let Some(retained_rec) = state.packages.get_mut(pkg_key) {
                        retained_rec.css_injection = Some(css_inj.clone());
                    }
                }
                crate::commands::add::css_inject::CssRemovalBytes::AlreadyAbsent => {}
            }
        }
        for path in preserved_css_paths {
            let cand_path = Path::new(&path);
            let cand_id =
                crate::commands::add::shadcn::adapter::portable_manifest_identity(cand_path);
            if !matches_in_index(&cand_id, cand_path, &kept_preserved_by_id)? {
                kept_preserved_by_id
                    .entry(cand_id)
                    .or_default()
                    .push(PathBuf::from(&path));
                all_preserved.push(path);
            }
        }
        for (abs_path, (rel, original_bytes, updated_bytes)) in pending_css_bytes {
            if updated_bytes != original_bytes {
                manifest_transaction
                    .snapshot_path_with_bytes_if_unchanged(&abs_path, original_bytes.clone())
                    .map_err(|error| {
                        guarded_file_error(
                            error.kind(),
                            format!(
                                "failed to snapshot CSS file '{}' during removal: {error}",
                                abs_path.display()
                            ),
                        )
                    })?;
                css_file_edits.push((rel, abs_path, original_bytes, updated_bytes));
            }
        }
    }

    let mut removal_transaction = RemovalTransaction::new(project_dir)?;
    let editor_link_count: usize = skill_plans.iter().map(|plan| plan.editor_links.len()).sum();
    let mut removed =
        Vec::with_capacity(all_file_removals.len() + skill_plans.len() + editor_link_count);

    for mutation in all_backup_mutations {
        match mutation {
            PlannedBackupMutation::Delete { path, expected } => {
                if !expected.matches_path(&path)? {
                    return Err(LpmError::ProjectFile(format!(
                        "source overwrite backup changed during removal: {}",
                        path.display()
                    )));
                }
                removal_transaction.quarantine_path(&path)?;
            }
            PlannedBackupMutation::Promote {
                source,
                expected_source,
                destination,
                expected_destination,
            } => {
                if !expected_source.matches_path(&source)?
                    || !expected_destination.matches_path(&destination)?
                {
                    return Err(LpmError::ProjectFile(
                        "source overwrite provenance changed during removal".to_string(),
                    ));
                }
                removal_transaction.quarantine_path(&destination)?;
                removal_transaction.move_path(&source, &destination)?;
            }
            PlannedBackupMutation::Move {
                source,
                expected_source,
                destination,
            } => {
                if !expected_source.matches_path(&source)?
                    || RemovalFileFingerprint::from_path(&destination)?.is_some()
                {
                    return Err(LpmError::ProjectFile(
                        "source overwrite provenance changed during removal".to_string(),
                    ));
                }
                removal_transaction.move_path(&source, &destination)?;
            }
        }
    }

    for (_rel, abs_path, original_bytes, updated_bytes) in css_file_edits {
        let current = std::fs::read(&abs_path).map_err(LpmError::Io)?;
        if current != original_bytes {
            return Err(LpmError::ProjectFile(format!(
                "CSS file '{}' changed during removal; aborting to preserve concurrent edits",
                abs_path.display()
            )));
        }
        let mode = crate::added_sources_state::source_delivery_mode(&abs_path).unwrap_or(None);
        crate::install_recovery::write_source_with(&abs_path, mode, |file| {
            use std::io::Write as _;
            file.write_all(&updated_bytes)
        })
        .map_err(LpmError::Io)?;
        manifest_transaction
            .restore_only_if_unchanged(&abs_path, &updated_bytes)
            .map_err(|error| {
                guarded_file_error(
                    error.kind(),
                    format!(
                        "failed to guard CSS file '{}' during removal: {error}",
                        abs_path.display()
                    ),
                )
            })?;
    }

    for planned in all_file_removals {
        if let Some(display) =
            apply_planned_file_removal(&mut removal_transaction, &canonical_project, planned)?
        {
            removed.push(display);
        }
    }

    let removed_package_skills = !skill_plans.is_empty();
    for skill_plan in skill_plans {
        if let Some(directory) = skill_plan.directory {
            verify_skill_directory(&directory)?;
            removal_transaction.quarantine_path(&directory.path)?;
            removed.push(format!(".lpm/skills/{}/", skill_plan.short));
        }
        for editor_link in skill_plan.editor_links {
            verify_editor_link(&editor_link)?;
            removal_transaction.quarantine_path(&editor_link.path)?;
            let display = editor_link
                .path
                .strip_prefix(project_dir)
                .or_else(|_| editor_link.path.strip_prefix(&canonical_project))
                .unwrap_or(&editor_link.path);
            removed.push(crate::added_sources_state::display_manifest_path(display));
        }
    }
    if let Some(manifest_body) = manifest_body {
        if !manifest_original
            .expect("manifest body and original fingerprint are planned together")
            .matches_path(&manifest_path)?
        {
            return Err(LpmError::ProjectFile(
                "package.json changed during source removal".to_string(),
            ));
        }
        manifest_transaction
            .restore_only_if_unchanged(&manifest_path, &manifest_body)
            .map_err(|error| {
                LpmError::Io(std::io::Error::new(
                    error.kind(),
                    format!(
                        "failed to guard source removal manifest '{}': {error}",
                        manifest_path.display()
                    ),
                ))
            })?;
        let expected = lpm_common::read_text_file_capped(
            &manifest_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )?;
        crate::install_recovery::write_manifest(&manifest_path, &expected, &manifest_body)?;
        match std::fs::remove_file(&install_hash) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(LpmError::Io(error)),
        }
    }
    crate::commands::add::shadcn::adapter::strip_unneeded_native_layers(&mut state);
    let primary_state_bytes = crate::added_sources_state::serialize_primary_state(&state)?;
    let state_paths = crate::added_sources_state::state_paths(project_dir);
    manifest_transaction
        .verify_guarded_path(&state_paths[1])
        .map_err(|error| {
            guarded_file_error(
                error.kind(),
                "the source package record changed during source removal".to_string(),
            )
        })?;
    manifest_transaction
        .verify_guarded_path(&state_paths[0])
        .map_err(|error| {
            guarded_file_error(
                error.kind(),
                "the source package record changed during source removal".to_string(),
            )
        })?;
    if primary_state_bytes.is_some() || had_primary_state {
        crate::added_sources_state::write_primary_state_bytes(
            project_dir,
            primary_state_bytes.as_deref(),
        )?;
    }
    match primary_state_bytes.as_deref() {
        Some(bytes) => manifest_transaction.restore_only_if_unchanged(&state_paths[0], bytes),
        None => manifest_transaction.restore_only_if_missing(&state_paths[0]),
    }
    .map_err(|error| {
        LpmError::Io(std::io::Error::new(
            error.kind(),
            format!(
                "failed to guard source package record '{}': {error}",
                state_paths[0].display()
            ),
        ))
    })?;
    if had_legacy_state {
        manifest_transaction
            .verify_guarded_path(&state_paths[1])
            .map_err(|error| {
                guarded_file_error(
                    error.kind(),
                    "the source package record changed during source removal".to_string(),
                )
            })?;
        crate::added_sources_state::remove_legacy_state(project_dir)?;
        manifest_transaction
            .restore_only_if_missing(&state_paths[1])
            .map_err(|error| {
                LpmError::Io(std::io::Error::new(
                    error.kind(),
                    format!(
                        "failed to guard source package record '{}': {error}",
                        state_paths[1].display()
                    ),
                ))
            })?;
    }
    crate::install_recovery::test_pause("after-source-state");
    manifest_transaction
        .verify_guarded_paths()
        .map_err(|error| guarded_file_error(error.kind(), error.to_string()))?;

    let directory_cleanup =
        prune_owned_empty_directories(&canonical_project, owned_directory_cleanup)?;
    let cleaned_directories = directory_cleanup.removed();

    manifest_transaction.commit();
    crate::commands::add::merge::prune_unreferenced_bases(&canonical_project, &state);
    removal_transaction.commit();
    directory_cleanup.commit();
    Ok(LockedRemoveResult {
        found: true,
        removed,
        preserved: all_preserved,
        originals_elsewhere: all_originals_elsewhere,
        dependencies_removed,
        cleaned_directories,
        kept_skills,
        removed_package_skills,
        released_keys,
    })
}

fn render_result(
    project_dir: &Path,
    start: Instant,
    package: &str,
    json_output: bool,
    result: LockedRemoveResult,
    dependency_skills: Option<&crate::dependency_skills::ReconcileReport>,
) -> Result<(), LpmError> {
    let LockedRemoveResult {
        found: _,
        removed,
        preserved,
        originals_elsewhere,
        dependencies_removed,
        cleaned_directories,
        kept_skills,
        removed_package_skills: _,
        released_keys: _,
    } = result;
    if json_output {
        let mut output = serde_json::to_value(RemoveResult {
            success: true,
            package,
            removed: &removed,
            preserved: &preserved,
            originals_elsewhere: &originals_elsewhere,
            dependencies_removed: &dependencies_removed,
            kept_skills: kept_skills.as_deref(),
        })
        .map_err(|error| {
            crate::output::json_output_error(error, "failed to serialize remove output")
        })?;
        if let Some(reconciled) = dependency_skills {
            crate::commands::install_host::attach_dependency_skills(&mut output, reconciled);
        }
        let stdout = std::io::stdout();
        let mut stdout = stdout.lock();
        serde_json::to_writer_pretty(&mut stdout, &output).map_err(|error| {
            crate::output::stdout_json_error(error, "failed to serialize remove output")
        })?;
        stdout
            .write_all(b"\n")
            .and_then(|()| stdout.flush())
            .map_err(crate::output::stdout_io_error)?;
        return Ok(());
    }
    if let Some(reconciled) = dependency_skills {
        crate::dependency_skills::print_report(reconciled);
    }

    if removed.is_empty()
        && preserved.is_empty()
        && originals_elsewhere.is_empty()
        && dependencies_removed.is_empty()
        && kept_skills.is_none()
    {
        install_ui::warn_line(crate::install_ui::terminal_line!(
            "No tracked source files found for {}",
            install_ui::yellow(package)
        ));
        if let Ok(pkg) = lpm_workspace::read_package_json(&project_dir.join("package.json"))
            && let Some(matched_dep) = removable_dependency_hint_key(&pkg, package)
        {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "  To remove a dependency from package.json, run {}.",
                install_ui::cyan(&format!("lpm uninstall {matched_dep}"))
            ));
        }
        return Ok(());
    }
    for path in &removed {
        let path = lpm_common::sanitize_terminal_inline(path);
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "  {} {}",
            install_ui::red("-"),
            install_ui::dim(&path)
        ));
    }
    for path in &preserved {
        let path = lpm_common::sanitize_terminal_inline(path);
        install_ui::warn_line(crate::install_ui::terminal_line!(
            "Preserved modified, unverified, or still-owned source file {}",
            install_ui::dim(&path)
        ));
    }
    for path in &originals_elsewhere {
        let path = lpm_common::sanitize_terminal_inline(path);
        install_ui::warn_line(crate::install_ui::terminal_line!(
            "Kept {}: lpm add replaced it in another checkout, so its original isn't here; restore it from version control if you need it",
            install_ui::dim(&path)
        ));
    }
    if let Some(directory) = &kept_skills {
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "Kept {}: the package is still a dependency",
            install_ui::dim(&lpm_common::sanitize_terminal_inline(directory))
        ));
    }
    if !dependencies_removed.is_empty() {
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Removed {} source-owned dependencies",
            install_ui::green(&dependencies_removed.len().to_string())
        ));
    }
    if cleaned_directories > 0 {
        install_ui::done("Cleaned empty directories");
    }
    if removed.iter().any(|path| path.ends_with('/')) {
        install_ui::done("Removed package skill directory");
    }
    let duration = install_ui::format_duration(start.elapsed());
    install_ui::done_line(crate::install_ui::terminal_line!(
        "Done · removed {} paths in {}",
        install_ui::green(&removed.len().to_string()),
        install_ui::green(&duration)
    ));
    Ok(())
}

fn removable_dependency_hint_key(
    pkg: &lpm_workspace::PackageJson,
    package: &str,
) -> Option<String> {
    manifest_lookup_spec(package)
        .keys
        .into_iter()
        .find(|key| pkg.dependencies.contains_key(key) || pkg.dev_dependencies.contains_key(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Editors can save `package.json` with a UTF-8 byte order mark, which
    /// the package reader takes as any other.
    #[test]
    fn a_dependency_in_a_package_json_with_a_byte_order_mark_is_found() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            "\u{FEFF}{\"dependencies\":{\"@lpm.dev/fixture.widget\":\"^1.0.0\"}}",
        )
        .unwrap();
        assert!(still_a_dependency(project.path(), None, "fixture.widget").unwrap());
        assert!(!still_a_dependency(project.path(), None, "fixture.other").unwrap());
    }

    #[test]
    fn overwrite_provenance_rejects_modes_outside_unix_permission_bits() {
        let project = tempfile::tempdir().unwrap();
        let manifest_path = PathBuf::from("Source.ts");
        let source = project.path().join("original.ts");
        std::fs::write(&source, b"original\n").unwrap();
        let backup_path =
            crate::added_sources_state::backup_path_for_file("source-pkg", &manifest_path);
        let backup =
            crate::added_sources_state::write_backup(project.path(), &backup_path, &source)
                .unwrap();
        let file = AddedSourceFile {
            source: Some(PathBuf::from("Source.ts")),
            installed_digest: Some(crate::added_sources_state::digest_bytes(b"installed\n")),
            action: Some(AddedSourceFileAction::Overwrite),
            backup_path: Some(backup_path),
            backup_digest: Some(backup.digest),
            backup_mode: Some(0o10000),
            layer: None,
        };

        let error = validate_file_record(
            project.path(),
            "source-pkg",
            &manifest_path,
            &file,
            &HashMap::new(),
        )
        .unwrap_err();

        assert!(error.to_string().contains("invalid backup mode"));
    }

    #[test]
    fn owned_directory_cleanup_rolls_back_partial_pruning_before_a_successful_retry() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt as _;

        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(project.path().join("legacy/nested")).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            project.path().join("legacy/nested"),
            std::fs::Permissions::from_mode(0o711),
        )
        .unwrap();
        let canonical_project = project.path().canonicalize().unwrap();
        #[cfg(windows)]
        let original_dacl = {
            let root = open_removal_root_directory(&canonical_project).unwrap();
            let legacy = root.open_dir_nofollow("legacy").unwrap();
            let nested = legacy.open_dir_nofollow("nested").unwrap();
            windows_directory_security::apply_test_dacl(&nested).unwrap();
            windows_directory_security::test_sddl(&nested).unwrap()
        };
        let directories = vec![PathBuf::from("legacy"), PathBuf::from("legacy/nested")];

        let result = prune_owned_empty_directories_with(
            &canonical_project,
            directories.clone(),
            |_parent, _name, directory| {
                if directory == Path::new("legacy") {
                    return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
                }
                Ok(())
            },
            |_| {},
        );
        let error = match result {
            Err(error) => error,
            Ok(cleanup) => {
                cleanup.commit();
                panic!("injected prune failure unexpectedly succeeded");
            }
        };

        assert_eq!(error.error_code(), "io", "{error}");
        let message = error.to_string();
        assert!(
            message.starts_with("IO error: could not prune owned directory 'legacy': "),
            "{message}"
        );
        assert!(
            message.ends_with("; owned-directory cleanup failed and was rolled back"),
            "{message}"
        );
        assert_eq!(message.matches("error:").count(), 1, "{message}");
        assert!(project.path().join("legacy/nested").is_dir());
        #[cfg(unix)]
        assert_eq!(
            std::fs::metadata(project.path().join("legacy/nested"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o711
        );
        #[cfg(windows)]
        {
            let root = open_removal_root_directory(&canonical_project).unwrap();
            let legacy = root.open_dir_nofollow("legacy").unwrap();
            let nested = legacy.open_dir_nofollow("nested").unwrap();
            assert_eq!(
                windows_directory_security::test_sddl(&nested).unwrap(),
                original_dacl
            );
        }
        let cleanup = prune_owned_empty_directories(&canonical_project, directories).unwrap();
        assert_eq!(cleanup.removed(), 2);
        cleanup.commit();
        assert!(!project.path().join("legacy").exists());
    }

    #[cfg(unix)]
    #[test]
    fn owned_directory_cleanup_reports_an_owned_directory_it_cannot_open_as_io() {
        use std::os::unix::fs::PermissionsExt as _;

        if rustix::process::geteuid().is_root() {
            return;
        }
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(project.path().join("legacy/nested")).unwrap();
        std::fs::create_dir(project.path().join("target")).unwrap();
        std::os::unix::fs::symlink("target", project.path().join("linked")).unwrap();
        let canonical_project = project.path().canonicalize().unwrap();
        std::fs::set_permissions(
            project.path().join("legacy"),
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();

        let unreadable = prune_owned_empty_directories(
            &canonical_project,
            vec![PathBuf::from("legacy"), PathBuf::from("legacy/nested")],
        );
        std::fs::set_permissions(
            project.path().join("legacy"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let linked =
            prune_owned_empty_directories(&canonical_project, vec![PathBuf::from("linked")]);

        let Err(error) = unreadable else {
            panic!("an owned directory that can't be opened was pruned");
        };
        let LpmError::Io(io) = &error else {
            panic!("expected an IO error, got {error:?}");
        };
        assert_eq!(io.kind(), std::io::ErrorKind::PermissionDenied, "{error}");
        assert!(error.to_string().contains("legacy"), "{error}");
        let Err(error) = linked else {
            panic!("a linked owned directory was pruned");
        };
        assert_eq!(error.error_code(), "source_package", "{error}");
    }

    #[test]
    fn owned_directory_cleanup_restores_siblings_when_security_snapshot_fails() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(project.path().join("root/a")).unwrap();
        std::fs::create_dir_all(project.path().join("root/z")).unwrap();
        let canonical_project = project.path().canonicalize().unwrap();

        let result = prune_owned_empty_directories_with_operations(
            &canonical_project,
            vec![PathBuf::from("root/a"), PathBuf::from("root/z")],
            |operation, _parent, _name, directory| {
                if operation == PruneDirectoryOperation::SecuritySnapshot
                    && directory == Path::new("root/z")
                {
                    return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
                }
                Ok(())
            },
            |_| {},
        );

        assert!(result.is_err());
        assert!(project.path().join("root/a").is_dir());
        assert!(project.path().join("root/z").is_dir());
        assert!(private_prune_paths(project.path().join("root")).is_empty());
    }

    #[test]
    fn owned_directory_cleanup_restores_content_added_before_staged_delete() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join("legacy")).unwrap();
        let canonical_project = project.path().canonicalize().unwrap();

        let result = prune_owned_empty_directories_with_operations(
            &canonical_project,
            vec![PathBuf::from("legacy")],
            |operation, _parent, _name, _directory| {
                if operation == PruneDirectoryOperation::StagedDirectoryDelete {
                    let private = private_prune_paths(project.path())
                        .into_iter()
                        .next()
                        .expect("private prune directory");
                    std::fs::write(private.join("directory/late.txt"), b"late content\n")?;
                }
                Ok(())
            },
            |_| {},
        );

        assert!(result.is_err());
        assert_eq!(
            std::fs::read(project.path().join("legacy/late.txt")).unwrap(),
            b"late content\n"
        );
        assert!(private_prune_paths(project.path()).is_empty());
    }

    #[test]
    fn owned_directory_cleanup_restores_after_restore_handle_clone_fails() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join("legacy")).unwrap();
        let canonical_project = project.path().canonicalize().unwrap();

        let result = prune_owned_empty_directories_with_operations(
            &canonical_project,
            vec![PathBuf::from("legacy")],
            |operation, _parent, _name, _directory| {
                if operation == PruneDirectoryOperation::RestoreHandleClone {
                    return Err(std::io::Error::other("injected handle clone failure"));
                }
                Ok(())
            },
            |_| {},
        );

        let Err(error) = result else {
            panic!("injected handle clone failure unexpectedly succeeded");
        };
        assert_eq!(
            error.to_string(),
            "IO error: could not retain quarantined owned directory 'legacy': injected handle clone failure; owned-directory cleanup failed and was rolled back"
        );
        assert!(project.path().join("legacy").is_dir());
        assert!(private_prune_paths(project.path()).is_empty());
    }

    #[test]
    fn owned_directory_cleanup_restores_after_private_wrapper_cleanup_fails() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join("legacy")).unwrap();
        let canonical_project = project.path().canonicalize().unwrap();

        let result = prune_owned_empty_directories_with_operations(
            &canonical_project,
            vec![PathBuf::from("legacy")],
            |operation, _parent, _name, _directory| {
                if operation == PruneDirectoryOperation::PrivateDirectoryDelete {
                    return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
                }
                Ok(())
            },
            |_| {},
        );

        let Err(error) = result else {
            panic!("injected private wrapper failure unexpectedly succeeded");
        };
        assert_eq!(error.error_code(), "io", "{error}");
        assert!(
            error
                .to_string()
                .starts_with("IO error: could not discard private prune directory for 'legacy': "),
            "{error}"
        );
        assert!(project.path().join("legacy").is_dir());
        assert!(private_prune_paths(project.path()).is_empty());
    }

    #[test]
    fn a_private_directory_discard_that_also_fails_joins_the_first_error_under_one_prefix() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join("legacy")).unwrap();
        let canonical_project = project.path().canonicalize().unwrap();

        let result = prune_owned_empty_directories_with_operations(
            &canonical_project,
            vec![PathBuf::from("legacy")],
            |operation, _parent, _name, _directory| {
                if operation == PruneDirectoryOperation::PrivateDirectoryDelete {
                    let private = private_prune_paths(project.path())
                        .into_iter()
                        .next()
                        .expect("private prune directory");
                    std::fs::write(private.join("late.txt"), b"late\n")?;
                    return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
                }
                Ok(())
            },
            |_| {},
        );

        let Err(error) = result else {
            panic!("injected private wrapper failure unexpectedly succeeded");
        };
        assert_eq!(error.error_code(), "io", "{error}");
        let message = error.to_string();
        assert!(
            message.contains("; discarding its private prune directory also failed: could not discard private prune directory for 'legacy': "),
            "{message}"
        );
        assert_eq!(message.matches("error:").count(), 1, "{message}");
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn owned_directory_cleanup_preserves_a_replacement_private_wrapper() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join("legacy")).unwrap();
        let canonical_project = project.path().canonicalize().unwrap();
        let displaced = project.path().join("displaced-private-wrapper");
        let mut replacement_path = None;
        let mut replacement_identity = None;

        let cleanup = prune_owned_empty_directories_with_operations(
            &canonical_project,
            vec![PathBuf::from("legacy")],
            |operation, _parent, _name, _directory| {
                if operation == PruneDirectoryOperation::PrivateDirectoryDelete {
                    let private = private_prune_paths(project.path())
                        .into_iter()
                        .next()
                        .expect("private prune directory");
                    std::fs::rename(&private, &displaced)?;
                    std::fs::create_dir(&private)?;
                    replacement_identity = Some(test_directory_identity(&private));
                    replacement_path = Some(private);
                }
                Ok(())
            },
            |_| {},
        )
        .unwrap();

        let replacement_path = replacement_path.expect("replacement private wrapper path");
        assert_eq!(
            test_directory_identity(&replacement_path),
            replacement_identity.expect("replacement private wrapper identity")
        );
        assert!(!displaced.exists(), "original private wrapper was orphaned");
        cleanup.commit();
    }

    #[cfg(windows)]
    #[test]
    fn owned_directory_cleanup_prunes_an_empty_directory_on_windows() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join("legacy")).unwrap();
        let canonical_project = project.path().canonicalize().unwrap();

        let cleanup =
            prune_owned_empty_directories(&canonical_project, vec![PathBuf::from("legacy")])
                .unwrap();

        assert_eq!(cleanup.removed(), 1);
        assert!(!project.path().join("legacy").exists());
        drop(cleanup);
        assert!(project.path().join("legacy").is_dir());
    }

    fn private_prune_paths(parent: impl AsRef<Path>) -> Vec<PathBuf> {
        std::fs::read_dir(parent)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".lpm-prune-")
            })
            .map(|entry| entry.path())
            .collect()
    }

    #[test]
    fn owned_directory_rollback_restores_a_deep_tree_in_one_traversal() {
        let project = tempfile::tempdir().unwrap();
        let canonical_project = project.path().canonicalize().unwrap();
        let mut directory = PathBuf::new();
        let mut directories = Vec::with_capacity(64);
        for index in 0..64 {
            directory.push(format!("level-{index}"));
            directories.push(directory.clone());
        }
        std::fs::create_dir_all(project.path().join(&directory)).unwrap();
        let mut opens = 0;
        let mut creates = 0;

        let result = prune_owned_empty_directories_with(
            &canonical_project,
            directories,
            |_parent, _name, directory| {
                if directory == Path::new("level-0") {
                    return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
                }
                Ok(())
            },
            |operation| match operation {
                RestoreDirectoryOperation::Open => opens += 1,
                RestoreDirectoryOperation::Create => creates += 1,
                RestoreDirectoryOperation::BeforePublish => {}
            },
        );

        let error = match result {
            Err(error) => error,
            Ok(cleanup) => {
                cleanup.commit();
                panic!("injected prune failure unexpectedly succeeded");
            }
        };
        assert_eq!(creates, 63);
        assert!(opens <= 128, "rollback performed {opens} directory opens");
        assert!(
            project.path().join(directory).is_dir(),
            "rollback error: {error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn owned_directory_cleanup_uses_bounded_handles_for_a_deep_tree() {
        const HELPER_ENV: &str = "LPM_TEST_DEEP_OWNED_DIRECTORY_HANDLES";
        if std::env::var_os(HELPER_ENV).is_some() {
            let limit = libc::rlimit {
                rlim_cur: 32,
                rlim_max: 32,
            };
            // SAFETY: this isolated helper process intentionally lowers only
            // its own descriptor limit before creating any worker threads.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);

            let project = tempfile::tempdir().unwrap();
            let canonical_project = project.path().canonicalize().unwrap();
            let mut deepest = PathBuf::new();
            let mut directories = Vec::with_capacity(128);
            for _ in 0..128 {
                deepest.push("d");
                directories.push(deepest.clone());
            }
            std::fs::create_dir_all(project.path().join(&deepest)).unwrap();

            let cleanup = prune_owned_empty_directories(&canonical_project, directories).unwrap();
            assert_eq!(cleanup.removed(), 128);
            drop(cleanup);
            assert!(project.path().join(deepest).is_dir());
            return;
        }

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "commands::remove::tests::owned_directory_cleanup_uses_bounded_handles_for_a_deep_tree",
                "--nocapture",
            ])
            .env(HELPER_ENV, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "bounded-handle helper failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn owned_directory_cleanup_opens_deep_paths_linearly() {
        let project = tempfile::tempdir().unwrap();
        let canonical_project = project.path().canonicalize().unwrap();
        let mut deepest = PathBuf::new();
        let mut directories = Vec::with_capacity(128);
        for _ in 0..128 {
            deepest.push("d");
            directories.push(deepest.clone());
        }
        std::fs::create_dir_all(project.path().join(&deepest)).unwrap();
        OWNED_DIRECTORY_COMPONENT_OPENS.with(|opens| opens.set(0));

        let cleanup = prune_owned_empty_directories(&canonical_project, directories).unwrap();
        drop(cleanup);
        let opens = OWNED_DIRECTORY_COMPONENT_OPENS.with(std::cell::Cell::get);

        assert!(
            opens <= 512,
            "deep prune and rollback performed {opens} component opens"
        );
    }

    #[cfg(unix)]
    #[test]
    fn owned_directory_prune_works_in_a_group_writable_project() {
        use std::os::unix::fs::PermissionsExt as _;

        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(project.path().join("legacy/nested")).unwrap();
        for directory in [project.path(), &project.path().join("legacy")] {
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o775)).unwrap();
        }
        let canonical_project = project.path().canonicalize().unwrap();

        let cleanup = prune_owned_empty_directories(
            &canonical_project,
            vec![PathBuf::from("legacy"), PathBuf::from("legacy/nested")],
        )
        .unwrap();
        assert_eq!(cleanup.removed(), 2);
        cleanup.commit();

        assert!(!project.path().join("legacy").exists());
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn owned_directory_prune_preserves_a_replacement_swapped_before_removal() {
        let project = tempfile::tempdir().unwrap();
        let nested = project.path().join("legacy/nested");
        let displaced = project.path().join("displaced-nested");
        std::fs::create_dir_all(&nested).unwrap();
        let canonical_project = project.path().canonicalize().unwrap();
        let mut replacement_identity = None;

        let cleanup = prune_owned_empty_directories_with(
            &canonical_project,
            vec![PathBuf::from("legacy/nested")],
            |_parent, _name, _| {
                std::fs::rename(&nested, &displaced)?;
                std::fs::create_dir(&nested)?;
                replacement_identity = Some(test_directory_identity(&nested));
                Ok(())
            },
            |_| {},
        )
        .unwrap();

        assert_eq!(
            test_directory_identity(&nested),
            replacement_identity.expect("replacement directory identity"),
            "prune deleted the concurrently created replacement"
        );
        assert!(displaced.is_dir());
        cleanup.commit();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn owned_directory_rollback_restores_extended_acl() {
        let project = tempfile::tempdir().unwrap();
        let nested = project.path().join("legacy/nested");
        std::fs::create_dir_all(&nested).unwrap();
        let status = std::process::Command::new("chmod")
            .args(["+a", "everyone allow read"])
            .arg(&nested)
            .status()
            .unwrap();
        assert!(status.success(), "failed to apply the test ACL");
        let original_acl = macos_acl_text(&nested);
        let canonical_project = project.path().canonicalize().unwrap();

        let result = prune_owned_empty_directories_with(
            &canonical_project,
            vec![PathBuf::from("legacy"), PathBuf::from("legacy/nested")],
            |_parent, _name, directory| {
                if directory == Path::new("legacy") {
                    return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
                }
                Ok(())
            },
            |_| {},
        );

        assert!(result.is_err());
        assert_eq!(macos_acl_text(&nested), original_acl);
    }

    #[cfg(target_os = "macos")]
    fn macos_acl_text(path: &Path) -> String {
        let output = std::process::Command::new("ls")
            .args(["-lde"])
            .arg(path)
            .output()
            .unwrap();
        assert!(output.status.success(), "failed to read the test ACL");
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .skip(1)
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn owned_directory_rollback_preserves_a_concurrently_recreated_ancestor() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt as _;

        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(project.path().join("legacy/nested")).unwrap();
        let canonical_project = project.path().canonicalize().unwrap();
        let cleanup = prune_owned_empty_directories(
            &canonical_project,
            vec![PathBuf::from("legacy"), PathBuf::from("legacy/nested")],
        )
        .unwrap();
        let replacement = project.path().join("legacy");
        std::fs::create_dir(&replacement).unwrap();
        std::fs::write(replacement.join("replacement.txt"), b"replacement\n").unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o700)).unwrap();

        drop(cleanup);

        assert!(replacement.join("replacement.txt").is_file());
        assert!(!replacement.join("nested").exists());
        #[cfg(unix)]
        assert_eq!(
            std::fs::metadata(&replacement)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
    }

    #[test]
    fn owned_directory_rollback_preserves_a_concurrently_recreated_leaf() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt as _;

        let project = tempfile::tempdir().unwrap();
        let nested = project.path().join("legacy/nested");
        std::fs::create_dir_all(&nested).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o711)).unwrap();
        let canonical_project = project.path().canonicalize().unwrap();
        let cleanup =
            prune_owned_empty_directories(&canonical_project, vec![PathBuf::from("legacy/nested")])
                .unwrap();
        std::fs::create_dir(&nested).unwrap();
        std::fs::write(nested.join("replacement.txt"), b"replacement\n").unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o700)).unwrap();

        drop(cleanup);

        assert!(nested.join("replacement.txt").is_file());
        #[cfg(unix)]
        assert_eq!(
            std::fs::metadata(&nested).unwrap().permissions().mode() & 0o7777,
            0o700
        );
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn owned_directory_rollback_does_not_replace_a_directory_created_before_publish() {
        let project = tempfile::tempdir().unwrap();
        let branch = project.path().join("root/branch");
        std::fs::create_dir_all(&branch).unwrap();
        let canonical_project = project.path().canonicalize().unwrap();
        let mut replacement_created = false;
        let mut replacement_identity = None;

        let result = prune_owned_empty_directories_with(
            &canonical_project,
            vec![PathBuf::from("root"), PathBuf::from("root/branch")],
            |_parent, _name, directory| {
                if directory == Path::new("root") {
                    return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
                }
                Ok(())
            },
            |operation| {
                if matches!(operation, RestoreDirectoryOperation::BeforePublish)
                    && !replacement_created
                {
                    std::fs::create_dir(&branch).unwrap();
                    replacement_identity = Some(test_directory_identity(&branch));
                    replacement_created = true;
                }
            },
        );

        let error = match result {
            Err(error) => error,
            Ok(cleanup) => {
                cleanup.commit();
                panic!("injected prune failure unexpectedly succeeded");
            }
        };
        assert_eq!(
            test_directory_identity(&branch),
            replacement_identity.expect("replacement directory identity"),
            "rollback replaced the concurrently created empty directory: {error}"
        );
        let message = error.to_string();
        assert!(
            message.contains("; owned-directory cleanup failed and its directory rollback was incomplete: preserved concurrently recreated directory "),
            "{message}"
        );
        assert_eq!(message.matches("error:").count(), 1, "{message}");
        assert_eq!(
            message.matches("rollback was incomplete").count(),
            1,
            "{message}"
        );
    }

    #[cfg(any(unix, windows))]
    fn test_directory_identity(path: &Path) -> crate::directory_transaction::DirectoryIdentity {
        let directory = Dir::open_ambient_dir(path, cap_std::ambient_authority()).unwrap();
        directory_identity(&directory).unwrap()
    }

    #[test]
    fn owned_directory_rollback_restores_siblings_after_a_recreated_branch() {
        let project = tempfile::tempdir().unwrap();
        let recreated = project.path().join("root/a");
        let restored = project.path().join("root/z");
        std::fs::create_dir_all(&recreated).unwrap();
        std::fs::create_dir_all(&restored).unwrap();
        let canonical_project = project.path().canonicalize().unwrap();
        let mut replacement_created = false;

        let result = prune_owned_empty_directories_with(
            &canonical_project,
            vec![
                PathBuf::from("root"),
                PathBuf::from("root/a"),
                PathBuf::from("root/z"),
            ],
            |_parent, _name, directory| {
                if directory == Path::new("root") {
                    return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
                }
                Ok(())
            },
            |operation| {
                if matches!(operation, RestoreDirectoryOperation::BeforePublish)
                    && !replacement_created
                {
                    std::fs::create_dir(&recreated).unwrap();
                    std::fs::write(recreated.join("replacement.txt"), b"replacement\n").unwrap();
                    replacement_created = true;
                }
            },
        );

        let error = match result {
            Err(error) => error,
            Ok(cleanup) => {
                cleanup.commit();
                panic!("injected prune failure unexpectedly succeeded");
            }
        };
        assert!(
            recreated.join("replacement.txt").is_file(),
            "rollback error: {error}"
        );
        assert!(restored.is_dir(), "rollback error: {error}");
    }

    #[test]
    fn staged_directory_cleanup_rolls_back_with_the_manifest_transaction() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(project.path().join("legacy/nested")).unwrap();
        let canonical_project = project.path().canonicalize().unwrap();
        let cleanup = prune_owned_empty_directories(
            &canonical_project,
            vec![PathBuf::from("legacy"), PathBuf::from("legacy/nested")],
        )
        .unwrap();
        let mut transaction =
            crate::manifest_tx::ManifestTransaction::snapshot_install_state(&[], &[], &[]).unwrap();

        cleanup.stage_in(&mut transaction);
        drop(transaction);

        assert!(project.path().join("legacy/nested").is_dir());
    }

    #[test]
    fn removal_transaction_drop_restores_an_overwrite_and_its_backup() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt as _;

        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join(".lpm")).unwrap();
        let destination = project.path().join("nested/Source.ts");
        std::fs::create_dir(destination.parent().unwrap()).unwrap();
        std::fs::write(&destination, b"installed\n").unwrap();
        let backup = project.path().join(".lpm/backup.bak");
        std::fs::write(&backup, b"original\n").unwrap();
        #[cfg(unix)]
        {
            std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o640)).unwrap();
            std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        {
            let mut transaction = RemovalTransaction::new(project.path()).unwrap();
            transaction.quarantine_path(&destination).unwrap();
            transaction
                .restore_file(&backup, &destination, Some(0o000))
                .unwrap();
        }

        assert_eq!(std::fs::read(&destination).unwrap(), b"installed\n");
        assert_eq!(std::fs::read(&backup).unwrap(), b"original\n");
        #[cfg(unix)]
        {
            assert_eq!(
                std::fs::metadata(&destination)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o640
            );
            assert_eq!(
                std::fs::metadata(&backup).unwrap().permissions().mode() & 0o7777,
                0o600
            );
        }
    }

    #[test]
    fn removal_transaction_commit_discards_quarantined_content() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join(".lpm")).unwrap();
        let destination = project.path().join("Source.ts");
        std::fs::write(&destination, b"installed\n").unwrap();

        let mut transaction = RemovalTransaction::new(project.path()).unwrap();
        transaction.quarantine_path(&destination).unwrap();
        transaction.commit();

        assert!(!destination.exists());
    }

    #[cfg(unix)]
    #[test]
    fn removal_rollback_does_not_follow_a_parent_link_created_after_quarantine() {
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join(".lpm")).unwrap();
        let managed = project.path().join("managed");
        std::fs::create_dir(&managed).unwrap();
        let destination = managed.join("Source.ts");
        std::fs::write(&destination, b"managed\n").unwrap();

        let transaction = {
            let mut transaction = RemovalTransaction::new(project.path()).unwrap();
            transaction.quarantine_path(&destination).unwrap();
            transaction
        };
        std::fs::rename(&managed, project.path().join("managed-hidden")).unwrap();
        std::os::unix::fs::symlink(outside.path(), &managed).unwrap();
        drop(transaction);

        assert!(!outside.path().join("Source.ts").exists());
        let quarantines = std::fs::read_dir(project.path().join(".lpm"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with(".source-remove-"))
            })
            .collect::<Vec<_>>();
        assert_eq!(quarantines.len(), 1);
        assert_eq!(
            std::fs::read(quarantines[0].join("entry-0")).unwrap(),
            b"managed\n"
        );
    }

    #[test]
    fn planned_removal_preserves_a_destination_changed_before_apply() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join(".lpm")).unwrap();
        let destination = project.path().join("Source.ts");
        std::fs::write(&destination, b"managed\n").unwrap();
        let mut record = AddedSourceRecord::default();
        record.files.insert(
            PathBuf::from("Source.ts"),
            AddedSourceFile {
                source: None,
                installed_digest: Some(crate::added_sources_state::digest_bytes(b"managed\n")),
                action: Some(AddedSourceFileAction::Create),
                backup_path: None,
                backup_digest: None,
                backup_mode: None,
                layer: None,
            },
        );
        let canonical_project = project.path().canonicalize().unwrap();
        let mut remaining = AddedSourcesState::default();
        let mut removals = Vec::new();
        let mut pending = HashMap::new();
        let mut pending_disk = HashMap::new();
        plan_file_removals(
            project.path(),
            &canonical_project,
            "source-pkg",
            &mut remaining,
            &record,
            &mut removals,
            &mut pending,
            &mut pending_disk,
        )
        .unwrap();
        std::fs::write(&destination, b"external edit\n").unwrap();

        let mut transaction = RemovalTransaction::new(project.path()).unwrap();
        for planned in removals {
            assert!(
                apply_planned_file_removal(&mut transaction, &canonical_project, planned).is_err()
            );
        }

        assert_eq!(std::fs::read(&destination).unwrap(), b"external edit\n");
    }

    #[test]
    fn remove_uninstall_hint_matches_regular_and_dev_deps_only() {
        let pkg: lpm_workspace::PackageJson = serde_json::from_str(
            r#"{
                "name": "app",
                "dependencies": { "react": "^18.0.0" },
                "devDependencies": { "vitest": "^2.0.0" },
                "optionalDependencies": { "fsevents": "^2.3.0" },
                "peerDependencies": { "typescript": "^5.0.0" }
            }"#,
        )
        .unwrap();

        assert_eq!(
            removable_dependency_hint_key(&pkg, "react").as_deref(),
            Some("react")
        );
        assert_eq!(
            removable_dependency_hint_key(&pkg, "vitest").as_deref(),
            Some("vitest")
        );
        assert_eq!(removable_dependency_hint_key(&pkg, "fsevents"), None);
        assert_eq!(removable_dependency_hint_key(&pkg, "typescript"), None);
    }
}
