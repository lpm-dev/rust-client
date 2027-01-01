//! Which project the store's per-project package copies belong to.
//!
//! Copies belong to a random id that their owner keeps in its
//! `node_modules`, and the store records where the holder of each id is. A
//! project's path alone wouldn't do: a new project at the path of an earlier
//! one must not write into the earlier one's packages. Neither would the id
//! alone, which a copied project carries too. An id is its holder's for as
//! long as the holder still has it, so a project that moves keeps the packages
//! its tools wrote into. Without `node_modules` an owner starts over, as it
//! does with any package manager.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lpm_common::{LpmError, LpmRoot};

const RECORD_SIZE_CAP_BYTES: u64 = 64 * 1024;
const LOCK_FILE: &str = ".lock";

/// Where an id's holder is.
#[derive(serde::Serialize, serde::Deserialize)]
struct Holder {
    path: PathBuf,
    /// Of the path as the system has it, which JSON may not hold exactly.
    path_digest: String,
}

impl Holder {
    fn at(owner: &Path) -> Self {
        Self {
            path: owner.to_string_lossy().into_owned().into(),
            path_digest: digest(owner),
        }
    }

    fn is(&self, owner: &Path) -> bool {
        self.path_digest == digest(owner)
    }

    /// Whether the holder has `id`, or an error when that can't be told.
    fn has(&self, id: &str) -> io::Result<bool> {
        if !self.is(&self.path) {
            return Err(io::Error::other("the record doesn't hold the path exactly"));
        }
        Ok(kept_id(&self.path)?.as_deref() == Some(id))
    }
}

fn digest(path: &Path) -> String {
    blake3::hash(path.as_os_str().as_encoded_bytes())
        .to_hex()
        .to_string()
}

fn id_path(owner: &Path) -> PathBuf {
    owner.join("node_modules/.lpm/.package-copies")
}

/// The id `owner` keeps, whether it still is its holder or not.
fn kept_id(owner: &Path) -> io::Result<Option<String>> {
    let id = read_if_there(&id_path(owner))?;
    Ok(id
        .and_then(|id| String::from_utf8(id).ok())
        .filter(|id| is_id(id)))
}

fn read_if_there(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match lpm_common::read_file_capped(path, RECORD_SIZE_CAP_BYTES) {
        Ok(content) => Ok(Some(content)),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(io::Error::other(error)),
    }
}

/// Ids name files in the store, and come from a file anyone may have put in
/// a project.
fn is_id(text: &str) -> bool {
    text.len() == 32
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn keep_id(owner: &Path, id: &str) -> io::Result<()> {
    let state = owner.join("node_modules/.lpm");
    std::fs::create_dir_all(&state)?;
    if !std::fs::symlink_metadata(&state)?.is_dir() {
        return Err(io::Error::other(format!(
            "{} is not a folder",
            state.display()
        )));
    }
    lpm_common::write_file_atomic(&id_path(owner), id)
}

fn new_id() -> io::Result<String> {
    use rand::TryRng as _;
    let mut bytes = [0u8; 16];
    rand::rngs::SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(io::Error::other)?;
    Ok(hex::encode(bytes))
}

/// The holders the store knows. Owners are canonical paths.
pub struct CopyOwners {
    holders: PathBuf,
}

impl CopyOwners {
    pub fn of(lpm_root: &LpmRoot) -> Self {
        Self {
            holders: lpm_root.store_root().join("owners"),
        }
    }

    fn holder(&self, id: &str) -> io::Result<Option<Holder>> {
        read_if_there(&self.holders.join(id))?
            .map(|content| serde_json::from_slice(&content).map_err(io::Error::other))
            .transpose()
    }

    /// The id of `owner`, or `None` when it has none that is its own.
    pub fn id(&self, owner: &Path) -> Option<String> {
        let id = kept_id(owner).ok()??;
        self.holder(&id).ok()??.is(owner).then_some(id)
    }

    /// The id of `owner`, given now if it has none that is its own.
    pub fn claim(&self, owner: &Path) -> Result<Arc<str>, LpmError> {
        if let Some(id) = self.id(owner) {
            return Ok(id.into());
        }
        let _claiming = self.lock()?;
        let id = match kept_id(owner) {
            Ok(Some(id)) if self.is_free(&id, owner) => id,
            _ => new_id()?,
        };
        let holder = serde_json::to_vec(&Holder::at(owner))
            .map_err(|error| LpmError::Store(error.to_string()))?;
        lpm_common::write_file_atomic(&self.holders.join(&id), holder)?;
        keep_id(owner, &id)?;
        Ok(id.into())
    }

    /// Whether nobody but `owner` has `id`: its holder is gone, or has
    /// another. A holder that can't be read may still have it.
    fn is_free(&self, id: &str, owner: &Path) -> bool {
        match self.holder(id) {
            Ok(None) => true,
            Ok(Some(holder)) => holder.is(owner) || holder.has(id).is_ok_and(|has| !has),
            Err(_) => false,
        }
    }

    /// Runs `take_away`, by which an install sets `owner`'s `node_modules`
    /// aside to link it anew, and leaves the owner the id it had.
    pub fn keeping_id(
        &self,
        owner: &Path,
        take_away: impl FnOnce() -> io::Result<()>,
    ) -> Result<(), LpmError> {
        if !matches!(kept_id(owner), Ok(Some(_))) {
            return Ok(take_away()?);
        }
        // Another member's install may ask for the id meanwhile.
        let _claiming = self.lock()?;
        let id = kept_id(owner).ok().flatten();
        take_away()?;
        if let Some(id) = id {
            keep_id(owner, &id)?;
        }
        Ok(())
    }

    /// The owners that still have their id.
    pub fn owners(&self) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(&self.holders) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|entry| {
                let id = entry
                    .file_name()
                    .to_str()
                    .filter(|id| is_id(id))?
                    .to_owned();
                let holder = self.holder(&id).ok()??;
                holder.has(&id).unwrap_or(false).then_some(holder.path)
            })
            .collect()
    }

    /// Removes the records of ids that their holders no longer have, and
    /// returns how many.
    pub fn sweep(&self) -> Result<usize, LpmError> {
        let entries = match std::fs::read_dir(&self.holders) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error.into()),
        };
        let _claiming = self.lock()?;
        let mut removed = 0;
        for entry in entries {
            let entry = entry?;
            let Some(id) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let is_let_go = |holder: Holder| holder.has(&id).is_ok_and(|has| !has);
            if is_id(&id) && self.holder(&id).ok().flatten().is_some_and(is_let_go) {
                std::fs::remove_file(entry.path())?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    fn lock(&self) -> Result<lpm_common::SingleFileExclusiveLockHandle, LpmError> {
        std::fs::create_dir_all(&self.holders)?;
        lpm_common::acquire_single_file_exclusive_lock(self.holders.join(LOCK_FILE))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Folders {
        holder: tempfile::TempDir,
    }

    impl Folders {
        fn new() -> Self {
            Self {
                holder: tempfile::tempdir().unwrap(),
            }
        }

        fn owners(&self) -> CopyOwners {
            CopyOwners {
                holders: self.holder.path().join("store/owners"),
            }
        }

        fn project(&self, name: &str) -> PathBuf {
            let project = self.holder.path().canonicalize().unwrap().join(name);
            std::fs::create_dir_all(&project).unwrap();
            project
        }

        /// A copy of `project`'s folder, with its id.
        fn copy(&self, project: &Path, name: &str) -> PathBuf {
            let copy = self.project(name);
            keep_id(&copy, &kept_id(project).unwrap().unwrap()).unwrap();
            copy
        }

        fn rename(&self, project: &Path, name: &str) -> PathBuf {
            let to = project.with_file_name(name);
            std::fs::rename(project, &to).unwrap();
            to
        }
    }

    #[test]
    fn an_owner_keeps_its_id_where_it_is_and_when_it_moves() {
        let folders = Folders::new();
        let owners = folders.owners();
        let first = folders.project("first");
        assert_eq!(owners.id(&first), None);
        let id = owners.claim(&first).unwrap();
        assert_eq!(owners.id(&first).as_deref(), Some(&*id));
        assert_eq!(owners.claim(&first).unwrap(), id);

        let moved = folders.rename(&first, "moved");
        assert_eq!(owners.id(&moved), None, "until an install claims it there");
        assert_eq!(owners.claim(&moved).unwrap(), id);
        assert_ne!(owners.claim(&folders.project("first")).unwrap(), id);
    }

    #[test]
    fn no_two_folders_hold_one_id_whichever_claims_it_first() {
        for backup_first in [false, true] {
            let folders = Folders::new();
            let owners = folders.owners();
            let first = folders.project("first");
            owners.claim(&first).unwrap();
            let backup = folders.copy(&first, "backup");
            let moved = folders.rename(&first, "moved");
            let restored = folders.rename(&backup, "first");
            let mut order = [&moved, &restored];
            if backup_first {
                order.reverse();
            }

            let ids: Vec<_> = order
                .iter()
                .map(|project| owners.claim(project).unwrap())
                .collect();

            assert_ne!(ids[0], ids[1]);
            for (project, id) in order.iter().zip(&ids) {
                assert_eq!(owners.id(project).as_deref(), Some(&**id));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_copy_does_not_take_the_id_of_a_holder_that_cannot_be_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let folders = Folders::new();
        let owners = folders.owners();
        let first = folders.project("first");
        let id = owners.claim(&first).unwrap();
        let copy = folders.copy(&first, "copy");
        let set_mode = |mode| {
            std::fs::set_permissions(&first, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        set_mode(0o000);
        // Root reads it all the same.
        let is_unreadable = kept_id(&first).is_err();
        let taken = owners.claim(&copy).unwrap();
        let swept = owners.sweep().unwrap();
        set_mode(0o755);

        if is_unreadable {
            assert_ne!(taken, id);
            assert_eq!(swept, 0);
            assert_eq!(owners.id(&first).as_deref(), Some(&*id));
        }
    }

    #[test]
    fn a_record_that_cannot_be_read_frees_no_id() {
        for damage in ["", "{", r#"{"path":"/elsewhere","path_digest":"other"}"#] {
            let folders = Folders::new();
            let owners = folders.owners();
            let first = folders.project("first");
            let id = owners.claim(&first).unwrap();
            let copy = folders.copy(&first, "copy");
            std::fs::write(owners.holders.join(&*id), damage).unwrap();

            assert_ne!(owners.claim(&copy).unwrap(), id, "{damage}");
            assert_eq!(owners.sweep().unwrap(), 0, "{damage}");
        }
    }

    #[test]
    fn a_restored_store_and_project_keep_the_id() {
        let folders = Folders::new();
        let owners = folders.owners();
        let first = folders.project("first");
        let id = owners.claim(&first).unwrap();
        std::fs::remove_dir_all(&first).unwrap();
        keep_id(&folders.project("first"), &id).unwrap();
        assert_eq!(owners.claim(&first).unwrap(), id);

        std::fs::remove_dir_all(&owners.holders).unwrap();
        assert_eq!(owners.id(&first), None);
        assert_eq!(owners.claim(&first).unwrap(), id);
    }

    #[test]
    fn an_id_that_is_no_id_is_replaced() {
        let folders = Folders::new();
        let owners = folders.owners();
        let first = folders.project("first");
        for text in ["", "../../../outside", &"A".repeat(32), &"0".repeat(33)] {
            std::fs::create_dir_all(first.join("node_modules/.lpm")).unwrap();
            std::fs::write(id_path(&first), text).unwrap();
            assert_eq!(owners.id(&first), None, "{text}");
            assert!(is_id(&owners.claim(&first).unwrap()), "{text}");
        }
    }

    #[test]
    fn a_sweep_removes_only_ids_nobody_holds() {
        let folders = Folders::new();
        let owners = folders.owners();
        assert_eq!(owners.sweep().unwrap(), 0);
        let (kept, gone) = (folders.project("kept"), folders.project("gone"));
        let id = owners.claim(&kept).unwrap();
        owners.claim(&gone).unwrap();
        std::fs::remove_dir_all(&gone).unwrap();

        assert_eq!(owners.sweep().unwrap(), 1);
        assert_eq!(owners.id(&kept).as_deref(), Some(&*id));
    }

    #[test]
    fn an_owner_whose_modules_are_set_aside_keeps_its_id() {
        let folders = Folders::new();
        let owners = folders.owners();
        let first = folders.project("first");
        let set_aside = || {
            std::fs::rename(
                first.join("node_modules"),
                folders.holder.path().join("aside"),
            )
        };
        let id = owners.claim(&first).unwrap();

        owners.keeping_id(&first, set_aside).unwrap();

        assert_eq!(owners.id(&first).as_deref(), Some(&*id));
        let other = folders.project("other");
        owners.keeping_id(&other, || Ok(())).unwrap();
        assert!(!other.join("node_modules").exists());
    }
}
