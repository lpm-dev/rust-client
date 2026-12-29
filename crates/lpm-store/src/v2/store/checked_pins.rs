//! Which stored object holds the bytes a weaker integrity names.
//!
//! An object is stored under the sha512 of its archive. A lockfile may pin
//! the same archive by a SHA-1 or SHA-256 it can't replace, which names no
//! object. A fetch that checked the archive against such a pin records the
//! pair here, so a later install finds the object without the archive.
//!
//! A record answers for the package it was made for and no other. Two
//! archives can be built to share a SHA-1, and a record that answered by
//! the hash alone would hand one package's bytes to another package pinned
//! by the same hash, which a download from its registry would not.

use std::path::PathBuf;

use lpm_common::LpmError;
use lpm_common::integrity::{HashAlgorithm, Integrity, Sri};
use sha2::{Digest, Sha256};

use super::{Store, ensure_store_tier_dir_locked, harden_tier_of, sri_to_segment};

const CHECKED_PINS_DIR: &str = "checked-pins";

/// A record holds one sha512 integrity and a package's name and version,
/// each on a line.
const RECORD_SIZE_CAP_BYTES: u64 = 1024;

fn is_canonical_sha512(sri: &str) -> bool {
    let mut scratch = [0u8; 64];
    matches!(
        Integrity::decode_into(sri, &mut scratch),
        Some((HashAlgorithm::Sha512, _))
    )
}

fn is_valid_non_canonical_pin(pin: &str) -> bool {
    let mut scratch = [0u8; 64];
    if let Some((algorithm, _)) = Integrity::decode_into(pin, &mut scratch) {
        return algorithm != HashAlgorithm::Sha512;
    }
    Sri::parse(pin).is_ok()
}

impl Store {
    fn checked_pin_path(&self, pin: &str) -> Result<PathBuf, LpmError> {
        let segment = match sri_to_segment(pin) {
            Ok(seg) => seg,
            Err(_) => {
                Sri::parse(pin)?;
                format!("sri-{}", hex::encode(Sha256::digest(pin.as_bytes())))
            }
        };
        Ok(self.paths.root().join(CHECKED_PINS_DIR).join(segment))
    }

    /// Records that the object stored under `stored` holds the archive
    /// `pin` names for `name@version`. The caller checked one archive
    /// against both.
    pub fn record_checked_pin(
        &self,
        name: &str,
        version: &str,
        pin: &str,
        stored: &str,
    ) -> Result<(), LpmError> {
        if !is_valid_non_canonical_pin(pin) || !is_canonical_sha512(stored) {
            return Err(LpmError::InvalidIntegrity(format!(
                "a checked pin pairs a non-canonical integrity with a sha512 one, not {pin} with {stored}"
            )));
        }
        let path = self.checked_pin_path(pin)?;
        if let Some(directory) = path.parent() {
            ensure_store_tier_dir_locked(directory).map_err(|error| {
                LpmError::Store(format!(
                    "failed to keep the virtual-store checked-pins dir private: {error}"
                ))
            })?;
        }
        lpm_common::write_file_atomic_with_options(
            &path,
            format!("{stored}\n{name}@{version}\n"),
            lpm_common::AtomicWriteOptions::new().owner_only(),
        )?;
        Ok(())
    }

    /// The integrity of the stored object that holds the archive `pin`
    /// names for `name@version`, as a fetch that checked it recorded. A
    /// record whose object is gone is removed: the next fetch writes it
    /// again. A records directory that isn't this user's alone, and can't
    /// be made so, answers for no pin.
    pub fn checked_pin(&self, name: &str, version: &str, pin: &str) -> Option<String> {
        if pin.starts_with("sha512-") && !pin.bytes().any(|b| b.is_ascii_whitespace() || b == b'?')
        {
            return None;
        }
        if !is_valid_non_canonical_pin(pin) {
            return None;
        }
        let path = self.checked_pin_path(pin).ok()?;
        harden_tier_of(&path, "checked-pins").ok()?;
        let record =
            lpm_common::read_text_file_capped_nofollow(&path, RECORD_SIZE_CAP_BYTES).ok()?;
        let (stored, package) = record.strip_suffix('\n')?.split_once('\n')?;
        if !is_canonical_sha512(stored)
            || package
                .strip_suffix(version)
                .and_then(|name_at| name_at.strip_suffix('@'))
                != Some(name)
        {
            return None;
        }
        if !self.paths.has_object_or_adopted(stored) {
            if let Ok(object_dir) = self.paths.object_dir(stored)
                && let Some(record) = super::super::object_record::read_object_record(&object_dir)
                && record.source_sri == stored
                && let Some(adopted_digest) = record.adopted_link_graph_key_digest.as_deref()
            {
                let _lock = self.acquire_build_entry_read_lock_or_readonly(adopted_digest);
                if self.paths.has_object_or_adopted(stored) {
                    return Some(stored.to_owned());
                }
            }
            let _ = std::fs::remove_file(&path);
            return None;
        }
        Some(stored.to_owned())
    }

    /// [`Self::reusable_object_dir`] for the object `pin` names for
    /// `name@version`, itself or through a record of a fetch that checked
    /// it.
    pub fn reusable_object_dir_for_pin(
        &self,
        name: &str,
        version: &str,
        pin: &str,
    ) -> Result<Option<PathBuf>, LpmError> {
        match self.checked_pin(name, version, pin) {
            Some(stored) => self.reusable_object_dir(&stored),
            None => {
                if Integrity::parse(pin).is_ok() {
                    self.reusable_object_dir(pin)
                } else {
                    Sri::parse(pin)?;
                    Ok(None)
                }
            }
        }
    }

    /// Removes the records whose objects are gone, as a prune of the
    /// objects leaves them, and says how many it removed.
    pub fn sweep_checked_pins(&self) -> Result<usize, LpmError> {
        let directory = self.paths.root().join(CHECKED_PINS_DIR);
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error.into()),
        };
        harden_tier_of(&directory.join("record"), "checked-pins")?;
        let mut removed = 0;
        for entry in entries {
            let path = entry?.path();
            let names_an_object =
                lpm_common::read_text_file_capped_nofollow(&path, RECORD_SIZE_CAP_BYTES)
                    .ok()
                    .and_then(|record| {
                        let (stored, _) = record.split_once('\n')?;
                        Some(self.paths.has_object_or_adopted(stored))
                    })
                    .unwrap_or(false);
            if !names_an_object && std::fs::remove_file(&path).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{compute_sri_hash, compute_sri_hash_sha1, compute_sri_hash_sha256};

    const NAME: &str = "@scope/pinned";
    const VERSION: &str = "1.0.0";

    fn store_with_object(archive: &[u8]) -> (tempfile::TempDir, Store, String) {
        let home = tempfile::tempdir().unwrap();
        let store = Store::from_lpm_root_for_version(
            &lpm_common::LpmRoot::from_dir(home.path()),
            crate::StoreVersion::V2,
        );
        let stored = compute_sri_hash(archive);
        std::fs::create_dir_all(store.paths().object_dir(&stored).unwrap()).unwrap();
        (home, store, stored)
    }

    fn checked(store: &Store, pin: &str) -> Option<String> {
        store.checked_pin(NAME, VERSION, pin)
    }

    fn record(store: &Store, pin: &str, stored: &str) -> Result<(), LpmError> {
        store.record_checked_pin(NAME, VERSION, pin, stored)
    }

    #[test]
    fn a_checked_pin_names_the_object_it_was_checked_against_and_no_other_pin_does() {
        let (_home, store, stored) = store_with_object(b"archive");
        let sha1 = compute_sri_hash_sha1(b"archive");
        let sha256 = compute_sri_hash_sha256(b"archive");
        assert_eq!(checked(&store, &sha1), None);

        record(&store, &sha1, &stored).unwrap();

        assert_eq!(checked(&store, &sha1), Some(stored.clone()));
        assert_eq!(checked(&store, &sha256), None);
        assert_eq!(checked(&store, &compute_sri_hash_sha1(b"another")), None);
        assert_eq!(checked(&store, &stored), None);
    }

    #[test]
    fn a_record_answers_only_for_the_package_it_was_made_for() {
        let (_home, store, stored) = store_with_object(b"archive");
        let sha1 = compute_sri_hash_sha1(b"archive");
        record(&store, &sha1, &stored).unwrap();

        for (name, version) in [
            ("another", VERSION),
            (NAME, "1.0.1"),
            ("@scope/pinned@1.0", "0"),
            ("@scope/pinne", "d@1.0.0"),
        ] {
            assert_eq!(
                store.checked_pin(name, version, &sha1),
                None,
                "{name} {version}"
            );
        }
        assert_eq!(checked(&store, &sha1), Some(stored));
    }

    #[test]
    fn a_record_whose_object_is_gone_names_nothing_and_is_removed() {
        let (_home, store, stored) = store_with_object(b"archive");
        let sha1 = compute_sri_hash_sha1(b"archive");
        record(&store, &sha1, &stored).unwrap();
        std::fs::remove_dir(store.paths().object_dir(&stored).unwrap()).unwrap();

        assert_eq!(checked(&store, &sha1), None);
        assert!(!store.checked_pin_path(&sha1).unwrap().exists());
    }

    #[test]
    fn a_sweep_removes_the_records_whose_objects_are_gone_and_no_others() {
        let (_home, store, stored) = store_with_object(b"archive");
        let (kept, gone) = (
            compute_sri_hash_sha1(b"archive"),
            compute_sri_hash_sha256(b"archive"),
        );
        let pruned = compute_sri_hash(b"pruned");
        std::fs::create_dir_all(store.paths().object_dir(&pruned).unwrap()).unwrap();
        assert_eq!(store.sweep_checked_pins().unwrap(), 0);
        record(&store, &kept, &stored).unwrap();
        record(&store, &gone, &pruned).unwrap();
        std::fs::remove_dir(store.paths().object_dir(&pruned).unwrap()).unwrap();

        assert_eq!(store.sweep_checked_pins().unwrap(), 1);

        assert_eq!(checked(&store, &kept), Some(stored));
        assert!(!store.checked_pin_path(&gone).unwrap().exists());
    }

    #[test]
    fn a_record_that_is_not_an_integrity_and_a_package_names_nothing() {
        let (_home, store, stored) = store_with_object(b"archive");
        let sha1 = compute_sri_hash_sha1(b"archive");
        record(&store, &sha1, &stored).unwrap();
        let path = store.checked_pin_path(&sha1).unwrap();
        for content in [
            String::new(),
            format!("{stored}\n"),
            format!("{stored}\n{NAME}@{VERSION}"),
            format!("{sha1}\n{NAME}@{VERSION}\n"),
            format!("{stored}\n{NAME}@{VERSION}\n{NAME}@{VERSION}\n"),
            format!("../../objects\n{NAME}@{VERSION}\n"),
        ] {
            std::fs::write(&path, &content).unwrap();
            assert_eq!(checked(&store, &sha1), None, "{content:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn records_are_this_users_alone_and_a_linked_directory_holds_none() {
        use std::os::unix::fs::PermissionsExt;
        let (home, store, stored) = store_with_object(b"archive");
        let sha1 = compute_sri_hash_sha1(b"archive");
        record(&store, &sha1, &stored).unwrap();
        let path = store.checked_pin_path(&sha1).unwrap();
        let directory = path.parent().unwrap();
        let mode = |path: &std::path::Path| path.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(directory), 0o700);
        assert_eq!(mode(&path), 0o600);

        let elsewhere = home.path().join("elsewhere");
        std::fs::rename(directory, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, directory).unwrap();

        assert_eq!(checked(&store, &sha1), None);
        assert!(record(&store, &sha1, &stored).is_err());
    }

    #[test]
    fn only_a_weaker_pin_and_a_sha512_object_are_recorded() {
        let (_home, store, stored) = store_with_object(b"archive");
        let sha1 = compute_sri_hash_sha1(b"archive");

        assert!(record(&store, &stored, &stored).is_err());
        assert!(record(&store, &sha1, &sha1).is_err());
        assert!(record(&store, "sha1-not base64", &stored).is_err());
    }

    #[test]
    fn sha384_and_multi_hash_sri_pins_roundtrip_in_checked_pins() {
        let (_home, store, stored) = store_with_object(b"archive");
        let sha384 = crate::compute_sri_hash_sha384(b"archive");
        let multi = format!("{} {stored}", compute_sri_hash_sha1(b"archive"));
        let multi_sha512_first = format!("{stored} {}", compute_sri_hash_sha1(b"archive"));

        record(&store, &sha384, &stored).unwrap();
        assert_eq!(checked(&store, &sha384), Some(stored.clone()));

        record(&store, &multi, &stored).unwrap();
        assert_eq!(checked(&store, &multi), Some(stored.clone()));

        record(&store, &multi_sha512_first, &stored).unwrap();
        assert_eq!(checked(&store, &multi_sha512_first), Some(stored));
    }
}
