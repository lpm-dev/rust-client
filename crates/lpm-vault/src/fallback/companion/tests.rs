use std::collections::{BTreeMap, HashMap};

use super::*;
use crate::fallback::tests::{force_file_vault, with_temp_vault_home};
use crate::storage_transaction::{DIRECTORY_SYNCS, with_vault_transaction};

const VAULT: &str = "proj";

fn marker_with_overrides() -> Vec<u8> {
    br#"{"schemaVersion":1,"vaultId":"proj","state":"active","features":{"overrides":{"version":1,"ifUnsupported":"refuse","kinds":["overrides"],"state":"active"}}}"#.to_vec()
}

fn overrides(set: &str) -> Vec<u8> {
    format!(
        r#"{{"schemaVersion":1,"vaultId":"proj","environments":{{"default":{{"set":{{{set}}},"unset":[]}}}}}}"#
    )
    .into_bytes()
}

fn marker_account() -> CompanionAccount {
    CompanionAccount::Marker {
        vault_id: VAULT.to_owned(),
    }
}

fn record(kind: &str, part: Option<u16>) -> CompanionAccount {
    CompanionAccount::Record {
        kind: kind.to_owned(),
        vault_id: VAULT.to_owned(),
        part,
    }
}

fn commit(mutations: Vec<Mutation>) {
    with_vault_transaction(|directory| FileCompanion::open(directory)?.commit(mutations))
        .expect("commit companion records");
}

fn write(account: CompanionAccount, value: Vec<u8>) -> Mutation {
    Mutation::Write {
        account,
        value: value.into(),
    }
}

/// Values written the way a client that doesn't record history writes
/// them, so these tests see only the companion records they plant.
fn seed_values() {
    with_vault_transaction(|directory| {
        let source = crate::history::Source::new(crate::history::Action::Set);
        let recording = crate::history::scope::begin(VAULT, &source);
        crate::fallback::write_all_environments_unlocked(
            directory,
            VAULT,
            &HashMap::from([(
                "default".to_owned(),
                HashMap::from([("TOKEN".to_owned(), "team".to_owned())]),
            )]),
            &recording,
        )?;
        crate::history::scope::forget(VAULT);
        Ok(())
    })
    .expect("write values");
}

fn vaults_path(home: &std::path::Path) -> std::path::PathBuf {
    home.join(".lpm").join("vaults")
}

#[test]
fn entry_names_stay_clear_of_windows_device_names_and_round_trip() {
    for (account, name) in [
        (marker_account(), "features"),
        (record("con", None), "record.con"),
        (record("nul", Some(0)), "record.nul.000"),
        (
            CompanionAccount::Staged {
                kind: "com1".to_owned(),
                vault_id: VAULT.to_owned(),
                part: Some(0xabc),
            },
            "staged.com1.abc",
        ),
    ] {
        assert_eq!(entry_name(&account), name);
        assert_eq!(parse_entry_name(VAULT, name), Some(account));
    }
    for invalid in [
        "con",
        "record.",
        "record.Con",
        "record.con.0",
        "record.con.ABC",
        "record.features",
        "staged.history.000.001",
        "other.thing",
    ] {
        assert_eq!(parse_entry_name(VAULT, invalid), None, "{invalid}");
    }
}

#[test]
fn sealed_entries_open_only_as_the_account_they_were_sealed_for() {
    let key = [9_u8; 32];
    let sealed = seal(&key, &record("overrides", None), b"secret").expect("seal");
    assert_eq!(
        open(&key, &record("overrides", None), sealed.clone()).expect("open"),
        b"secret"
    );
    assert!(open(&key, &record("notes", None), sealed.clone()).is_err());
    assert!(open(&[8_u8; 32], &record("overrides", None), sealed.clone()).is_err());
    let other_project = CompanionAccount::Record {
        kind: "overrides".to_owned(),
        vault_id: "other".to_owned(),
        part: None,
    };
    assert!(open(&key, &other_project, sealed).is_err());
}

#[test]
fn a_run_read_applies_overrides_from_the_file_store() {
    with_temp_vault_home(|_| {
        force_file_vault();
        seed_values();
        commit(vec![
            write(marker_account(), marker_with_overrides()),
            write(record("overrides", None), overrides(r#""TOKEN":"mine""#)),
        ]);

        let run = crate::try_get_run_environment_for_vault_id(VAULT, None).expect("run read");

        assert_eq!(run.values["TOKEN"], "team");
        assert_eq!(run.overrides.set["TOKEN"], "mine");
    });
}

#[test]
fn overrides_without_a_marker_fail_a_run_read_but_not_a_plain_read() {
    with_temp_vault_home(|_| {
        force_file_vault();
        seed_values();
        with_vault_transaction(|directory| {
            commit_unchecked(
                directory,
                VAULT,
                vec![write(record("overrides", None), overrides(r#""A":"1""#))],
            )
        })
        .expect("seed a markerless record");

        let error = crate::try_get_run_environment_for_vault_id(VAULT, None)
            .expect_err("markerless overrides are damage");
        assert!(error.contains("belongs to no feature"), "{error}");
        assert_eq!(
            crate::try_get_all_env_for_vault_id(VAULT, "default").expect("plain read")["TOKEN"],
            "team"
        );
    });
}

#[test]
fn one_run_read_loads_the_data_key_once() {
    with_temp_vault_home(|_| {
        force_file_vault();
        seed_values();
        commit(vec![
            write(marker_account(), marker_with_overrides()),
            write(record("overrides", None), overrides(r#""TOKEN":"mine""#)),
        ]);
        crate::fallback::DATA_KEY_LOADS.with(|loads| loads.set(0));

        crate::try_get_run_environment_for_vault_id(VAULT, None).expect("run read");

        assert_eq!(
            crate::fallback::DATA_KEY_LOADS.with(std::cell::Cell::get),
            1
        );
    });
}

#[test]
fn a_commit_syncs_each_changed_folder_once_and_leaves_no_journal() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        DIRECTORY_SYNCS.with(|syncs| syncs.borrow_mut().clear());

        commit(vec![
            write(marker_account(), marker_with_overrides()),
            write(record("overrides", None), overrides(r#""A":"1""#)),
        ]);

        let vaults = vaults_path(home);
        let folder = vaults.join(companion_folder_name(VAULT));
        let syncs = DIRECTORY_SYNCS.with(|syncs| syncs.borrow().clone());
        let stage_syncs = syncs
            .iter()
            .filter(|path| path.ends_with(stage_folder_name(VAULT)))
            .count();
        let folder_syncs = syncs.iter().filter(|path| **path == folder).count();
        let vaults_syncs = syncs.iter().filter(|path| **path == vaults).count();
        assert_eq!(
            (stage_syncs, folder_syncs, vaults_syncs),
            (1, 1, 3),
            "{syncs:?}"
        );
        assert!(!vaults.join(journal_name(VAULT)).exists());
        assert!(!vaults.join(stage_folder_name(VAULT)).exists());
    });
}

fn journal_path(home: &std::path::Path, vault_id: &str) -> std::path::PathBuf {
    vaults_path(home).join(journal_name(vault_id))
}

fn write_journal(home: &std::path::Path, journal: &FileJournal) {
    write_project_journal(home, VAULT, journal);
}

fn write_project_journal(home: &std::path::Path, vault_id: &str, journal: &FileJournal) {
    let path = journal_path(home, vault_id);
    std::fs::write(&path, serde_json::to_vec(journal).expect("encode journal"))
        .expect("write journal");
    set_owner_only(&path);
}

fn marker_of(vault_id: &str, features: &str) -> Vec<u8> {
    format!(
        r#"{{"schemaVersion":1,"vaultId":"{vault_id}","state":"active","features":{{{features}}}}}"#
    )
    .into_bytes()
}

const OVERRIDES_FEATURE: &str =
    r#""overrides":{"version":1,"ifUnsupported":"refuse","kinds":["overrides"],"state":"active"}"#;

fn set_owner_only(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn digest_of(path: &std::path::Path) -> Option<String> {
    std::fs::read(path).ok().map(|bytes| sha256_hex(&bytes))
}

#[test]
fn recovery_finishes_a_deletion_of_both_value_files_after_a_crash_between_them() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        let vaults = vaults_path(home);
        let digest_file = vaults.join(crate::fallback::vault_file_name(VAULT));
        let legacy_file = vaults.join(format!("{VAULT}.enc"));
        std::fs::copy(&digest_file, &legacy_file).expect("seed a legacy copy");
        set_owner_only(&legacy_file);
        let journal = FileJournal {
            schema_version: FILE_JOURNAL_SCHEMA_VERSION,
            transaction_id: "0123456789abcdef0123456789abcdef".to_owned(),
            operations: vec![
                FileOperation {
                    action: FileAction::Delete,
                    target: VAULT.to_owned(),
                    values_file: Some(ValuesFile::Digest),
                    before: digest_of(&digest_file),
                    after: None,
                },
                FileOperation {
                    action: FileAction::Delete,
                    target: VAULT.to_owned(),
                    values_file: Some(ValuesFile::Legacy),
                    before: digest_of(&legacy_file),
                    after: None,
                },
            ],
        };
        write_journal(home, &journal);
        std::fs::remove_file(&digest_file).expect("crash after the first removal");

        assert_eq!(
            crate::try_get_all_env_for_vault_id(VAULT, "default").expect("recovered read"),
            HashMap::new()
        );
        assert!(!legacy_file.exists(), "deleted values must not come back");
        assert!(!journal_path(home, VAULT).exists());
    });
}

#[test]
fn recovery_keeps_values_an_older_cli_rewrote_after_the_crash() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        let vaults = vaults_path(home);
        let digest_file = vaults.join(crate::fallback::vault_file_name(VAULT));
        let journal = FileJournal {
            schema_version: FILE_JOURNAL_SCHEMA_VERSION,
            transaction_id: "0123456789abcdef0123456789abcdee".to_owned(),
            operations: vec![FileOperation {
                action: FileAction::Delete,
                target: VAULT.to_owned(),
                values_file: Some(ValuesFile::Digest),
                before: Some("0".repeat(64)),
                after: None,
            }],
        };
        write_journal(home, &journal);

        assert_eq!(
            crate::try_get_all_env_for_vault_id(VAULT, "default").expect("recovered read")["TOKEN"],
            "team"
        );
        assert!(digest_file.exists());
    });
}

#[test]
fn recovery_fails_closed_when_a_companion_entry_changed_outside_the_journal() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        commit(vec![
            write(marker_account(), marker_with_overrides()),
            write(record("overrides", None), overrides(r#""A":"1""#)),
        ]);
        let journal = FileJournal {
            schema_version: FILE_JOURNAL_SCHEMA_VERSION,
            transaction_id: "0123456789abcdef0123456789abcded".to_owned(),
            operations: vec![FileOperation {
                action: FileAction::Delete,
                target: record("overrides", None).name(),
                values_file: None,
                before: Some("0".repeat(64)),
                after: None,
            }],
        };
        write_journal(home, &journal);

        let error = crate::try_get_all_env_for_vault_id(VAULT, "default")
            .expect_err("a foreign companion change is damage");
        assert!(error.contains("changed outside"), "{error}");
        assert!(journal_path(home, VAULT).exists());
    });
}

#[test]
fn recovery_replays_over_a_stray_record_it_doesnt_touch() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        commit(vec![
            write(
                marker_account(),
                br#"{"schemaVersion":1,"vaultId":"proj","state":"active","features":{"overrides":{"version":1,"ifUnsupported":"refuse","kinds":["overrides"],"state":"active"},"future":{"version":1,"ifUnsupported":"ignore","kinds":["future-kind"],"state":"active"}}}"#.to_vec(),
            ),
            write(record("overrides", None), overrides(r#""A":"1""#)),
            write(record("future-kind", None), b"stray".to_vec()),
        ]);
        with_vault_transaction(|directory| {
            commit_unchecked(
                directory,
                VAULT,
                vec![write(marker_account(), marker_with_overrides())],
            )
        })
        .expect("leave the future record without its feature");
        let folder = vaults_path(home).join(companion_folder_name(VAULT));
        let overrides_entry = folder.join(entry_name(&record("overrides", None)));
        let journal = FileJournal {
            schema_version: FILE_JOURNAL_SCHEMA_VERSION,
            transaction_id: "0123456789abcdef0123456789abcdec".to_owned(),
            operations: vec![FileOperation {
                action: FileAction::Delete,
                target: record("overrides", None).name(),
                values_file: None,
                before: digest_of(&overrides_entry),
                after: None,
            }],
        };
        write_journal(home, &journal);

        with_vault_transaction(|directory| {
            FileCompanion::open(directory)?
                .recover(VAULT)
                .map_err(RecoveryError::into_message)
        })
        .expect("damage the journal didn't cause doesn't block");

        assert!(!overrides_entry.exists());
        assert!(
            folder
                .join(entry_name(&record("future-kind", None)))
                .exists()
        );
        assert!(!journal_path(home, VAULT).exists());
    });
}

#[test]
fn stages_without_a_journal_are_swept() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        let stage = vaults_path(home).join(stage_folder_name(VAULT));
        std::fs::create_dir(&stage).expect("create stage folder");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&stage, std::fs::Permissions::from_mode(0o700))
                .expect("chmod");
        }
        std::fs::write(
            stage.join("0123456789abcdef0123456789abcdef.0"),
            b"left over",
        )
        .expect("write a stray stage");
        set_owner_only(&stage.join("0123456789abcdef0123456789abcdef.0"));

        crate::try_get_all_env_for_vault_id(VAULT, "default").expect("read after sweep");

        assert!(!stage.exists());
    });
}

#[test]
fn hostile_journals_are_refused() {
    let valid = FileOperation {
        action: FileAction::Delete,
        target: record("overrides", None).name(),
        values_file: None,
        before: None,
        after: None,
    };
    let journal = |operations: Vec<FileOperation>| FileJournal {
        schema_version: FILE_JOURNAL_SCHEMA_VERSION,
        transaction_id: "0123456789abcdef0123456789abcdef".to_owned(),
        operations,
    };
    let encode = |journal: &FileJournal| serde_json::to_vec(journal).expect("encode");
    assert!(FileJournal::parse(&encode(&journal(vec![valid.clone()])), VAULT).is_ok());

    let mut traversal = valid.clone();
    traversal.target = "../escape".to_owned();
    traversal.values_file = Some(ValuesFile::Legacy);
    let mut not_companion = valid.clone();
    not_companion.target = "__vault_project_index_marker__".to_owned();
    let mut bad_digest = valid.clone();
    bad_digest.before = Some("XYZ".to_owned());
    let mut replace_without_after = valid.clone();
    replace_without_after.action = FileAction::Replace;
    let mut another_project = valid.clone();
    another_project.target = CompanionAccount::Record {
        kind: "overrides".to_owned(),
        vault_id: "other".to_owned(),
        part: None,
    }
    .name();
    let mut another_projects_values = valid.clone();
    another_projects_values.target = "other".to_owned();
    another_projects_values.values_file = Some(ValuesFile::Digest);
    for operations in [
        vec![traversal],
        vec![not_companion],
        vec![another_project],
        vec![another_projects_values],
        vec![bad_digest],
        vec![replace_without_after],
        vec![valid.clone(), valid.clone()],
        vec![valid; MAX_TRANSACTION_OPERATIONS + 1],
        Vec::new(),
    ] {
        assert!(FileJournal::parse(&encode(&journal(operations)), VAULT).is_err());
    }
    let repeated = br#"{"schemaVersion":1,"schemaVersion":1,"transactionId":"0123456789abcdef0123456789abcdef","operations":[]}"#;
    assert!(FileJournal::parse(repeated, VAULT).is_err());
    assert!(FileJournal::parse(&vec![b' '; MAX_FILE_JOURNAL_BYTES + 1], VAULT).is_err());
}

#[test]
fn deleting_a_project_removes_its_companion_folder() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        commit(vec![
            write(marker_account(), marker_with_overrides()),
            write(record("overrides", None), overrides(r#""A":"1""#)),
        ]);

        crate::fallback::delete_vault_file(VAULT).expect("delete the project");

        assert!(
            !vaults_path(home)
                .join(companion_folder_name(VAULT))
                .exists()
        );
        assert!(
            !vaults_path(home)
                .join(crate::fallback::vault_file_name(VAULT))
                .exists()
        );
    });
}

#[test]
fn a_clean_values_write_syncs_one_folder_and_stages_nothing() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        DIRECTORY_SYNCS.with(|syncs| syncs.borrow_mut().clear());
        crate::fallback::DATA_KEY_LOADS.with(|loads| loads.set(0));

        seed_values();

        let syncs = DIRECTORY_SYNCS.with(|syncs| syncs.borrow().clone());
        assert_eq!(syncs, [vaults_path(home)]);
        assert!(!vaults_path(home).join(stage_folder_name(VAULT)).exists());
        assert_eq!(
            crate::fallback::DATA_KEY_LOADS.with(std::cell::Cell::get),
            1
        );
    });
}

#[test]
fn another_projects_stuck_journal_leaves_this_project_usable() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        let other = |part| CompanionAccount::Record {
            kind: "overrides".to_owned(),
            vault_id: "other".to_owned(),
            part,
        };
        commit(vec![
            write(
                CompanionAccount::Marker {
                    vault_id: "other".to_owned(),
                },
                marker_of("other", OVERRIDES_FEATURE),
            ),
            write(other(None), b"{}".to_vec()),
        ]);
        let journal = FileJournal {
            schema_version: FILE_JOURNAL_SCHEMA_VERSION,
            transaction_id: "0123456789abcdef0123456789abcde0".to_owned(),
            operations: vec![FileOperation {
                action: FileAction::Delete,
                target: other(None).name(),
                values_file: None,
                before: Some("0".repeat(64)),
                after: None,
            }],
        };
        write_project_journal(home, "other", &journal);

        assert_eq!(
            crate::try_get_all_env_for_vault_id(VAULT, "default")
                .expect("another project's journal doesn't block this one")["TOKEN"],
            "team"
        );
        let error = crate::try_get_all_env_for_vault_id("other", "default")
            .expect_err("the stuck project fails closed");
        assert!(error.contains("changed outside"), "{error}");
    });
}

#[test]
fn recovery_syncs_the_folder_of_a_change_that_reached_its_target_before_the_crash() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        commit(vec![
            write(marker_account(), marker_with_overrides()),
            write(record("overrides", None), overrides(r#""A":"1""#)),
        ]);
        let folder = vaults_path(home).join(companion_folder_name(VAULT));
        let entry = folder.join(entry_name(&record("overrides", None)));
        let journal = FileJournal {
            schema_version: FILE_JOURNAL_SCHEMA_VERSION,
            transaction_id: "0123456789abcdef0123456789abcde1".to_owned(),
            operations: vec![FileOperation {
                action: FileAction::Replace,
                target: record("overrides", None).name(),
                values_file: None,
                before: Some("1".repeat(64)),
                after: digest_of(&entry),
            }],
        };
        write_journal(home, &journal);
        DIRECTORY_SYNCS.with(|syncs| syncs.borrow_mut().clear());

        crate::try_get_all_env_for_vault_id(VAULT, "default").expect("recovered read");

        let syncs = DIRECTORY_SYNCS.with(|syncs| syncs.borrow().clone());
        assert!(syncs.contains(&folder), "{syncs:?}");
        assert!(!journal_path(home, VAULT).exists());
    });
}

#[test]
fn a_deletion_interrupted_at_any_step_never_leaves_values_without_their_companion_data() {
    // The first transaction deletes the digest and legacy values files, the
    // overrides record and the marker: a crash can come before or after any.
    for applied in 0..=4 {
        with_temp_vault_home(|home| {
            force_file_vault();
            seed_values();
            let vaults = vaults_path(home);
            std::fs::copy(
                vaults.join(crate::fallback::vault_file_name(VAULT)),
                vaults.join(format!("{VAULT}.enc")),
            )
            .expect("seed a legacy copy");
            set_owner_only(&vaults.join(format!("{VAULT}.enc")));
            commit(vec![
                write(marker_account(), marker_with_overrides()),
                write(record("overrides", None), overrides(r#""A":"1""#)),
            ]);
            CRASH_AFTER_CHANGES.with(|crash| crash.set(Some(applied)));

            crate::fallback::delete_vault_file(VAULT).expect_err("the simulated crash");

            assert_eq!(
                crate::try_get_all_env_for_vault_id(VAULT, "default").expect("recovered read"),
                HashMap::new(),
                "after {applied} changes, recovery finishes the deletion with the values"
            );
            assert!(
                !vaults.join(companion_folder_name(VAULT)).exists(),
                "{applied}"
            );
            assert!(!vaults.join(format!("{VAULT}.enc")).exists(), "{applied}");
            assert!(!journal_path(home, VAULT).exists(), "{applied}");
        });
    }
}

#[test]
fn a_commit_keeps_every_record_listed_by_a_feature() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        let error = with_vault_transaction(|directory| {
            FileCompanion::open(directory)?.commit(vec![write(
                record("overrides", None),
                overrides(r#""A":"1""#),
            )])
        })
        .expect_err("a record no feature lists");
        assert!(error.contains("without a feature that lists it"), "{error}");

        commit(vec![
            write(marker_account(), marker_with_overrides()),
            write(record("overrides", None), overrides(r#""A":"1""#)),
        ]);
        let error = with_vault_transaction(|directory| {
            FileCompanion::open(directory)?.commit(vec![Mutation::Delete {
                account: marker_account(),
            }])
        })
        .expect_err("a marker deletion that orphans its records");
        assert!(error.contains("would leave"), "{error}");
        assert!(
            vaults_path(home)
                .join(companion_folder_name(VAULT))
                .join(MARKER_ENTRY)
                .exists()
        );
    });
}

#[test]
fn an_oversized_entry_is_refused_by_its_size() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        commit(vec![
            write(marker_account(), marker_with_overrides()),
            write(record("overrides", None), overrides(r#""A":"1""#)),
        ]);
        let entry = vaults_path(home)
            .join(companion_folder_name(VAULT))
            .join(entry_name(&record("overrides", None)));
        std::fs::write(&entry, vec![0_u8; 2 * MAX_RECORD_BYTES]).expect("grow the entry");
        set_owner_only(&entry);

        let error = crate::try_get_run_environment_for_vault_id(VAULT, None)
            .expect_err("an entry larger than any record");
        assert!(error.contains("limit"), "{error}");
    });
}

#[test]
fn a_deletion_lists_its_records_a_bounded_number_of_times() {
    const PARTS: u16 = 256;
    with_temp_vault_home(|_| {
        force_file_vault();
        seed_values();
        commit(vec![write(
            marker_account(),
            marker_of(
                VAULT,
                r#""future":{"version":1,"ifUnsupported":"ignore","kinds":["future-log"],"state":"active"}"#,
            ),
        )]);
        for batch in 0..PARTS / 32 {
            commit(
                (batch * 32..(batch + 1) * 32)
                    .map(|part| write(record("future-log", Some(part)), b"x".to_vec()))
                    .collect(),
            );
        }
        crate::storage_transaction::ENTRIES_VISITED.with(|visited| visited.set(0));

        crate::fallback::delete_vault_file(VAULT).expect("delete the project");

        let visited = crate::storage_transaction::ENTRIES_VISITED.with(std::cell::Cell::get);
        assert!(visited < 3 * usize::from(PARTS), "{visited}");
    });
}

#[test]
fn one_run_read_recovers_once() {
    with_temp_vault_home(|_| {
        force_file_vault();
        seed_values();
        commit(vec![
            write(marker_account(), marker_with_overrides()),
            write(record("overrides", None), overrides(r#""TOKEN":"mine""#)),
        ]);
        RECOVERIES.with(|recoveries| recoveries.set(0));

        crate::try_get_run_environment_for_vault_id(VAULT, None).expect("run read");

        assert_eq!(RECOVERIES.with(std::cell::Cell::get), 1);
    });
}

fn review() -> CompanionReview {
    with_vault_transaction(|directory| review_companion_data_unlocked(directory, VAULT))
        .expect("a review")
}

fn repair(reviewed: &CompanionReview) -> Result<Vec<CompanionRepair>, String> {
    with_vault_transaction(|directory| repair_companion_data_unlocked(directory, VAULT, reviewed))
}

fn assert_discarded_with_values_kept(home: &std::path::Path) {
    assert!(!journal_path(home, VAULT).exists());
    assert!(!vaults_path(home).join(stage_folder_name(VAULT)).exists());
    assert!(
        !vaults_path(home)
            .join(companion_folder_name(VAULT))
            .exists()
    );
    assert_eq!(
        crate::try_get_run_environment_for_vault_id(VAULT, None)
            .expect("the project runs again")
            .values["TOKEN"],
        "team"
    );
}

#[test]
fn an_interrupted_change_that_cant_be_finished_is_repaired_by_a_discard() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        commit(vec![
            write(marker_account(), marker_with_overrides()),
            write(record("overrides", None), overrides(r#""A":"1""#)),
        ]);
        write_journal(
            home,
            &FileJournal {
                schema_version: FILE_JOURNAL_SCHEMA_VERSION,
                transaction_id: "0123456789abcdef0123456789abcde2".to_owned(),
                operations: vec![FileOperation {
                    action: FileAction::Delete,
                    target: record("overrides", None).name(),
                    values_file: None,
                    before: Some("0".repeat(64)),
                    after: None,
                }],
            },
        );
        let error = crate::try_get_run_environment_for_vault_id(VAULT, None)
            .expect_err("the stuck project fails closed");
        assert!(
            error.contains("an interrupted change can't be finished"),
            "{error}"
        );
        assert!(error.contains("lpm env repair"), "{error}");

        let reviewed = review();
        assert_eq!(reviewed.repairs(), [CompanionRepair::DiscardProject]);
        assert!(
            reviewed.problems[0]
                .description
                .contains("record \"overrides\" changed outside LPM"),
            "{reviewed:?}"
        );

        assert_eq!(
            repair(&reviewed).expect("the discard"),
            [CompanionRepair::DiscardProject]
        );
        assert_discarded_with_values_kept(home);
    });
}

#[test]
fn files_lpm_doesnt_write_and_an_unreadable_marker_are_repaired_by_a_discard() {
    for damage in ["stray", "unreadable marker"] {
        with_temp_vault_home(|home| {
            force_file_vault();
            seed_values();
            commit(vec![
                write(marker_account(), marker_with_overrides()),
                write(record("overrides", None), overrides(r#""A":"1""#)),
            ]);
            let folder = vaults_path(home).join(companion_folder_name(VAULT));
            let path = match damage {
                "stray" => folder.join("notes.txt"),
                _ => folder.join(MARKER_ENTRY),
            };
            std::fs::write(&path, b"not sealed by LPM").expect("damage the folder");
            set_owner_only(&path);

            let reviewed = review();
            assert_eq!(
                reviewed.repairs(),
                [CompanionRepair::DiscardProject],
                "{damage}"
            );
            repair(&reviewed).expect("the discard");
            assert_discarded_with_values_kept(home);
        });
    }
}

#[test]
fn an_invalid_marker_is_repaired_by_a_discard() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        commit(vec![
            write(marker_account(), marker_with_overrides()),
            write(record("overrides", None), overrides(r#""A":"1""#)),
        ]);
        with_vault_transaction(|directory| {
            commit_unchecked(
                directory,
                VAULT,
                vec![write(marker_account(), b"{}".to_vec())],
            )
        })
        .expect("seed an invalid marker");

        let reviewed = review();
        assert_eq!(reviewed.repairs(), [CompanionRepair::DiscardProject]);
        repair(&reviewed).expect("the discard");
        assert_discarded_with_values_kept(home);
    });
}

#[test]
fn a_healthy_project_has_nothing_to_review() {
    with_temp_vault_home(|_| {
        force_file_vault();
        seed_values();
        commit(vec![
            write(marker_account(), marker_with_overrides()),
            write(record("overrides", None), overrides(r#""A":"1""#)),
        ]);
        let reviewed = review();
        assert!(reviewed.problems.is_empty(), "{reviewed:?}");
        assert!(repair(&reviewed).expect("nothing to run").is_empty());
    });
}

#[test]
fn every_file_journal_fixture_validates_as_recorded() {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Fixture {
        vault_id: String,
        cases: Vec<Case>,
    }
    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        text: String,
        valid: bool,
    }
    let fixture: Fixture = serde_json::from_str(include_str!(
        "../../../../lpm-env-companion/tests/fixtures/file-journals.json"
    ))
    .expect("the file journal fixture decodes");
    for case in fixture.cases {
        let parsed = FileJournal::parse(case.text.as_bytes(), &fixture.vault_id);
        assert_eq!(parsed.is_ok(), case.valid, "{}: {parsed:?}", case.name);
    }
}

/// A companion entry a released client sealed on Linux or Windows keeps
/// opening. The expected bytes were computed independently, with OpenSSL
/// through Python's `cryptography`.
#[test]
fn companion_entry_from_a_released_client_still_opens() {
    let key: [u8; 32] = std::array::from_fn(|index| 0x60 + index as u8);
    let account = CompanionAccount::Marker {
        vault_id: "vault-kat".to_owned(),
    };
    assert_eq!(
        hex::encode(entry_associated_data(&account).unwrap()),
        "6c706d2d7661756c742d636f6d70616e696f6e0100225f5f7661756c745f66656174757265735f76315f5f3a646d4631624851746132463000097661756c742d6b6174"
    );
    let sealed = hex::decode("707172737475767778797a7b62d8779a021804a937840530c919931579da85275759c101cf9b3310e6129e2ee5a3a8c8ddbfa6fad482").unwrap();
    assert_eq!(
        open(&key, &account, sealed).unwrap(),
        br#"{"features":["companion"]}"#
    );
}

fn set_override(key: &str, value: &str) -> crate::companion::overrides::change::Edit {
    crate::companion::overrides::change::Edit::Set {
        environment: "default".to_owned(),
        key: key.to_owned(),
        value: zeroize::Zeroizing::new(value.to_owned()),
    }
}

fn change_overrides(
    edits: &[crate::companion::overrides::change::Edit],
) -> Result<crate::companion::overrides::change::ChangePlan, String> {
    with_vault_transaction(|directory| {
        change_overrides_unlocked(directory, VAULT, edits, crate::overrides::Expect::Nothing)
            .map(|(plan, _)| plan)
    })
}

fn read_overrides() -> Result<std::collections::BTreeMap<String, PersonalOverrides>, String> {
    with_vault_transaction(|directory| read_all_overrides_unlocked(directory, VAULT))
        .map(|(overrides, _, _)| overrides)
}

#[test]
fn override_changes_commit_the_record_with_its_marker_and_the_last_removal_leaves_no_folder() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        let created = change_overrides(&[
            set_override("API_URL", "mine"),
            crate::companion::overrides::change::Edit::Unset {
                environment: "default".to_owned(),
                key: "TOKEN".to_owned(),
            },
        ])
        .expect("set");
        assert!(created.activated);
        let read = read_overrides().expect("read");
        assert_eq!(read["default"].set["API_URL"], "mine");
        assert_eq!(read["default"].unset, ["TOKEN"]);
        let run = crate::try_get_run_environment_for_vault_id(VAULT, None).expect("run read");
        assert_eq!(run.overrides.set["API_URL"], "mine");
        assert!(!journal_path(home, VAULT).exists());

        change_overrides(&[crate::companion::overrides::change::Edit::ClearAll]).expect("clear");
        assert!(read_overrides().expect("read").is_empty());
        assert!(
            !vaults_path(home)
                .join(companion_folder_name(VAULT))
                .exists(),
            "a project without overrides is as it was before it had any"
        );
    });
}

#[test]
fn overrides_need_values_beside_them_in_the_file_store() {
    with_temp_vault_home(|home| {
        force_file_vault();
        let error = change_overrides(&[set_override("API_URL", "mine")]).expect_err("no values");
        assert!(error.contains("has no values on this computer"), "{error}");
        assert!(
            !vaults_path(home)
                .join(companion_folder_name(VAULT))
                .exists()
        );
    });
}

#[test]
fn an_override_change_interrupted_at_any_step_is_finished_by_the_next_operation() {
    // The first override writes the marker and the record: a crash can come
    // after either once the journal is committed.
    for applied in 1..=2 {
        with_temp_vault_home(|home| {
            force_file_vault();
            seed_values();
            CRASH_AFTER_CHANGES.with(|crash| crash.set(Some(applied)));

            change_overrides(&[set_override("API_URL", "mine")]).expect_err("the simulated crash");

            assert!(journal_path(home, VAULT).exists(), "{applied}");
            let read = read_overrides().expect("the next operation recovers");
            assert_eq!(read["default"].set["API_URL"], "mine", "{applied}");
            assert!(!journal_path(home, VAULT).exists(), "{applied}");
        });
    }
}

#[test]
fn a_committed_override_change_is_replayed_only_by_an_lpm_that_can_report_it() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        CRASH_AFTER_CHANGES.with(|crash| crash.set(Some(1)));
        change_overrides(&[set_override("API_URL", "mine")]).expect_err("the simulated crash");
        let not_a_marker = home.join("not-a-marker");
        std::fs::write(&not_a_marker, "").expect("a file where a marker would be");

        let refused = crate::override_marker::reporting_to(vec![not_a_marker], read_overrides)
            .expect_err("the replay couldn't be reported");

        assert!(crate::override_marker::describes(&refused), "{refused}");
        assert!(
            journal_path(home, VAULT).exists(),
            "the journal waits for an lpm that can report it"
        );
        assert_eq!(
            read_overrides().expect("the next operation recovers")["default"].set["API_URL"],
            "mine"
        );
    });
}

#[test]
fn a_committed_journal_of_values_alone_is_replayed_without_a_report() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        change_overrides(&[set_override("API_URL", "mine")]).expect("set");
        // Every journal a write takes changes companion records too, so this
        // one is committed by hand.
        CRASH_AFTER_CHANGES.with(|crash| crash.set(Some(0)));
        with_vault_transaction(|directory| {
            let json = crate::selected_environment::serialize(&HashMap::from([(
                "default".to_owned(),
                HashMap::from([("TOKEN".to_owned(), "replayed".to_owned())]),
            )]))?;
            let encrypted = zeroize::Zeroizing::new(
                crate::fallback::encrypt_with_store_unlocked(
                    directory,
                    VAULT,
                    &json,
                    &crate::fallback::KeyringNativeDataKeyStore,
                )?
                .into_bytes(),
            );
            FileCompanion::open(directory)?.commit_changes(
                VAULT,
                vec![FileChange::ReplaceValues(encrypted)],
                true,
            )
        })
        .expect_err("the simulated crash");
        assert!(
            journal_path(home, VAULT).exists(),
            "the crash left it committed"
        );
        let not_a_marker = home.join("not-a-marker");
        std::fs::write(&not_a_marker, "").expect("a file where a marker would be");

        let values = crate::override_marker::reporting_to(vec![not_a_marker], || {
            with_vault_transaction(|directory| {
                crate::fallback::read_all_environments_unlocked(directory, VAULT)
            })
        })
        .expect("a journal that changes values alone has nothing to report");

        assert_eq!(values.expect("values")["default"]["TOKEN"], "replayed");
        assert!(!journal_path(home, VAULT).exists());
    });
}

#[test]
fn a_journal_whose_folder_sync_failed_is_finished_before_the_next_read_in_the_same_lock() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        with_vault_transaction(|directory| {
            assert!(read_all_overrides_unlocked(directory, VAULT)?.0.is_empty());
            assert!(crate::companion::is_open(VAULT));
            crate::storage_transaction::FAIL_DIRECTORY_SYNC_OF
                .with(|failing| failing.set(Some("env file journal")));

            change_overrides_unlocked(
                directory,
                VAULT,
                &[set_override("API_URL", "mine")],
                crate::overrides::Expect::Nothing,
            )
            .expect_err("the journal's folder didn't sync");

            assert!(journal_path(home, VAULT).exists());
            assert!(
                !crate::companion::is_open(VAULT),
                "a journal that may be in place leaves the project to open again"
            );
            let (read, _, _) = read_all_overrides_unlocked(directory, VAULT)?;
            assert_eq!(read["default"].set["API_URL"], "mine");
            Ok(())
        })
        .expect("in one lock");
    });
}

#[test]
fn the_last_removal_needs_no_other_projects_records_in_the_file_store() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        change_overrides(&[set_override("API_URL", "mine")]).expect("set");
        // A sibling the service count can't read: a file where a folder goes.
        std::fs::write(vaults_path(home).join("broken.companion"), b"").expect("seed");

        change_overrides(&[crate::companion::overrides::change::Edit::ClearAll])
            .expect("the last removal reads only this project's records");
        assert!(read_overrides().expect("read").is_empty());
    });
}

#[test]
fn a_record_that_fails_to_decrypt_is_damage_with_the_way_to_repair_it() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        change_overrides(&[set_override("API_URL", "fixture-mine")]).expect("set");
        let entry = vaults_path(home)
            .join(companion_folder_name(VAULT))
            .join(entry_name(&record("overrides", None)));
        let mut sealed = std::fs::read(&entry).expect("the sealed record");
        let last = sealed.len() - 1;
        sealed[last] ^= 0xff;
        std::fs::write(&entry, sealed).expect("corrupt it");
        crate::companion::forget(VAULT);

        for error in [
            read_overrides().expect_err("damage refuses a read"),
            change_overrides(&[set_override("B", "2")]).expect_err("damage refuses a change"),
        ] {
            assert!(
                error.starts_with("This env project's newer data is damaged"),
                "{error}"
            );
        }
    });
}

#[test]
fn a_record_that_fails_to_decrypt_is_repaired_by_removing_its_feature_alone() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        change_overrides(&[set_override("API_URL", "fixture-mine")]).expect("set");
        let entry = vaults_path(home)
            .join(companion_folder_name(VAULT))
            .join(entry_name(&record("overrides", None)));
        let mut sealed = std::fs::read(&entry).expect("the sealed record");
        let last = sealed.len() - 1;
        sealed[last] ^= 0xff;
        std::fs::write(&entry, sealed).expect("corrupt it");
        crate::companion::forget(VAULT);

        let reviewed = review();

        assert_eq!(
            reviewed.repairs(),
            [CompanionRepair::RemoveFeature("overrides".to_owned())]
        );
        assert!(
            reviewed
                .problems
                .iter()
                .any(|problem| problem.description.contains("it can't be read")),
            "{reviewed:?}"
        );
        repair(&reviewed).expect("repaired");
        assert!(read_overrides().expect("readable again").is_empty());
        assert_eq!(
            crate::try_get_run_environment_for_vault_id(VAULT, None)
                .expect("the project runs")
                .values["TOKEN"],
            "team"
        );
    });
}

#[test]
fn a_record_past_the_size_a_record_may_have_is_repaired_by_removing_its_feature() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        change_overrides(&[set_override("API_URL", "fixture-mine")]).expect("set");
        let entry = vaults_path(home)
            .join(companion_folder_name(VAULT))
            .join(entry_name(&record("overrides", None)));
        std::fs::write(&entry, vec![0_u8; MAX_SEALED_ENTRY_BYTES as usize + 1])
            .expect("grow it past the cap");
        crate::companion::forget(VAULT);

        let reviewed = review();

        assert_eq!(
            reviewed.repairs(),
            [CompanionRepair::RemoveFeature("overrides".to_owned())]
        );
        assert!(
            reviewed
                .problems
                .iter()
                .any(|problem| problem.description.contains("it can't be read")),
            "{reviewed:?}"
        );
        repair(&reviewed).expect("repaired");
        assert!(read_overrides().expect("readable again").is_empty());
    });
}

#[test]
fn a_marker_past_the_size_one_may_have_is_repaired_by_a_discard() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        change_overrides(&[set_override("API_URL", "fixture-mine")]).expect("set");
        let entry = vaults_path(home)
            .join(companion_folder_name(VAULT))
            .join(entry_name(&marker_account()));
        std::fs::write(&entry, vec![0_u8; MAX_SEALED_ENTRY_BYTES as usize + 1])
            .expect("grow it past the cap");
        crate::companion::forget(VAULT);

        let reviewed = review();

        assert_eq!(reviewed.repairs(), [CompanionRepair::DiscardProject]);
        repair(&reviewed).expect("repaired");
        assert_discarded_with_values_kept(home);
    });
}

#[test]
fn an_ordinary_operation_reports_a_marker_past_its_size_as_damage() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        change_overrides(&[set_override("API_URL", "fixture-mine")]).expect("set");
        let entry = vaults_path(home)
            .join(companion_folder_name(VAULT))
            .join(entry_name(&marker_account()));
        std::fs::write(&entry, vec![0_u8; MAX_SEALED_ENTRY_BYTES as usize + 1])
            .expect("grow it past the cap");
        crate::companion::forget(VAULT);

        for failed in [
            read_overrides().map(drop),
            change_overrides(&[set_override("API_URL", "fixture-yours")]).map(drop),
            crate::try_get_run_environment_for_vault_id(VAULT, None).map(drop),
        ] {
            let error = failed.expect_err("damaged");
            assert!(
                crate::companion::gate::GateError::describes(&error),
                "the gate's damage, which names the repair: {error}"
            );
        }
    });
}

#[test]
fn a_record_left_without_values_is_never_applied_or_listed() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        change_overrides(&[set_override("API_URL", "fixture-mine")]).expect("set");
        std::fs::remove_file(vaults_path(home).join(ValuesFile::Digest.name(VAULT)))
            .expect("the values go");
        crate::companion::forget(VAULT);

        let run = crate::try_get_run_environment_for_vault_id(VAULT, None).expect("a run");
        assert!(run.overrides.set.is_empty() && run.overrides.unset.is_empty());
        let all = with_vault_transaction(|directory| {
            crate::fallback::read_all_run_environments_unlocked(directory, VAULT)
        })
        .expect("every environment");
        assert!(all.overrides.is_empty());
        assert!(read_overrides().expect("listed").is_empty());
    });
}

#[test]
fn a_list_and_a_run_identify_a_record_without_environments_alike() {
    with_temp_vault_home(|_| {
        force_file_vault();
        seed_values();
        commit(vec![
            write(marker_account(), marker_with_overrides()),
            write(
                record("overrides", None),
                br#"{"schemaVersion":1,"vaultId":"proj","environments":{}}"#.to_vec(),
            ),
        ]);
        crate::companion::forget(VAULT);

        let run = crate::try_get_run_environment_for_vault_id(VAULT, None)
            .expect("a run")
            .overrides_identity;
        let (listed, identity, _) =
            with_vault_transaction(|directory| read_all_overrides_unlocked(directory, VAULT))
                .expect("a list");

        assert!(listed.is_empty());
        assert!(run.is_some());
        assert_eq!(
            identity, run,
            "an lpm that lists them reports what the key holds"
        );
    });
}

#[test]
fn a_repair_review_never_reads_a_record_left_without_values() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        change_overrides(&[set_override("API_URL", "fixture-mine")]).expect("set");
        let entry = vaults_path(home)
            .join(companion_folder_name(VAULT))
            .join(entry_name(&record("overrides", None)));
        let mut sealed = std::fs::read(&entry).expect("the sealed record");
        let last = sealed.len() - 1;
        sealed[last] ^= 0xff;
        std::fs::write(&entry, sealed).expect("corrupt it");
        std::fs::remove_file(vaults_path(home).join(ValuesFile::Digest.name(VAULT)))
            .expect("the values go");
        crate::companion::forget(VAULT);

        let reviewed = review();

        assert!(reviewed.problems.is_empty(), "{reviewed:?}");
        assert!(reviewed.repairs().is_empty());
    });
}

#[test]
fn a_directory_or_link_where_the_values_go_never_counts_as_values() {
    let replacements: &[fn(&std::path::Path)] = &[
        |path| std::fs::create_dir(path).expect("a directory there"),
        #[cfg(unix)]
        |path| std::os::unix::fs::symlink("/dev/null", path).expect("a link there"),
    ];
    for replace in replacements {
        with_temp_vault_home(|home| {
            force_file_vault();
            seed_values();
            change_overrides(&[set_override("API_URL", "fixture-mine")]).expect("set");
            let values = vaults_path(home).join(ValuesFile::Digest.name(VAULT));
            std::fs::remove_file(&values).expect("the values go");
            replace(&values);
            crate::companion::forget(VAULT);

            let listed = read_overrides();

            assert!(
                listed.as_ref().is_ok_and(BTreeMap::is_empty) || listed.is_err(),
                "no values, no overrides: {listed:?}"
            );
        });
    }
}

#[test]
fn an_override_change_loads_the_data_key_once() {
    with_temp_vault_home(|_| {
        force_file_vault();
        seed_values();
        change_overrides(&[set_override("API_URL", "mine")]).expect("set");
        crate::companion::forget(VAULT);
        crate::fallback::DATA_KEY_LOADS.with(|loads| loads.set(0));

        change_overrides(&[set_override("API_URL", "yours")]).expect("replace");

        assert_eq!(
            crate::fallback::DATA_KEY_LOADS.with(std::cell::Cell::get),
            1
        );
    });
}

#[test]
fn removing_overrides_without_values_in_the_file_store_changes_nothing_and_says_so() {
    with_temp_vault_home(|home| {
        force_file_vault();
        let plan = change_overrides(&[crate::companion::overrides::change::Edit::Remove {
            environment: "default".to_owned(),
            key: "API_URL".to_owned(),
        }])
        .expect("nothing to remove");
        assert!(plan.mutations.is_empty());
        assert!(matches!(
            plan.effects[..],
            [crate::companion::overrides::change::Effect::Key { changed: false, .. }]
        ));
        assert!(
            !vaults_path(home)
                .join(companion_folder_name(VAULT))
                .exists()
        );
    });
}

#[test]
fn the_last_removal_interrupted_at_any_step_is_finished_by_the_next_operation() {
    // Deleting the record and the marker: a crash can come once the journal
    // is committed, before either, between them or after both.
    for applied in 0..=2 {
        with_temp_vault_home(|home| {
            force_file_vault();
            seed_values();
            change_overrides(&[set_override("API_URL", "mine")]).expect("set");
            CRASH_AFTER_CHANGES.with(|crash| crash.set(Some(applied)));

            change_overrides(&[crate::companion::overrides::change::Edit::ClearAll])
                .expect_err("the simulated crash");

            assert!(journal_path(home, VAULT).exists(), "{applied}");
            assert!(
                read_overrides()
                    .expect("the next operation recovers")
                    .is_empty(),
                "{applied}"
            );
            assert!(!journal_path(home, VAULT).exists(), "{applied}");
            assert!(
                !vaults_path(home)
                    .join(companion_folder_name(VAULT))
                    .exists(),
                "{applied}"
            );
        });
    }
}

#[test]
fn a_damaged_record_refuses_override_changes_in_the_file_store() {
    with_temp_vault_home(|_| {
        force_file_vault();
        seed_values();
        commit(vec![
            write(marker_account(), marker_with_overrides()),
            write(record("overrides", None), overrides(r#""A":"1""#)),
        ]);
        with_vault_transaction(|directory| {
            commit_unchecked(
                directory,
                VAULT,
                vec![write(record("overrides", None), b"{not json".to_vec())],
            )
        })
        .expect("damage the record");
        crate::companion::forget(VAULT);

        let error = change_overrides(&[set_override("B", "2")]).expect_err("damage refuses");
        assert!(
            error.starts_with("This env project's newer data is damaged"),
            "{error}"
        );
    });
}

#[test]
fn file_store_repair_never_discards_protection_record_on_unreadable_or_invalid_marker() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        let prot_bytes = crate::companion::protection::ProtectionRecord::empty(VAULT)
            .encode()
            .expect("encode protection");
        with_vault_transaction(|directory| {
            commit_unchecked(
                directory,
                VAULT,
                vec![
                    write(marker_account(), b"{corrupt marker".to_vec()),
                    write(record("protection", None), prot_bytes.clone()),
                ],
            )
        })
        .expect("seed invalid marker beside protection record");
        crate::companion::forget(VAULT);

        let reviewed = review();
        assert!(!reviewed.problems.is_empty());
        assert!(
            reviewed.repairs().is_empty(),
            "CLI repair must offer no discard when protection record is present: {reviewed:?}"
        );

        // Even an unreadable (corrupted ciphertext) marker beside a protection record
        // must map to no CLI repair, never DiscardProject.
        let marker_file = vaults_path(home)
            .join(companion_folder_name(VAULT))
            .join(entry_name(&marker_account()));
        std::fs::write(
            &marker_file,
            vec![0_u8; MAX_SEALED_ENTRY_BYTES as usize + 1],
        )
        .expect("corrupt marker past cap");
        crate::companion::forget(VAULT);

        let reviewed_unreadable = review();
        assert!(!reviewed_unreadable.problems.is_empty());
        assert!(
            reviewed_unreadable.repairs().is_empty(),
            "file store must not discard protection when marker is unreadable: {reviewed_unreadable:?}"
        );

        // Defense in depth: forcing a DiscardProject through run_repairs is refused
        // and leaves the protection record intact.
        let forced = CompanionReview::discard(VAULT, "forced".to_owned());
        let err = with_vault_transaction(|directory| {
            let mut companion = FileCompanion::open(directory)?;
            crate::companion::repair::run_repairs(&mut companion, VAULT, &forced)
        })
        .expect_err("run_repairs must refuse DiscardProject when protection is present");
        assert!(err.contains("LPM Vault"), "{err}");

        let still_there = with_vault_transaction(|directory| {
            let mut companion = FileCompanion::open(directory)?;
            companion.read(&record("protection", None))
        })
        .expect("read protection");
        assert_eq!(still_there, Some(prot_bytes));
    });
}

#[test]
fn file_store_repair_never_discards_marker_only_protected_project_with_strays_or_stuck_journal() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        let mut protected_marker = crate::companion::marker::Marker::empty(
            VAULT,
            crate::companion::marker::ProjectState::Active,
        );
        protected_marker.features.insert(
            crate::companion::protection::PROTECTION_FEATURE.to_owned(),
            crate::companion::protection::protected_feature_entry(),
        );
        let marker_bytes = protected_marker.encode().expect("encode protected marker");
        with_vault_transaction(|directory| {
            commit_unchecked(
                directory,
                VAULT,
                vec![write(marker_account(), marker_bytes.clone())],
            )
        })
        .expect("seed protected marker without protection record");
        crate::companion::forget(VAULT);

        // (a) Active protected marker with missing record.protection + stray file -> no discard!
        let stray = vaults_path(home)
            .join(companion_folder_name(VAULT))
            .join(".DS_Store");
        std::fs::write(&stray, b"stray").expect("write stray");
        let reviewed_stray = review();
        assert!(!reviewed_stray.problems.is_empty());
        assert!(
            reviewed_stray.repairs().is_empty(),
            "stray file beside marker-only protected project must not offer DiscardProject: {reviewed_stray:?}"
        );
        std::fs::remove_file(&stray).expect("remove stray");

        // (b) Corrupt stuck .journal beside marker-only protected project -> no discard!
        let stuck_journal = journal_path(home, VAULT);
        std::fs::write(&stuck_journal, b"{not valid journal").expect("corrupt journal");
        set_owner_only(&stuck_journal);
        crate::companion::forget(VAULT);
        let reviewed_stuck = review();
        assert!(!reviewed_stuck.problems.is_empty());
        assert!(
            reviewed_stuck.repairs().is_empty(),
            "stuck journal beside marker-only protected project must not offer DiscardProject: {reviewed_stuck:?}"
        );

        // Defense in depth: discard_project itself refuses when the marker declares protected.
        let err = with_vault_transaction(|directory| {
            let mut companion = FileCompanion::open(directory)?;
            companion.discard_project(VAULT)
        })
        .expect_err("discard_project must refuse protected marker");
        assert!(err.contains("LPM Vault"), "{err}");

        std::fs::remove_file(journal_path(home, VAULT)).expect("remove corrupt journal");
        let still_there = with_vault_transaction(|directory| {
            let mut companion = FileCompanion::open(directory)?;
            companion.read(&marker_account())
        })
        .expect("read marker");
        assert_eq!(still_there, Some(marker_bytes));
    });
}

#[test]
fn file_store_review_reports_corrupted_protection_ciphertext_as_unrepairable_damage() {
    with_temp_vault_home(|home| {
        force_file_vault();
        seed_values();
        let mut protected_marker = crate::companion::marker::Marker::empty(
            VAULT,
            crate::companion::marker::ProjectState::Active,
        );
        protected_marker.features.insert(
            crate::companion::protection::PROTECTION_FEATURE.to_owned(),
            crate::companion::protection::protected_feature_entry(),
        );
        let marker_bytes = protected_marker.encode().expect("encode marker");
        let prot_bytes = crate::companion::protection::ProtectionRecord::empty(VAULT)
            .encode()
            .expect("encode protection");
        with_vault_transaction(|directory| {
            commit_unchecked(
                directory,
                VAULT,
                vec![
                    write(marker_account(), marker_bytes),
                    write(record("protection", None), prot_bytes),
                ],
            )
        })
        .expect("seed protected project");

        // Corrupt the sealed protection file ciphertext.
        let prot_file = vaults_path(home)
            .join(companion_folder_name(VAULT))
            .join(entry_name(&record("protection", None)));
        let mut sealed = std::fs::read(&prot_file).expect("read sealed protection");
        let last = sealed.len() - 1;
        sealed[last] ^= 0xff;
        std::fs::write(&prot_file, sealed).expect("write corrupted protection");
        crate::companion::forget(VAULT);

        let reviewed = review();
        assert_eq!(reviewed.problems.len(), 1);
        assert!(reviewed.problems[0].repair.is_none());
        assert!(reviewed.repairs().is_empty());

        // Without values, `read_protection_beside_values` skips reading the orphaned record.
        let values_file = vaults_path(home).join(crate::fallback::vault_file_name(VAULT));
        std::fs::remove_file(&values_file).expect("remove values file");
        let beside = with_vault_transaction(|directory| {
            let mut companion = FileCompanion::open(directory)?;
            companion.read_protection_beside_values(VAULT)
        })
        .expect("read beside absent values");
        assert!(beside.is_none());
    });
}

#[test]
fn marker_protection_probe_distinguishes_unprotected_protected_and_damaged_without_reading_values()
{
    with_temp_vault_home(|home| {
        force_file_vault();
        let absent = with_vault_transaction(|directory| {
            Ok(read_marker_protection_unlocked(directory, VAULT))
        })
        .expect("probe absent");
        assert_eq!(absent, crate::ProjectMarkerProtection::Unprotected);

        let plain_marker = crate::companion::marker::Marker::empty(
            VAULT,
            crate::companion::marker::ProjectState::Active,
        )
        .encode()
        .expect("encode plain marker");
        with_vault_transaction(|directory| {
            commit_unchecked(
                directory,
                VAULT,
                vec![write(marker_account(), plain_marker)],
            )
        })
        .expect("seed plain marker");
        let plain = with_vault_transaction(|directory| {
            Ok(read_marker_protection_unlocked(directory, VAULT))
        })
        .expect("probe plain");
        assert_eq!(plain, crate::ProjectMarkerProtection::Unprotected);

        let mut protected_marker = crate::companion::marker::Marker::empty(
            VAULT,
            crate::companion::marker::ProjectState::Active,
        );
        protected_marker.features.insert(
            crate::companion::protection::PROTECTION_FEATURE.to_owned(),
            crate::companion::protection::protected_feature_entry(),
        );
        let protected_bytes = protected_marker.encode().expect("encode protected marker");
        with_vault_transaction(|directory| {
            commit_unchecked(
                directory,
                VAULT,
                vec![write(marker_account(), protected_bytes)],
            )
        })
        .expect("seed protected marker");
        let protected = with_vault_transaction(|directory| {
            Ok(read_marker_protection_unlocked(directory, VAULT))
        })
        .expect("probe protected");
        assert_eq!(protected, crate::ProjectMarkerProtection::Protected);

        let marker_file = vaults_path(home)
            .join(companion_folder_name(VAULT))
            .join(entry_name(&marker_account()));
        std::fs::write(&marker_file, b"corrupt-marker-bytes").expect("corrupt marker");
        let damaged = with_vault_transaction(|directory| {
            Ok(read_marker_protection_unlocked(directory, VAULT))
        })
        .expect("probe damaged");
        assert!(matches!(
            damaged,
            crate::ProjectMarkerProtection::Damaged(_)
        ));
    });
}

#[test]
fn readonly_marker_probe_never_creates_vaults_dir_and_fails_closed_on_pending_journal() {
    with_temp_vault_home(|home| {
        force_file_vault();
        assert!(!vaults_path(home).exists());
        assert_eq!(
            read_marker_protection_readonly(VAULT),
            crate::ProjectMarkerProtection::Unprotected
        );
        assert!(
            !vaults_path(home).exists(),
            "read-only marker probe must never create the vaults directory"
        );

        // An unfinished companion journal must fail closed so an interrupted
        // enable-protection commit never reads as unprotected.
        std::fs::create_dir_all(vaults_path(home)).expect("create vaults dir");
        std::fs::write(journal_path(home, VAULT), b"{}").expect("write pending journal");
        assert!(matches!(
            read_marker_protection_readonly(VAULT),
            crate::ProjectMarkerProtection::Damaged(_)
        ));
    });
}

#[test]
fn file_brokered_detection_uses_protected_feature_kind_and_entry_existence_without_decrypting() {
    with_temp_vault_home(|home| {
        force_file_vault();
        let mut protected_marker = crate::companion::marker::Marker::empty(
            VAULT,
            crate::companion::marker::ProjectState::Active,
        );
        protected_marker.features.insert(
            crate::companion::protection::PROTECTION_FEATURE.to_owned(),
            crate::companion::protection::protected_feature_entry(),
        );
        let plain_marker = crate::companion::marker::Marker::empty(
            VAULT,
            crate::companion::marker::ProjectState::Active,
        );

        // Absent brokered record -> None on both plain and protected markers.
        let (plain_absent, protected_absent) = with_vault_transaction(|directory| {
            let mut companion = FileCompanion::open(directory)?;
            Ok((
                read_brokered_unlocked(&mut companion, Some(&plain_marker), VAULT).is_present(),
                read_brokered_unlocked(&mut companion, Some(&protected_marker), VAULT).is_present(),
            ))
        })
        .expect("check absent");
        assert!(!plain_absent);
        assert!(!protected_absent);

        // Present (even non-decryptable/raw) brokered file -> FailClosed (is_present() == true)
        // for BOTH protected and plain markers (unlisted brokered record fails closed).
        let folder = vaults_path(home).join(companion_folder_name(VAULT));
        std::fs::create_dir_all(&folder).expect("create companion folder");
        let brokered_acct = crate::companion::protection::brokered_account(VAULT);
        std::fs::write(folder.join(entry_name(&brokered_acct)), b"not-even-sealed")
            .expect("seed brokered file");

        let (plain_present, protected_present) = with_vault_transaction(|directory| {
            let mut companion = FileCompanion::open(directory)?;
            Ok((
                read_brokered_unlocked(&mut companion, Some(&plain_marker), VAULT).is_present(),
                read_brokered_unlocked(&mut companion, Some(&protected_marker), VAULT).is_present(),
            ))
        })
        .expect("check present");
        assert!(
            plain_present,
            "unlisted brokered companion entry without protecting marker must fail closed"
        );
        assert!(
            protected_present,
            "protected marker + present brokered companion entry must report is_present() == true"
        );
    });
}

#[test]
fn readonly_marker_probe_with_existing_marker_never_populates_scoped_data_key() {
    with_temp_vault_home(|_home| {
        force_file_vault();
        let mut protected_marker = crate::companion::marker::Marker::empty(
            VAULT,
            crate::companion::marker::ProjectState::Active,
        );
        protected_marker.features.insert(
            crate::companion::protection::PROTECTION_FEATURE.to_owned(),
            crate::companion::protection::protected_feature_entry(),
        );
        let protected_bytes = protected_marker.encode().expect("encode protected marker");
        with_vault_transaction(|directory| {
            commit_unchecked(
                directory,
                VAULT,
                vec![write(marker_account(), protected_bytes)],
            )
        })
        .expect("seed protected marker");

        // Ensure thread-local SCOPED_DATA_KEY is clear before the unlocked probe.
        assert!(
            crate::fallback::SCOPED_DATA_KEY
                .with(std::cell::Cell::get)
                .is_none()
        );
        let state = read_marker_protection_readonly(VAULT);
        assert_eq!(state, crate::ProjectMarkerProtection::Protected);
        assert!(
            crate::fallback::SCOPED_DATA_KEY
                .with(std::cell::Cell::get)
                .is_none(),
            "read-only marker probe must not populate or leak thread-local SCOPED_DATA_KEY"
        );
    });
}

#[test]
fn exclude_read_falls_back_to_default_when_named_environment_is_empty() {
    with_temp_vault_home(|home| {
        force_file_vault();
        let project = home.join("exclude-empty-env-proj");
        std::fs::create_dir_all(&project).expect("create project dir");
        std::fs::write(
            project.join("lpm.json"),
            format!(r#"{{"vault":"{VAULT}"}}"#),
        )
        .expect("write lpm.json");

        let source = crate::history::Source::new(crate::history::Action::Set);
        crate::set_env(
            &project,
            "default",
            &[("SHARED_KEY", "from-default")],
            &source,
        )
        .expect("set default");
        crate::set_env(&project, "staging", &[("TEMP_KEY", "temp")], &source).expect("set staging");
        crate::delete_env(&project, "staging", &["TEMP_KEY"], &source).expect("unset staging");

        let (values, protection) =
            crate::try_get_all_env_excluding_overrides(&project, Some("staging"))
                .expect("exclude read");
        assert_eq!(protection, crate::EffectiveProtection::Unprotected);
        assert_eq!(
            values.get("SHARED_KEY").map(String::as_str),
            Some("from-default"),
            "empty named environment must fall back to default on Exclude path"
        );
    });
}

#[test]
fn any_project_protected_readonly_detects_marker_protection_record_corrupt_marker_and_pending_journal()
 {
    with_temp_vault_home(|home| {
        force_file_vault();
        let project = home.join("probe-proj");
        std::fs::create_dir_all(&project).expect("create project dir");
        std::fs::write(
            project.join("lpm.json"),
            format!(r#"{{"vault":"{VAULT}"}}"#),
        )
        .expect("write lpm.json");

        let source = crate::history::Source::new(crate::history::Action::Set);
        crate::set_env(&project, "default", &[("TOKEN", "plain")], &source).expect("set env");
        change_overrides(&[set_override("API_URL", "mine")]).expect("set override");

        // Unprotected project with overrides -> Ok(false).
        assert!(!any_project_protected_readonly().expect("unprotected with overrides"));

        // Pending `.journal` file -> fails closed to Ok(true).
        let journal = journal_path(home, VAULT);
        std::fs::write(&journal, b"{pending-journal}").expect("plant journal");
        assert!(any_project_protected_readonly().expect("pending journal fails closed"));
        std::fs::remove_file(&journal).expect("remove journal");

        // `record.protection` without marker (marker-loss window) -> Ok(true).
        let folder = vaults_path(home).join(companion_folder_name(VAULT));
        let prot_file = folder.join(entry_name(
            &crate::companion::protection::protection_account(VAULT),
        ));
        std::fs::write(&prot_file, b"sealed-protection-placeholder")
            .expect("plant protection record");
        assert!(any_project_protected_readonly().expect("unlisted protection record"));
        std::fs::remove_file(&prot_file).expect("remove protection record");

        // Marker present with `protected` feature and no `protection` record -> Ok(true).
        let mut protected_marker = crate::companion::marker::Marker::empty(
            VAULT,
            crate::companion::marker::ProjectState::Active,
        );
        protected_marker.features.insert(
            crate::companion::protection::PROTECTION_FEATURE.to_owned(),
            crate::companion::protection::protected_feature_entry(),
        );
        let protected_bytes = protected_marker.encode().expect("encode marker");
        with_vault_transaction(|directory| {
            commit_unchecked(
                directory,
                VAULT,
                vec![write(marker_account(), protected_bytes)],
            )
        })
        .expect("write protected marker");
        assert!(any_project_protected_readonly().expect("protected marker without record"));

        // Corrupt marker file -> fails closed to Ok(true).
        let marker_file = folder.join(entry_name(&marker_account()));
        std::fs::write(&marker_file, b"corrupt-marker-bytes").expect("corrupt marker");
        assert!(any_project_protected_readonly().expect("corrupt marker fails closed"));
    });
}

#[test]
fn unprotected_copy_environment_succeeds_even_with_damaged_overrides_record() {
    with_temp_vault_home(|home| {
        force_file_vault();
        let project = home.join("copy-damaged-ov");
        std::fs::create_dir_all(&project).expect("create project dir");
        std::fs::write(
            project.join("lpm.json"),
            format!(r#"{{"vault":"{VAULT}"}}"#),
        )
        .expect("write lpm.json");

        let source = crate::history::Source::new(crate::history::Action::Set);
        crate::set_env(&project, "default", &[("APP_NAME", "demo")], &source).expect("set env");
        change_overrides(&[set_override("API_URL", "mine")]).expect("set override");

        // Corrupt the overrides record on an unprotected project.
        let entry = vaults_path(home)
            .join(companion_folder_name(VAULT))
            .join(entry_name(&record("overrides", None)));
        let mut sealed = std::fs::read(&entry).expect("read sealed overrides");
        let last = sealed.len() - 1;
        sealed[last] ^= 0xff;
        std::fs::write(&entry, sealed).expect("corrupt overrides");
        crate::companion::forget(VAULT);

        let copied = crate::copy_environment(&project, "default", "staging", true, &source)
            .expect("unprotected env copy must not require clean overrides")
            .expect("source environment exists");
        assert_eq!(copied.copied, 1);
        assert_eq!(
            crate::try_get_env(&project, "staging", "APP_NAME").expect("read copied"),
            Some("demo".to_owned())
        );
    });
}

#[test]
fn any_project_protected_readonly_allows_deleted_unprotected_folders_and_orphan_brokered_fails_closed()
 {
    with_temp_vault_home(|home| {
        force_file_vault();
        let project = home.join("deleted-unprotected-proj");
        std::fs::create_dir_all(&project).expect("create project dir");
        std::fs::write(
            project.join("lpm.json"),
            format!(r#"{{"vault":"{VAULT}"}}"#),
        )
        .expect("write lpm.json");

        let source = crate::history::Source::new(crate::history::Action::Set);
        crate::set_env(&project, "default", &[("TOKEN", "plain")], &source).expect("set env");
        assert!(!any_project_protected_readonly().expect("unprotected present"));

        // Removing the linked project folder must NOT make an unprotected project look protected.
        std::fs::remove_dir_all(&project).expect("delete project folder");
        assert!(
            !any_project_protected_readonly().expect("unprotected with deleted folder"),
            "deleted unprotected project folder must not block env pair"
        );

        // Even with a legacy pre-vaultId `.links` file pointing to a gone folder,
        // an unprotected folder without `record.protection` / `record.brokered` / `.journal`
        // must not falsely report hiding enabled.
        let vault_file = crate::fallback::vault_file_name(VAULT);
        let digest = vault_file.trim_end_matches(".vault");
        let links_file = vaults_path(home).join(format!("{digest}.links"));
        std::fs::write(
            &links_file,
            br#"{"schemaVersion":1,"folders":["/nonexistent/deleted-repo"]}"#,
        )
        .expect("write legacy links");
        assert!(
            !any_project_protected_readonly().expect("legacy links without vaultId"),
            "legacy .links pointing at a deleted unprotected folder must not block env pair"
        );

        // Corrupting `{digest}.links` next to a companion folder that has a
        // marker must fail closed rather than silently swallowing the parse error.
        let folder = vaults_path(home).join(companion_folder_name(VAULT));
        std::fs::create_dir_all(&folder).expect("ensure companion folder");
        let plain_marker = crate::companion::marker::Marker::empty(
            VAULT,
            crate::companion::marker::ProjectState::Active,
        );
        let plain_bytes = plain_marker.encode().expect("encode plain marker");
        with_vault_transaction(|dir| {
            commit_unchecked(dir, VAULT, vec![write(marker_account(), plain_bytes)])
        })
        .expect("seed plain marker");
        std::fs::write(&links_file, b"{corrupt-links-json").expect("corrupt links file");
        assert!(
            any_project_protected_readonly().expect("corrupt links fails closed"),
            "corrupt .links file must fail closed on any_project_protected_readonly"
        );
        // A `.links` file whose explicit `vaultId` does not hash to the
        // companion folder's digest must also fail closed.
        std::fs::write(
            &links_file,
            br#"{"schemaVersion":1,"vaultId":"mismatched-other-vault","folders":[]}"#,
        )
        .expect("write mismatched vaultId links");
        assert!(
            any_project_protected_readonly().expect("mismatched vaultId fails closed"),
            "mismatched vaultId in .links must fail closed on any_project_protected_readonly"
        );
        std::fs::write(
            &links_file,
            br#"{"schemaVersion":1,"folders":["/nonexistent/deleted-repo"]}"#,
        )
        .expect("restore legacy links");
        assert!(
            !any_project_protected_readonly().expect("restored legacy links"),
            "restored legacy .links pointing at a deleted unprotected folder must pass"
        );

        // Planting ONLY an orphaned `record.brokered` (without marker or `record.protection`)
        // must fail closed on protection reads, brokered reads, and values writes.
        let brokered_file = folder.join(BROKERED_ENTRY);
        std::fs::write(&brokered_file, b"sealed-brokered-orphan").expect("plant orphan brokered");
        assert!(any_project_protected_readonly().expect("orphan brokered detected"));
        let prot = with_vault_transaction(|dir| read_effective_protection_unlocked(dir, VAULT))
            .expect("read effective protection");
        assert!(
            matches!(prot, crate::EffectiveProtection::FailClosed { .. }),
            "orphan brokered record must fail closed on read: {prot:?}"
        );
        let write_err = with_vault_transaction(|dir| {
            let brokered = read_brokered_for_write_unlocked(dir, VAULT)?;
            crate::check_environments_against_brokered(
                &brokered,
                &HashMap::from([(
                    "default".to_owned(),
                    HashMap::from([("TOKEN".to_owned(), "overwrite".to_owned())]),
                )]),
            )
        })
        .expect_err("orphan brokered record must refuse writes");
        assert!(write_err.contains("brokered"), "{write_err}");

        // Active `brokered` feature marker with missing mirror record must fail closed.
        std::fs::remove_file(&brokered_file).expect("remove orphan brokered");
        let mut brokered_marker = crate::companion::marker::Marker::empty(
            VAULT,
            crate::companion::marker::ProjectState::Active,
        );
        brokered_marker.features.insert(
            crate::companion::protection::PROTECTION_FEATURE.to_owned(),
            crate::companion::protection::protected_feature_entry(),
        );
        brokered_marker.features.insert(
            crate::companion::brokered::BROKERED_FEATURE.to_owned(),
            crate::companion::brokered::brokered_feature_entry(),
        );
        let missing_mirror = with_vault_transaction(|dir| {
            let mut companion = FileCompanion::open(dir)?;
            Ok(read_brokered_unlocked(
                &mut companion,
                Some(&brokered_marker),
                VAULT,
            ))
        })
        .expect("read brokered");
        assert!(
            matches!(missing_mirror, crate::EffectiveBrokered::FailClosed { .. }),
            "active brokered feature with missing mirror must fail closed: {missing_mirror:?}"
        );
    });
}

#[test]
fn try_get_all_environments_with_protection_reports_override_access_when_protected() {
    with_temp_vault_home(|home| {
        force_file_vault();
        let project = home.join("protected-report-proj");
        std::fs::create_dir_all(&project).expect("create project dir");
        std::fs::write(
            project.join("lpm.json"),
            format!(r#"{{"vault":"{VAULT}"}}"#),
        )
        .expect("write lpm.json");

        let source = crate::history::Source::new(crate::history::Action::Set);
        crate::set_env(&project, "default", &[("API_KEY", "secret-val")], &source)
            .expect("set env");

        // Unprotected read must not report override access.
        let marker_unprotected = tempfile::tempdir().expect("marker dir");
        let stored_unprotected = crate::override_marker::reporting_to(
            vec![marker_unprotected.path().to_path_buf()],
            || crate::try_get_all_environments_with_protection(&project),
        )
        .expect("unprotected read");
        assert!(!stored_unprotected.protection.is_protected());
        assert_eq!(
            std::fs::read_dir(marker_unprotected.path())
                .expect("read marker dir")
                .count(),
            0,
            "unprotected read must not emit override marker entries"
        );

        // Enable protection and verify protected read reports HMAC-keyed override access.
        let mut protected_marker = crate::companion::marker::Marker::empty(
            VAULT,
            crate::companion::marker::ProjectState::Active,
        );
        protected_marker.features.insert(
            crate::companion::protection::PROTECTION_FEATURE.to_owned(),
            crate::companion::protection::protected_feature_entry(),
        );
        let protection_record = crate::ProtectionRecord::empty(VAULT);
        let marker_bytes = protected_marker.encode().expect("encode marker");
        let prot_bytes = protection_record.encode().expect("encode protection");
        with_vault_transaction(|dir| {
            commit_unchecked(
                dir,
                VAULT,
                vec![
                    write(marker_account(), marker_bytes),
                    write(
                        crate::companion::protection::protection_account(VAULT),
                        prot_bytes,
                    ),
                ],
            )
        })
        .expect("seed protection");

        let marker_protected = tempfile::tempdir().expect("marker dir");
        let stored_protected = crate::override_marker::reporting_to(
            vec![marker_protected.path().to_path_buf()],
            || crate::try_get_all_environments_with_protection(&project),
        )
        .expect("protected read");
        assert!(stored_protected.protection.is_protected());
        assert_eq!(
            std::fs::read_dir(marker_protected.path())
                .expect("read marker dir")
                .count(),
            1,
            "protected read that loads overrides for taint must report override access"
        );
    });
}

#[test]
fn copy_environment_with_schema_secrets_reports_override_access_without_deadlocking_on_cold_hmac_key()
 {
    with_temp_vault_home(|home| {
        force_file_vault();
        let project = home.join("copy-deadlock-proj");
        std::fs::create_dir_all(&project).expect("create project dir");
        std::fs::write(
            project.join("lpm.json"),
            format!(r#"{{"vault":"{VAULT}"}}"#),
        )
        .expect("write lpm.json");

        let source = crate::history::Source::new(crate::history::Action::Set);
        crate::set_env(&project, "default", &[("PUB", "public-val")], &source)
            .expect("seed default");

        let mut protected_marker = crate::companion::marker::Marker::empty(
            VAULT,
            crate::companion::marker::ProjectState::Active,
        );
        protected_marker.features.insert(
            crate::companion::protection::PROTECTION_FEATURE.to_owned(),
            crate::companion::protection::protected_feature_entry(),
        );
        let mut protection_record = crate::ProtectionRecord::empty(VAULT);
        protection_record
            .public
            .entry("default".to_owned())
            .or_default()
            .insert("PUB".to_owned());
        protection_record
            .public
            .entry("staging".to_owned())
            .or_default()
            .insert("PUB".to_owned());
        let marker_bytes = protected_marker.encode().expect("encode marker");
        let prot_bytes = protection_record.encode().expect("encode protection");
        with_vault_transaction(|dir| {
            commit_unchecked(
                dir,
                VAULT,
                vec![
                    write(marker_account(), marker_bytes),
                    write(
                        crate::companion::protection::protection_account(VAULT),
                        prot_bytes,
                    ),
                ],
            )
        })
        .expect("seed protection");

        // Clear the process cache so reporting must read/create the cache HMAC
        // key from storage inside the same vault transaction.
        crate::protection_records::invalidate_cached_hmac_key_for_scope();

        let marker_dir = tempfile::tempdir().expect("marker dir");
        let marker_path = marker_dir.path().to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let result = crate::override_marker::reporting_to(vec![marker_path], || {
                crate::copy_environment_with_schema_secrets(
                    &project,
                    "default",
                    "staging",
                    true,
                    &std::collections::HashSet::new(),
                    &crate::history::Source::new(crate::history::Action::Set),
                )
            });
            let _ = tx.send(result);
        });
        let result = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("copy_environment_with_schema_secrets deadlocked on cold HMAC key")
            .expect("copy succeeded");
        handle.join().expect("worker thread joined");
        let copied = result.expect("copied environment");
        assert_eq!(copied.copied, 1);
        assert_eq!(
            std::fs::read_dir(marker_dir.path())
                .expect("read marker dir")
                .count(),
            1,
            "protected env copy must record override access in the marker directory"
        );
    });
}

#[test]
fn stored_environments_run_environment_excluding_overrides_preserves_brokered_and_taint_overrides()
{
    let mut mirror = crate::BrokeredMirror::default();
    mirror.0.entry("default".to_owned()).or_default().insert(
        "STRIPE_KEY".to_owned(),
        crate::BrokeredKeyEntry {
            binding_id: "bind_1".to_owned(),
            generation: 1,
            kind: "http".to_owned(),
            label: "api.stripe.com".to_owned(),
            hidden_form: "hidden_form".to_owned(),
            placeholder_shape: "lpm_http_placeholder".to_owned(),
        },
    );
    let mut values = crate::EnvironmentMap::new();
    values.insert(
        "default".to_owned(),
        HashMap::from([("APP_URL".to_owned(), "https://example.com".to_owned())]),
    );
    values.insert(
        "staging".to_owned(),
        HashMap::from([("STAGING_ONLY".to_owned(), "1".to_owned())]),
    );
    let mut overrides = std::collections::BTreeMap::new();
    overrides.insert(
        "default".to_owned(),
        crate::PersonalOverrides {
            set: HashMap::from([(
                "OVERRIDE_SECRET".to_owned(),
                "super_secret_override_val".to_owned(),
            )]),
            unset: Vec::new(),
        },
    );
    let stored = crate::StoredEnvironmentsWithProtection {
        values,
        overrides,
        protection: crate::EffectiveProtection::Protected(crate::ProtectionRecord::empty(VAULT)),
        brokered: crate::EffectiveBrokered::Mirror(mirror),
        values_projected: false,
        cross_class_tainted_keys: std::collections::BTreeSet::new(),
    };

    assert_eq!(stored.environment_names(), vec!["default", "staging"]);
    // Missing env falls back to default values, excludes overrides from active
    // overrides, and retains brokered + all overrides in `other_env_overrides`.
    let run = stored.run_environment_excluding_overrides(Some("production"));
    assert_eq!(run.values_environment, "default");
    assert_eq!(
        run.values.get("APP_URL").map(String::as_str),
        Some("https://example.com")
    );
    assert!(run.overrides.set.is_empty());
    assert!(run.has_brokered_credentials);
    assert!(
        run.brokered
            .entry("default", "STRIPE_KEY")
            .expect("valid mirror")
            .is_some()
    );
    assert_eq!(
        run.other_env_overrides
            .get("default")
            .and_then(|ov| ov.set.get("OVERRIDE_SECRET"))
            .map(String::as_str),
        Some("super_secret_override_val")
    );
    assert!(run.other_env_values.contains_key("staging"));
}

#[test]
fn brokered_write_refusal_respects_platform_case_rules() {
    let mut mirror = crate::BrokeredMirror::default();
    mirror.0.entry("default".to_owned()).or_default().insert(
        "API_KEY".to_owned(),
        crate::BrokeredKeyEntry {
            binding_id: "bind_api".to_owned(),
            generation: 1,
            kind: "http".to_owned(),
            label: "api.example.com".to_owned(),
            hidden_form: "hidden_form".to_owned(),
            placeholder_shape: "lpm_http_placeholder".to_owned(),
        },
    );
    let brokered = crate::EffectiveBrokered::Mirror(mirror);

    let exact_envs = HashMap::from([(
        "default".to_owned(),
        HashMap::from([("API_KEY".to_owned(), "val".to_owned())]),
    )]);
    assert!(crate::check_environments_against_brokered(&brokered, &exact_envs).is_err());

    let lower_envs = HashMap::from([(
        "default".to_owned(),
        HashMap::from([("api_key".to_owned(), "val".to_owned())]),
    )]);
    let lower_edits = vec![crate::overrides::Edit::Set {
        environment: "default".to_owned(),
        key: "api_key".to_owned(),
        value: zeroize::Zeroizing::new("val".to_owned()),
    }];
    if cfg!(windows) {
        assert!(crate::check_environments_against_brokered(&brokered, &lower_envs).is_err());
        assert!(crate::check_override_edits_against_brokered(&brokered, &lower_edits).is_err());
    } else {
        assert!(crate::check_environments_against_brokered(&brokered, &lower_envs).is_ok());
        assert!(crate::check_override_edits_against_brokered(&brokered, &lower_edits).is_ok());
    }
}

#[test]
fn env_with_only_brokered_keys_does_not_fall_back_to_default_and_empty_delete_is_noop() {
    with_temp_vault_home(|home| {
        force_file_vault();
        let project = home.join("brokered-fallback-proj");
        std::fs::create_dir_all(&project).expect("create project dir");
        std::fs::write(
            project.join("lpm.json"),
            format!(r#"{{"vault":"{VAULT}"}}"#),
        )
        .expect("write lpm.json");

        let source = crate::history::Source::new(crate::history::Action::Set);
        crate::set_env(&project, "default", &[("DEFAULT_KEY", "dev-val")], &source)
            .expect("set default env");

        // Empty delete_env is a zero-write no-op and returns empty removed list.
        let del_source = crate::history::Source::new(crate::history::Action::Delete);
        let removed = crate::delete_env(&project, "default", &[], &del_source)
            .expect("empty delete succeeds");
        assert!(removed.is_empty());

        // Add protected marker + brokered mirror for `production` (no raw keys in `production`).
        let mut marker = crate::companion::marker::Marker::empty(
            VAULT,
            crate::companion::marker::ProjectState::Active,
        );
        marker.features.insert(
            crate::companion::protection::PROTECTION_FEATURE.to_owned(),
            crate::companion::protection::protected_feature_entry(),
        );
        let protection = crate::companion::protection::ProtectionRecord::empty(VAULT);
        let mut mirror = crate::BrokeredMirror::default();
        mirror.0.entry("production".to_owned()).or_default().insert(
            "DATABASE_URL".to_owned(),
            crate::BrokeredKeyEntry {
                binding_id: "bind_prod_pg".to_owned(),
                generation: 1,
                kind: "postgresql".to_owned(),
                label: "prod-db".to_owned(),
                hidden_form: "postgresql://…[hidden]".to_owned(),
                placeholder_shape: "lpm_pg_placeholder".to_owned(),
            },
        );
        with_vault_transaction(|dir| {
            commit_unchecked(
                dir,
                VAULT,
                vec![
                    write(marker_account(), marker.encode().expect("encode marker")),
                    write(
                        record(crate::companion::protection::PROTECTION_KIND, None),
                        protection.encode().expect("encode prot"),
                    ),
                    write(
                        record(crate::companion::protection::BROKERED_KIND, None),
                        mirror.encode().expect("encode mirror"),
                    ),
                ],
            )
        })
        .expect("write marker, protection, and brokered mirror");
        crate::companion::forget(VAULT);

        // `production` has brokered bindings and no raw values -> must NOT fall back to `default`.
        let prod = crate::read_secrets_env_with_default_fallback(VAULT, "production")
            .expect("read production with fallback");
        assert!(
            prod.is_none() || prod.as_ref().is_some_and(HashMap::is_empty),
            "brokered-only environment must not fall back to default: {prod:?}"
        );

        // `staging` has neither raw values nor brokered bindings -> falls back to `default`.
        let staging = crate::read_secrets_env_with_default_fallback(VAULT, "staging")
            .expect("read staging with fallback");
        assert_eq!(
            staging
                .as_ref()
                .and_then(|m| m.get("DEFAULT_KEY"))
                .map(String::as_str),
            Some("dev-val")
        );
    });
}
