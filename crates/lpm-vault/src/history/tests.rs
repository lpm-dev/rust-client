//! Recording through the file store, which every platform runs.

use std::collections::BTreeSet;

use super::*;
use crate::companion::CompanionBackend as _;
use crate::companion::account::CompanionAccount;
use crate::companion::lifecycle::{self, LifecycleStore as _};
use crate::fallback::companion::FileCompanion;
use crate::fallback::tests::{force_file_vault, with_temp_vault_home};
use crate::history::store::HistoryStore as _;
use crate::storage_transaction::with_vault_transaction;
use lpm_env_companion::history::read::{Filter, Opened, TimelineRow, read_timeline};
use lpm_env_companion::history::switch::plan_off;
use lpm_env_companion::history::{head_account, key_account, part_account};

const VAULT: &str = "proj";

fn write(change: impl FnOnce(&mut crate::SecretMap), source: &Source) -> Vec<Recorded> {
    take_outcomes();
    crate::fallback::mutate_vault_file_env(VAULT, "default", change, source).expect("values write");
    take_outcomes()
}

fn set(key: &str, value: &str) -> Outcome {
    let mut outcomes = write(
        |secrets| {
            secrets.insert(key.to_owned(), value.to_owned());
        },
        &Source::new(Action::Set),
    );
    assert_eq!(outcomes.len(), 1, "{outcomes:?}");
    let recorded = outcomes.remove(0);
    assert_eq!(recorded.vault_id, VAULT);
    recorded.outcome
}

fn records() -> BTreeSet<String> {
    with_vault_transaction(|directory| {
        let mut companion = FileCompanion::open(directory)?;
        Ok(companion
            .inventory(VAULT)?
            .iter()
            .map(CompanionAccount::name)
            .collect())
    })
    .expect("inventory")
}

/// Every entry's action, oldest first.
fn timeline() -> Vec<Action> {
    with_vault_transaction(|directory| {
        let mut companion = FileCompanion::open(directory)?;
        let head = companion.read(&head_account(VAULT))?.expect("head");
        let key = companion.read(&key_account(VAULT))?.expect("key");
        let opened = Opened::open(VAULT, &head, &key).map_err(|error| error.to_string())?;
        let values =
            crate::fallback::read_all_environments_unlocked(directory, VAULT)?.unwrap_or_default();
        let current = values_of(&values);
        let timeline = read_timeline(
            &opened,
            &mut |part| companion.read(&part_account(VAULT, part)),
            &current,
            &Filter::default(),
            false,
        )
        .map_err(|error| error.to_string())?;
        Ok(timeline
            .rows
            .iter()
            .rev()
            .filter_map(|row| match row {
                TimelineRow::Entry(info) => Some(info.action),
                TimelineRow::Unreadable { .. } => None,
            })
            .collect())
    })
    .expect("timeline")
}

#[test]
fn the_first_values_write_creates_history_and_later_ones_append() {
    with_temp_vault_home(|_| {
        force_file_vault();
        assert_eq!(
            set("A", "1"),
            Outcome::Recorded {
                crowded: None,
                gap: false
            }
        );
        let created = records();
        for account in [
            head_account(VAULT),
            key_account(VAULT),
            part_account(VAULT, 0),
        ] {
            assert!(created.contains(&account.name()), "{}", account.name());
        }
        assert!(matches!(set("A", "2"), Outcome::Recorded { .. }));
        assert_eq!(timeline(), vec![Action::Set, Action::Set]);
    });
}

#[test]
fn a_write_that_changes_nothing_records_nothing() {
    with_temp_vault_home(|_| {
        force_file_vault();
        set("A", "1");
        assert_eq!(set("A", "1"), Outcome::Nothing);
        assert_eq!(timeline(), vec![Action::Set]);
    });
}

#[test]
fn history_off_is_honored_by_values_writes() {
    with_temp_vault_home(|_| {
        force_file_vault();
        set("A", "1");
        with_vault_transaction(|directory| {
            let mut companion = FileCompanion::open(directory)?;
            let marker = crate::companion::open_project(&mut companion, VAULT)?;
            let inventory = companion.inventory(VAULT)?;
            let plan = plan_off(VAULT, marker.marker(), inventory)?;
            lifecycle::execute(&mut companion, plan)?;
            Ok(())
        })
        .expect("turned off");
        assert!(records().is_empty(), "turning off deletes history");
        assert_eq!(set("A", "2"), Outcome::Off);
        assert!(records().is_empty(), "nothing is recorded while off");
    });
}

#[test]
fn a_change_made_without_recording_becomes_a_gap_before_the_next_entry() {
    with_temp_vault_home(|_| {
        force_file_vault();
        set("A", "1");
        // A client that doesn't record history changes A.
        with_vault_transaction(|directory| {
            let source = Source::new(Action::Set);
            let recording = scope::begin(VAULT, &source);
            let mut values = crate::fallback::read_all_environments_unlocked(directory, VAULT)?
                .unwrap_or_default();
            values
                .entry("default".to_owned())
                .or_default()
                .insert("A".to_owned(), "elsewhere".to_owned());
            crate::fallback::write_all_environments_unlocked(
                directory, VAULT, &values, &recording,
            )?;
            scope::forget(VAULT);
            Ok(())
        })
        .expect("outside write");
        assert_eq!(
            set("B", "b"),
            Outcome::Recorded {
                crowded: None,
                gap: true
            }
        );
        assert_eq!(timeline(), vec![Action::Set, Action::Outside, Action::Set]);
    });
}

#[test]
fn a_values_write_succeeds_and_reports_why_when_history_is_damaged() {
    with_temp_vault_home(|_| {
        force_file_vault();
        set("A", "1");
        with_vault_transaction(|directory| {
            FileCompanion::open(directory)?.replace(&head_account(VAULT), b"not a head")
        })
        .expect("damage the head");
        assert_eq!(set("A", "2"), Outcome::NotRecorded(NotRecorded::Damaged));
        let stored = crate::fallback::read_vault_file_env(VAULT, "default")
            .expect("read")
            .expect("values");
        assert_eq!(
            stored.get("A").map(String::as_str),
            Some("2"),
            "the write went through"
        );
    });
}

#[test]
fn not_recorded_failed_display_unwraps_env_broker_error_sentinel() {
    let broker_err = NotRecorded::Failed(format!(
        "LPM_ENV_BROKER_ERROR:{}:0:Touch ID cancelled",
        lpm_common::ENV_BROKER_APPROVAL_CANCELLED
    ));
    assert_eq!(broker_err.to_string(), "Touch ID cancelled");

    let plain_err = NotRecorded::Failed("disk full".to_owned());
    assert_eq!(plain_err.to_string(), "disk full");
}

mod api {
    use super::*;
    use crate::history::{
        Choices, ChosenSide, EnvironmentName, HistoryError, HistoryState, Target, TimelineRow,
    };

    fn project_set(dir: &std::path::Path, key: &str, value: &str) {
        crate::set(dir, &[(key, value)], &Source::new(Action::Set)).expect("set");
        take_outcomes();
    }

    fn ids(dir: &std::path::Path) -> Vec<[u8; 16]> {
        crate::history::timeline(dir, &Filter::default(), false)
            .expect("timeline")
            .expect("history exists")
            .rows
            .iter()
            .rev()
            .filter_map(|row| match row {
                TimelineRow::Entry(info) => Some(info.id),
                TimelineRow::Unreadable { .. } => None,
            })
            .collect()
    }

    fn stored(dir: &std::path::Path, key: &str) -> Option<String> {
        crate::try_get(dir, key).expect("read")
    }

    #[test]
    fn the_timeline_status_and_an_entry_read_through_the_cli_api() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            assert_eq!(
                crate::history::timeline(&dir, &Filter::default(), false),
                Err(HistoryError::NoProject)
            );
            project_set(&dir, "A", "1");
            project_set(&dir, "A", "2");
            let status = crate::history::status(&dir).expect("status");
            assert_eq!((status.state, status.retained), (HistoryState::On, 2));
            let entries = ids(&dir);
            let short = hex::encode(entries[1])[..8].to_owned();
            let shown = crate::history::show(&dir, &short, false).expect("show");
            assert_eq!((shown.info.id, shown.revealed), (entries[1], None));
            assert_eq!(
                crate::history::show(&dir, "zzzzzz", false),
                Err(HistoryError::EntryNotFound)
            );
            let found = crate::history::show(&dir, &hex::encode(entries[1]), true)
                .expect("show")
                .revealed
                .expect("revealed");
            let values = &found.values[0][0];
            assert_eq!(values.before.as_deref().map(String::as_str), Some("1"));
            assert_eq!(values.after.as_deref().map(String::as_str), Some("2"));
            let listing = crate::history::timeline(&dir, &Filter::default(), true)
                .expect("timeline")
                .expect("history");
            assert_eq!(listing.values.len(), 2, "every shown entry's values");
        });
    }

    #[test]
    fn a_reviewed_rollback_commits_once_and_is_recorded_and_bound_to_the_review() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            project_set(&dir, "A", "1");
            project_set(&dir, "A", "2");
            project_set(&dir, "B", "b");
            let entries = ids(&dir);
            let request = Target::Environment {
                environment: EnvironmentName::Now("default".to_owned()),
                side: RelatedSide::After,
            };
            let (_, plan) =
                crate::history::review_rollback(&dir, &hex::encode(entries[0]), |_| Ok(request))
                    .expect("review");
            assert_eq!(plan.environments[0].changing_rows(), 2);

            let stale = plan.clone();
            let written =
                crate::history::commit_rollback(&dir, &plan, &Choices::default()).expect("commit");
            assert_eq!(written, vec!["default".to_owned()]);
            assert_eq!(stored(&dir, "A").as_deref(), Some("1"));
            assert_eq!(stored(&dir, "B"), None);
            let outcomes = take_outcomes();
            assert!(
                matches!(
                    outcomes.last().map(|recorded| &recorded.outcome),
                    Some(Outcome::Recorded { .. })
                ),
                "{outcomes:?}"
            );
            let listing = crate::history::timeline(&dir, &Filter::default(), false)
                .expect("timeline")
                .expect("history");
            let TimelineRow::Entry(newest) = &listing.rows[0] else {
                panic!("an entry");
            };
            assert_eq!(newest.action, Action::Rollback);
            assert_eq!(
                newest.detail.related.map(|related| related.id),
                Some(entries[0])
            );

            assert_eq!(
                crate::history::commit_rollback(&dir, &stale, &Choices::default()),
                Err(HistoryError::ChangedSinceReview),
                "the values changed since that review"
            );
        });
    }

    #[cfg(not(miri))]
    #[test]
    fn a_rollback_refused_after_it_reads_the_values_wipes_them() {
        use crate::freed_memory_probe::watch;
        use crate::history::api::{RollbackProject, roll_back};
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            project_set(&dir, "A", "1");
            project_set(&dir, "A", "2");
            let entries = ids(&dir);
            let request = Target::Environment {
                environment: EnvironmentName::Now("default".to_owned()),
                side: RelatedSide::After,
            };
            let (_, plan) =
                crate::history::review_rollback(&dir, &hex::encode(entries[0]), |_| Ok(request))
                    .expect("review");
            let vault_id = crate::vault_id::read_vault_id(&dir).expect("vault ID");
            // Not the values the review saw, so the rollback is refused
            // once it has read them.
            let values = marked(&["default"]);
            let (outcome, found) = crate::with_project_vault_transaction(|directory| {
                let recording = scope::begin(&vault_id, &Source::new(Action::Rollback));
                let project = RollbackProject {
                    vault_id: &vault_id,
                    name: "project",
                    path: "project",
                };
                Ok(watch(move || {
                    roll_back(
                        directory,
                        &project,
                        &plan,
                        &Choices::default(),
                        &recording,
                        values,
                    )
                }))
            })
            .expect("lock");
            assert_eq!(outcome, Ok(Err(HistoryError::ChangedSinceReview)));
            assert!(!found, "the values the rollback read are wiped");
        });
    }

    #[cfg(not(miri))]
    #[test]
    fn applying_a_rollback_wipes_each_environment_it_takes_out_or_replaces() {
        use crate::freed_memory_probe::{MARKER, watch};
        use crate::history::api::apply_writes;
        use lpm_env_companion::history::rebuild::EnvironmentWrite;
        let replacement = || {
            Some(std::collections::BTreeMap::from([(
                "A".to_owned(),
                zeroize::Zeroizing::new("1".to_owned()),
            )]))
        };
        let cases = [
            (
                "old",
                EnvironmentWrite {
                    name: "staging".to_owned(),
                    renamed_from: Some("old".to_owned()),
                    values: replacement(),
                },
            ),
            (
                "gone",
                EnvironmentWrite {
                    name: "gone".to_owned(),
                    renamed_from: None,
                    values: None,
                },
            ),
            (
                "default",
                EnvironmentWrite {
                    name: "default".to_owned(),
                    renamed_from: None,
                    values: replacement(),
                },
            ),
        ];
        for (taken_out, write) in cases {
            let mut values = marked(&[taken_out]);
            let recording = scope::begin(VAULT, &Source::new(Action::Rollback));
            let (written, found) = watch(|| apply_writes(&mut values, vec![write], &recording));
            assert_eq!(written.len(), 1, "{taken_out}");
            assert!(!found, "{taken_out}: the environment it took out is wiped");
            assert!(
                values
                    .values()
                    .flat_map(|keys| keys.values())
                    .all(|value| value != MARKER),
                "{taken_out}"
            );
            crate::history::wipe_values(&mut values);
        }
    }

    #[test]
    fn removing_a_value_scrubs_it_and_leaves_the_current_values_alone() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            project_set(&dir, "TOKEN", "leaked");
            project_set(&dir, "TOKEN", "rotated");
            let entries = ids(&dir);
            let chosen = ChosenSide {
                environment: "default".to_owned(),
                key: "TOKEN".to_owned(),
                side: RelatedSide::Before,
            };
            let (_, review) =
                crate::history::review_forget(&dir, &hex::encode(entries[1]), |_| Ok(chosen))
                    .expect("review");
            assert_eq!(review.places.len(), 1);
            crate::history::forget(&dir, &review, &review.default_selection()).expect("forget");
            let found = crate::history::show(&dir, &hex::encode(entries[1]), true)
                .expect("show")
                .revealed
                .expect("revealed");
            assert_eq!(found.values[0][0].before, None, "the value is gone");
            assert_eq!(stored(&dir, "TOKEN").as_deref(), Some("rotated"));

            let current = ChosenSide {
                environment: "default".to_owned(),
                key: "TOKEN".to_owned(),
                side: RelatedSide::After,
            };
            let (_, review) =
                crate::history::review_forget(&dir, &hex::encode(entries[1]), |_| Ok(current))
                    .expect("review");
            assert_eq!(
                crate::history::forget(&dir, &review, &review.default_selection()),
                Err(HistoryError::ValueIsCurrent)
            );
        });
    }

    fn companion_folder(home: &std::path::Path) -> std::path::PathBuf {
        std::fs::read_dir(home.join(".lpm").join("vaults"))
            .expect("vaults")
            .filter_map(Result::ok)
            .find(|entry| entry.file_name().to_string_lossy().ends_with(".companion"))
            .expect("the project's companion folder")
            .path()
    }

    #[test]
    fn a_rollback_that_renames_an_environment_takes_its_personal_overrides_along() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            project_set(&dir, "A", "1");
            let vault_id = crate::vault_id::read_vault_id(&dir).expect("vault id");
            with_vault_transaction(|directory| {
                let recording = crate::history::scope::begin(
                    &vault_id,
                    &Source::new(Action::RenameEnvironment),
                );
                crate::history::scope::renamed_environment(&recording, "default", "prod");
                let renamed = std::collections::HashMap::from([(
                    "prod".to_owned(),
                    std::collections::HashMap::from([("A".to_owned(), "1".to_owned())]),
                )]);
                crate::write_all_environments_unlocked(
                    directory, &vault_id, "project", "/project", &renamed, &recording,
                )
            })
            .expect("renamed");
            crate::overrides::change(
                &dir,
                &[crate::overrides::Edit::Set {
                    environment: "prod".to_owned(),
                    key: "A".to_owned(),
                    value: zeroize::Zeroizing::new("mine".to_owned()),
                }],
            )
            .expect("an override of prod");
            take_outcomes();
            let entries = ids(&dir);
            let (_, plan) = crate::history::review_rollback(&dir, &hex::encode(entries[0]), |_| {
                Ok(Target::Environment {
                    environment: EnvironmentName::AtPoint("default".to_owned()),
                    side: RelatedSide::After,
                })
            })
            .expect("review");
            crate::history::commit_rollback(&dir, &plan, &Choices::default()).expect("commit");

            let overrides = crate::overrides::read_all(&dir).expect("overrides");
            assert_eq!(overrides.keys().collect::<Vec<_>>(), ["default"]);
            assert_eq!(overrides["default"].set["A"], "mine");
        });
    }

    #[test]
    fn a_rollback_that_can_t_report_its_override_change_changes_nothing() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            project_set(&dir, "A", "1");
            let vault_id = crate::vault_id::read_vault_id(&dir).expect("vault id");
            with_vault_transaction(|directory| {
                let recording = crate::history::scope::begin(
                    &vault_id,
                    &Source::new(Action::RenameEnvironment),
                );
                crate::history::scope::renamed_environment(&recording, "default", "prod");
                let renamed = std::collections::HashMap::from([(
                    "prod".to_owned(),
                    std::collections::HashMap::from([("A".to_owned(), "1".to_owned())]),
                )]);
                crate::write_all_environments_unlocked(
                    directory, &vault_id, "project", "/project", &renamed, &recording,
                )
            })
            .expect("renamed");
            crate::overrides::change(
                &dir,
                &[crate::overrides::Edit::Set {
                    environment: "prod".to_owned(),
                    key: "A".to_owned(),
                    value: zeroize::Zeroizing::new("mine".to_owned()),
                }],
            )
            .expect("an override of prod");
            take_outcomes();
            let entries = ids(&dir);
            let (_, plan) = crate::history::review_rollback(&dir, &hex::encode(entries[0]), |_| {
                Ok(Target::Environment {
                    environment: EnvironmentName::AtPoint("default".to_owned()),
                    side: RelatedSide::After,
                })
            })
            .expect("review");

            let not_a_marker = home.join("not-a-marker");
            std::fs::write(&not_a_marker, "").expect("a file where a marker would be");
            let refused = crate::override_marker::reporting_to(vec![not_a_marker], || {
                crate::history::commit_rollback(&dir, &plan, &Choices::default())
            })
            .expect_err("a change no lpm above can be told of");

            assert!(
                matches!(&refused, HistoryError::Storage(message)
                    if crate::override_marker::describes(message)),
                "{refused:?}"
            );
            let overrides = crate::overrides::read_all(&dir).expect("overrides");
            assert_eq!(overrides.keys().collect::<Vec<_>>(), ["prod"]);
            assert_eq!(
                crate::try_get_all(&dir).map(|_| ()).ok(),
                Some(()),
                "the values are readable as they were"
            );
        });
    }

    #[test]
    fn a_rollback_whose_overrides_cannot_follow_leaves_the_values_as_they_were() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            project_set(&dir, "A", "1");
            let vault_id = crate::vault_id::read_vault_id(&dir).expect("vault id");
            with_vault_transaction(|directory| {
                let recording = crate::history::scope::begin(
                    &vault_id,
                    &Source::new(Action::RenameEnvironment),
                );
                crate::history::scope::renamed_environment(&recording, "default", "prod");
                let renamed = std::collections::HashMap::from([(
                    "prod".to_owned(),
                    std::collections::HashMap::from([("A".to_owned(), "1".to_owned())]),
                )]);
                crate::write_all_environments_unlocked(
                    directory, &vault_id, "project", "/project", &renamed, &recording,
                )
            })
            .expect("renamed");
            crate::overrides::change(
                &dir,
                &[crate::overrides::Edit::Set {
                    environment: "prod".to_owned(),
                    key: "A".to_owned(),
                    value: zeroize::Zeroizing::new("mine".to_owned()),
                }],
            )
            .expect("an override of prod");
            take_outcomes();
            let record = companion_folder(home).join("record.overrides");
            let mut sealed = std::fs::read(&record).expect("the sealed record");
            let last = sealed.len() - 1;
            sealed[last] ^= 0xff;
            std::fs::write(&record, sealed).expect("corrupt it");
            crate::companion::forget(&vault_id);
            let entries = ids(&dir);
            let (_, plan) = crate::history::review_rollback(&dir, &hex::encode(entries[0]), |_| {
                Ok(Target::Environment {
                    environment: EnvironmentName::AtPoint("default".to_owned()),
                    side: RelatedSide::After,
                })
            })
            .expect("review");

            let refused = crate::history::commit_rollback(&dir, &plan, &Choices::default())
                .expect_err("overrides that can't follow refuse the rollback");

            assert!(
                matches!(&refused, HistoryError::Storage(message) if message.contains("damaged")),
                "{refused:?}"
            );
            assert_eq!(stored(&dir, "A"), None, "the values weren't rolled back");
            assert_eq!(ids(&dir).len(), entries.len(), "nothing was recorded");
        });
    }

    // Measured at about 5.3 times the values on the file store: the values
    // read, the target built from them, their JSON and ciphertext, and the
    // journal that carries it.
    #[cfg(not(miri))]
    #[test]
    fn a_rollback_that_moves_overrides_holds_at_most_six_times_the_values_at_once() {
        with_temp_vault_home(|home| {
            let (dir, _vault_id, plan) = renamed_with_an_override(home, true);
            let values = 11 * 100 * 1024;

            let (committed, most) = crate::freed_memory_probe::most_held(|| {
                crate::history::commit_rollback(&dir, &plan, &Choices::default())
            });

            committed.expect("rolled back");
            assert!(most < 6 * values, "{most} bytes at once");
        });
    }

    /// A project whose `default` environment was renamed `prod` and given a
    /// personal override, `large` enough to pass a file journal's payload
    /// when asked, and the review of the rollback that renames it back.
    fn renamed_with_an_override(
        home: &std::path::Path,
        large: bool,
    ) -> (std::path::PathBuf, String, crate::history::RollbackPlan) {
        force_file_vault();
        let dir = home.join("project");
        std::fs::create_dir_all(&dir).expect("project dir");
        let filler = "x".repeat(100 * 1024);
        let names: Vec<String> = (0..if large { 11 } else { 0 })
            .map(|index| format!("FILLER_{index}"))
            .collect();
        let mut pairs = vec![("A", "1")];
        pairs.extend(names.iter().map(|name| (name.as_str(), filler.as_str())));
        crate::set(&dir, &pairs, &Source::new(Action::Set)).expect("the values");
        take_outcomes();
        let vault_id = crate::vault_id::read_vault_id(&dir).expect("vault id");
        with_vault_transaction(|directory| {
            let recording =
                crate::history::scope::begin(&vault_id, &Source::new(Action::RenameEnvironment));
            crate::history::scope::renamed_environment(&recording, "default", "prod");
            let ((values, _), _pin) =
                crate::read_all_environments_for_write_unlocked(directory, &vault_id)?;
            let mut values = values.expect("the values");
            let default = values.remove("default").expect("the default environment");
            let renamed = std::collections::HashMap::from([("prod".to_owned(), default)]);
            crate::write_all_environments_unlocked(
                directory, &vault_id, "project", "/project", &renamed, &recording,
            )
        })
        .expect("renamed");
        crate::overrides::change(
            &dir,
            &[crate::overrides::Edit::Set {
                environment: "prod".to_owned(),
                key: "A".to_owned(),
                value: zeroize::Zeroizing::new("mine".to_owned()),
            }],
        )
        .expect("an override of prod");
        take_outcomes();
        let entries = ids(&dir);
        let (_, plan) = crate::history::review_rollback(&dir, &hex::encode(entries[0]), |_| {
            Ok(Target::Environment {
                environment: EnvironmentName::AtPoint("default".to_owned()),
                side: RelatedSide::After,
            })
        })
        .expect("review");
        (dir, vault_id, plan)
    }

    #[test]
    fn a_rollback_commits_its_values_and_overrides_in_one_file_journal() {
        // Values past what a companion transaction may write travel in the
        // journal too: their own cap bounds them, as it bounds every write.
        for large in [false, true] {
            with_temp_vault_home(|home| {
                let (dir, vault_id, plan) = renamed_with_an_override(home, large);
                let values_file = home
                    .join(".lpm")
                    .join("vaults")
                    .join(crate::fallback::vault_file_name(&vault_id));
                let before = std::fs::read(&values_file).expect("the values");
                crate::fallback::companion::CRASH_AFTER_CHANGES.with(|crash| crash.set(Some(0)));

                crate::history::commit_rollback(&dir, &plan, &Choices::default())
                    .expect_err("the simulated crash after the journal");

                assert!(
                    std::fs::read(&values_file).expect("the values") == before,
                    "nothing was changed before the journal's changes, large: {large}"
                );
                crate::companion::forget(&vault_id);
                let overrides =
                    crate::overrides::read_all(&dir).expect("the next operation recovers");
                assert_eq!(overrides.keys().collect::<Vec<_>>(), ["default"], "{large}");
                assert_eq!(stored(&dir, "A").as_deref(), Some("1"), "and finishes both");
            });
        }
    }

    #[test]
    fn a_rollback_refused_by_what_lies_where_the_legacy_values_were_changes_nothing() {
        with_temp_vault_home(|home| {
            let (dir, vault_id, plan) = renamed_with_an_override(home, false);
            std::fs::create_dir(
                home.join(".lpm")
                    .join("vaults")
                    .join(format!("{vault_id}.enc")),
            )
            .expect("a directory in the legacy file's place");

            crate::history::commit_rollback(&dir, &plan, &Choices::default())
                .expect_err("the legacy file's place holds a directory");

            assert_eq!(stored(&dir, "A"), None, "the values kept their environment");
            let overrides = crate::overrides::read_all(&dir).expect("overrides");
            assert_eq!(overrides.keys().collect::<Vec<_>>(), ["prod"]);
            assert_eq!(overrides["prod"].set["A"], "mine");
        });
    }

    #[test]
    fn a_rollback_that_renames_an_environment_back_records_a_rename() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            project_set(&dir, "A", "1");
            let vault_id = crate::vault_id::read_vault_id(&dir).expect("vault id");
            with_vault_transaction(|directory| {
                let recording = crate::history::scope::begin(
                    &vault_id,
                    &Source::new(Action::RenameEnvironment),
                );
                crate::history::scope::renamed_environment(&recording, "default", "prod");
                let renamed = std::collections::HashMap::from([(
                    "prod".to_owned(),
                    std::collections::HashMap::from([("A".to_owned(), "1".to_owned())]),
                )]);
                crate::write_all_environments_unlocked(
                    directory, &vault_id, "project", "/project", &renamed, &recording,
                )
            })
            .expect("renamed");
            take_outcomes();
            let entries = ids(&dir);
            let newest_kind = |dir: &std::path::Path| {
                let listing = crate::history::timeline(dir, &Filter::default(), false)
                    .expect("timeline")
                    .expect("history");
                let TimelineRow::Entry(newest) = &listing.rows[0] else {
                    panic!("an entry");
                };
                newest
                    .environments
                    .iter()
                    .map(|environment| (environment.name.clone(), environment.kind.clone()))
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                newest_kind(&dir),
                vec![(
                    "prod".to_owned(),
                    crate::history::EnvironmentKindInfo::RenamedFrom("default".to_owned())
                )]
            );
            let (_, plan) = crate::history::review_rollback(&dir, &hex::encode(entries[0]), |_| {
                Ok(Target::Environment {
                    environment: EnvironmentName::AtPoint("default".to_owned()),
                    side: RelatedSide::After,
                })
            })
            .expect("review");
            crate::history::commit_rollback(&dir, &plan, &Choices::default()).expect("commit");
            assert_eq!(
                newest_kind(&dir),
                vec![(
                    "default".to_owned(),
                    crate::history::EnvironmentKindInfo::RenamedFrom("prod".to_owned())
                )],
                "the rollback is recorded as a rename, not a removal and a creation"
            );
        });
    }

    #[test]
    fn removing_a_value_after_history_was_removed_says_it_changed_since_the_review() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            project_set(&dir, "TOKEN", "leaked");
            project_set(&dir, "TOKEN", "rotated");
            let entries = ids(&dir);
            let chosen = ChosenSide {
                environment: "default".to_owned(),
                key: "TOKEN".to_owned(),
                side: RelatedSide::Before,
            };
            let (_, review) =
                crate::history::review_forget(&dir, &hex::encode(entries[1]), |_| Ok(chosen))
                    .expect("review");
            crate::history::turn_off(&dir).expect("off");
            crate::history::turn_on(&dir).expect("on");
            assert_eq!(
                crate::history::forget(&dir, &review, &review.default_selection()),
                Err(HistoryError::ChangedSinceReview)
            );
        });
    }

    #[test]
    fn a_review_from_a_history_since_turned_off_and_on_never_applies_to_the_new_one() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            project_set(&dir, "TOKEN", "secret");
            crate::delete(&dir, &["TOKEN"], &Source::new(Action::Delete)).expect("delete");
            take_outcomes();
            let entries = ids(&dir);
            // A rollback that would put the deleted value back, and a
            // removal of it, both reviewed now. TOKEN is absent, so its
            // binding holds no digest of the current value.
            let (_, plan) = crate::history::review_rollback(&dir, &hex::encode(entries[1]), |_| {
                Ok(Target::Key {
                    environment: EnvironmentName::Now("default".to_owned()),
                    key: "TOKEN".to_owned(),
                })
            })
            .expect("rollback review");
            let chosen = ChosenSide {
                environment: "default".to_owned(),
                key: "TOKEN".to_owned(),
                side: RelatedSide::Before,
            };
            let (_, review) =
                crate::history::review_forget(&dir, &hex::encode(entries[1]), |_| Ok(chosen))
                    .expect("removal review");

            // History is turned off, which erases it, then on, and a new
            // one starts at the next change, at the same key generation.
            crate::history::turn_off(&dir).expect("off");
            crate::history::turn_on(&dir).expect("on");
            project_set(&dir, "OTHER", "x");

            assert_eq!(
                crate::history::commit_rollback(&dir, &plan, &Choices::default()),
                Err(HistoryError::ChangedSinceReview)
            );
            assert_eq!(stored(&dir, "TOKEN"), None, "the erased value stays gone");
            assert_eq!(
                crate::history::forget(&dir, &review, &review.default_selection()),
                Err(HistoryError::ChangedSinceReview)
            );
        });
    }

    #[test]
    fn a_values_write_goes_through_when_history_can_t_read_what_it_replaces() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            project_set(&dir, "A", "1");
            let vault_id = crate::vault_id::read_vault_id(&dir).expect("vault ID");
            let payload = home
                .join(".lpm")
                .join("vaults")
                .join(crate::fallback::vault_file_name(&vault_id));
            let replacement = std::collections::HashMap::from([(
                "default".to_owned(),
                std::collections::HashMap::from([("A".to_owned(), "2".to_owned())]),
            )]);

            // Replacing every value needs nothing from the stored payload,
            // so a damaged one doesn't stop it; only history needed it.
            std::fs::write(&payload, b"damaged").expect("damage the payload");
            crate::replace_all_environments(&dir, &replacement, &Source::new(Action::Import))
                .expect("the values write goes through");
            assert_eq!(stored(&dir, "A").as_deref(), Some("2"));
            let outcomes = take_outcomes();
            assert!(
                matches!(
                    outcomes.as_slice(),
                    [Recorded { outcome: Outcome::NotRecorded(NotRecorded::Failed(reason)), .. }]
                        if reason.contains("couldn't be read")
                ),
                "{outcomes:?}"
            );

            // With history off, the write never reads what it replaces.
            crate::history::turn_off(&dir).expect("off");
            std::fs::write(&payload, b"damaged").expect("damage the payload");
            crate::replace_all_environments(&dir, &replacement, &Source::new(Action::Import))
                .expect("the values write goes through");
            assert_eq!(stored(&dir, "A").as_deref(), Some("2"));
        });
    }

    #[test]
    fn a_values_write_whose_cleanup_fails_afterwards_is_still_recorded() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            project_set(&dir, "A", "1");
            let vault_id = crate::vault_id::read_vault_id(&dir).expect("vault ID");
            // A directory with the legacy file's name makes the cleanup
            // after the write fail.
            std::fs::create_dir(
                home.join(".lpm")
                    .join("vaults")
                    .join(format!("{vault_id}.enc")),
            )
            .expect("a directory in the legacy file's place");
            assert!(
                crate::set(&dir, &[("A", "2")], &Source::new(Action::Set)).is_err(),
                "the cleanup after the write failed"
            );
            assert_eq!(
                stored(&dir, "A").as_deref(),
                Some("2"),
                "the write is durable"
            );
            let outcomes = take_outcomes();
            assert!(
                matches!(
                    outcomes.last().map(|recorded| &recorded.outcome),
                    Some(Outcome::Recorded { gap: false, .. })
                ),
                "{outcomes:?}"
            );
            assert_eq!(ids(&dir).len(), 2, "both writes, and no outside change");
        });
    }

    #[cfg(not(miri))]
    #[test]
    fn reading_history_leaves_no_copy_of_the_current_values() {
        use crate::freed_memory_probe::{MARKER, watch};
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            project_set(&dir, "TOKEN", "old");
            project_set(&dir, "TOKEN", MARKER);
            let entries = ids(&dir);
            let first = hex::encode(entries[0]);
            let ((), found) = watch(|| {
                drop(crate::history::timeline(&dir, &Filter::default(), false));
            });
            assert!(!found, "timeline");
            let ((), found) = watch(|| drop(crate::history::status(&dir)));
            assert!(!found, "status");
            let ((), found) = watch(|| {
                drop(crate::history::review_rollback(&dir, &first, |_| {
                    Ok(Target::Environment {
                        environment: EnvironmentName::Now("default".to_owned()),
                        side: RelatedSide::After,
                    })
                }));
            });
            assert!(!found, "review_rollback");
            let chosen = || ChosenSide {
                environment: "default".to_owned(),
                key: "TOKEN".to_owned(),
                side: RelatedSide::After,
            };
            let ((), found) = watch(|| {
                drop(crate::history::review_forget(
                    &dir,
                    &first,
                    |_| Ok(chosen()),
                ));
            });
            assert!(!found, "review_forget");
            let (_, review) =
                crate::history::review_forget(&dir, &first, |_| Ok(chosen())).expect("review");
            let ((), found) = watch(|| {
                drop(crate::history::forget(
                    &dir,
                    &review,
                    &review.default_selection(),
                ));
            });
            assert!(!found, "forget");

            // A refusal after the values are read wipes them too.
            crate::history::turn_off(&dir).expect("off");
            let (refused, found) =
                watch(|| crate::history::forget(&dir, &review, &review.default_selection()));
            assert_eq!(refused, Err(HistoryError::Off));
            assert!(!found, "a refused forget");
        });
    }

    #[test]
    fn status_pauses_for_damage_for_a_store_that_fails_and_for_too_many_values() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            project_set(&dir, "A", "1");
            let head = companion_folder(home).join("record.history-head");
            let sealed = std::fs::read(&head).expect("head");

            std::fs::write(&head, b"damaged").expect("damage the head");
            assert_eq!(
                crate::history::status(&dir).expect("status").state,
                HistoryState::Paused(crate::history::Paused::Damaged)
            );

            std::fs::write(&head, &sealed).expect("restore the head");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&head, std::fs::Permissions::from_mode(0o000))
                    .expect("lock the head");
                let state = crate::history::status(&dir).expect("status").state;
                std::fs::set_permissions(&head, std::fs::Permissions::from_mode(0o600))
                    .expect("unlock the head");
                assert!(
                    matches!(
                        state,
                        HistoryState::Paused(crate::history::Paused::Unavailable(_))
                    ),
                    "{state:?}"
                );
            }
            assert_eq!(
                crate::history::status(&dir).expect("status").state,
                HistoryState::On
            );

            let pairs: Vec<(String, String)> = (0..3_000)
                .map(|index| (format!("A_RATHER_LONG_KEY_NAME_{index:08}"), "v".to_owned()))
                .collect();
            let borrowed: Vec<(&str, &str)> = pairs
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect();
            crate::set(&dir, &borrowed, &Source::new(Action::Import)).expect("set");
            take_outcomes();
            assert_eq!(
                crate::history::status(&dir).expect("status").state,
                HistoryState::Paused(crate::history::Paused::TooManyValues)
            );
        });
    }

    #[test]
    fn a_part_the_file_store_cant_decrypt_reads_as_an_unreadable_part() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            project_set(&dir, "A", "1");
            let mut round = 0;
            while !companion_folder(home).join("record.history.001").exists() {
                round += 1;
                assert!(round < 64, "the ring grows within a few large changes");
                project_set(&dir, "A", &format!("{round}{}", "x".repeat(6 * 1024)));
            }
            std::fs::write(
                companion_folder(home).join("record.history.000"),
                b"garbage",
            )
            .expect("damage part 0");
            let listing = crate::history::timeline(&dir, &Filter::default(), false)
                .expect("a part that won't read doesn't fail the read")
                .expect("history");
            assert_eq!(listing.unreadable_parts, 1);
            assert!(!listing.damaged_tail);
        });
    }

    #[test]
    fn a_scope_records_what_its_last_successful_write_stored() {
        with_temp_vault_home(|_| {
            force_file_vault();
            let one = std::collections::HashMap::from([(
                "default".to_owned(),
                std::collections::HashMap::from([("A".to_owned(), "1".to_owned())]),
            )]);
            let two = std::collections::HashMap::from([(
                "default".to_owned(),
                std::collections::HashMap::from([("A".to_owned(), "2".to_owned())]),
            )]);
            with_vault_transaction(|_| {
                let recording = crate::history::scope::begin(VAULT, &Source::new(Action::Pull));
                crate::history::scope::observe_read(VAULT, Some(&one));
                crate::history::scope::committed(&recording, std::borrow::Cow::Borrowed(&two));
                // A compensation that failed never reports a write, so what the
                // pull stored is what history records.
                let tracked = crate::history::scope::tracked(VAULT).expect("tracked");
                assert_eq!(
                    (tracked.before.as_deref(), tracked.after.as_deref()),
                    (Some(&one), Some(&two))
                );
                crate::history::scope::forget(VAULT);
                Ok(())
            })
            .expect("transaction");
        });
    }

    #[test]
    fn a_rollback_is_refused_while_a_removal_that_started_after_its_review_runs() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            project_set(&dir, "TOKEN", "leaked");
            project_set(&dir, "TOKEN", "rotated");
            let entries = ids(&dir);
            let (_, plan) = crate::history::review_rollback(&dir, &hex::encode(entries[0]), |_| {
                Ok(Target::Environment {
                    environment: EnvironmentName::AtPoint("default".to_owned()),
                    side: RelatedSide::After,
                })
            })
            .expect("review");
            let chosen = ChosenSide {
                environment: "default".to_owned(),
                key: "TOKEN".to_owned(),
                side: RelatedSide::Before,
            };
            let (_, review) =
                crate::history::review_forget(&dir, &hex::encode(entries[1]), |_| Ok(chosen))
                    .expect("review");
            let vault_id = crate::vault_id::read_vault_id(&dir).expect("vault id");
            // The removal's first transaction committed, then the client stopped.
            with_vault_transaction(|directory| {
                let mut companion = FileCompanion::open(directory)?;
                let head = companion.read(&head_account(&vault_id))?.expect("head");
                let key = companion.read(&key_account(&vault_id))?.expect("key");
                let opened =
                    Opened::open(&vault_id, &head, &key).map_err(|error| error.to_string())?;
                let values = crate::fallback::read_all_environments_unlocked(directory, &vault_id)?
                    .unwrap_or_default();
                let writes = lpm_env_companion::history::removal::start_removal(
                    &opened,
                    &review,
                    &review.default_selection(),
                    &values_of(&values),
                    lpm_env_companion::keyring::Approval::FileStore,
                    &mut lpm_env_companion::keyring::SystemRandom,
                )
                .map_err(|error| error.to_string())?;
                companion.commit(
                    writes
                        .into_iter()
                        .map(|write| lifecycle::Mutation::Write {
                            account: write.account,
                            value: write.bytes,
                        })
                        .collect(),
                )
            })
            .expect("start the removal");
            assert_eq!(
                crate::history::commit_rollback(&dir, &plan, &Choices::default()),
                Err(HistoryError::ChangedSinceReview),
                "the rollback would put back the value being removed"
            );
            assert_eq!(stored(&dir, "TOKEN").as_deref(), Some("rotated"));
        });
    }

    #[test]
    fn status_reads_no_values_when_history_is_off() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            project_set(&dir, "A", "1");
            crate::history::turn_off(&dir).expect("off");
            let before =
                crate::ENVIRONMENT_FULL_DECODE_COUNT.load(std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                crate::history::status(&dir).expect("status").state,
                HistoryState::Off
            );
            assert_eq!(
                crate::ENVIRONMENT_FULL_DECODE_COUNT.load(std::sync::atomic::Ordering::SeqCst),
                before,
                "the marker answers; the values aren't read"
            );
        });
    }

    #[test]
    fn turning_history_off_deletes_it_and_turning_it_on_starts_empty() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            project_set(&dir, "A", "1");
            crate::history::turn_off(&dir).expect("off");
            assert_eq!(
                crate::history::status(&dir).expect("status").state,
                HistoryState::Off
            );
            assert_eq!(
                crate::history::timeline(&dir, &Filter::default(), false),
                Err(HistoryError::Off)
            );
            crate::set(&dir, &[("A", "2")], &Source::new(Action::Set)).expect("set");
            assert_eq!(
                take_outcomes()
                    .last()
                    .map(|recorded| recorded.outcome.clone()),
                Some(Outcome::Off)
            );
            crate::history::turn_on(&dir).expect("on");
            let status = crate::history::status(&dir).expect("status");
            assert_eq!((status.state, status.retained), (HistoryState::On, 0));
            project_set(&dir, "A", "3");
            assert_eq!(ids(&dir).len(), 1, "history starts at the next change");
        });
    }
}

#[test]
fn what_a_scope_tracks_never_prints_values_and_is_wiped_when_dropped() {
    fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let environments = std::collections::HashMap::from([(
        "default".to_owned(),
        std::collections::HashMap::from([("TOKEN".to_owned(), "value-sentinel".to_owned())]),
    )]);
    let tracked = scope::Tracked {
        source: Source::new(Action::Set),
        before: Some(environments.clone().into()),
        after: Some(environments.clone().into()),
        environment_renames: Vec::new(),
        unreadable_before: None,
    };
    let shown = format!("{tracked:?}");
    assert!(!shown.contains("value-sentinel"), "{shown}");
    wipes_on_drop(&tracked);

    let mut wiped = environments;
    crate::history::wipe_values(&mut wiped);
    assert!(
        wiped["default"]["TOKEN"].bytes().all(|byte| byte == 0),
        "values are zeroed in place"
    );
}

/// Values whose `environments` each hold the freed-memory probe's marker.
#[cfg(not(miri))]
fn marked(environments: &[&str]) -> EnvironmentMap {
    environments
        .iter()
        .map(|name| {
            (
                (*name).to_owned(),
                crate::SecretMap::from([(
                    "TOKEN".to_owned(),
                    crate::freed_memory_probe::MARKER.to_owned(),
                )]),
            )
        })
        .collect()
}

#[cfg(not(miri))]
#[test]
fn a_scope_wipes_what_a_write_stored_once_a_later_write_replaces_it() {
    use crate::freed_memory_probe::watch;
    assert!(scope::enter(), "no scope is open on a test's thread");
    let recording = scope::begin(VAULT, &Source::new(Action::Set));
    scope::committed(&recording, std::borrow::Cow::Owned(marked(&["default"])));
    let replacement = EnvironmentMap::from([(
        "default".to_owned(),
        crate::SecretMap::from([("TOKEN".to_owned(), "2".to_owned())]),
    )]);
    let ((), found) = watch(|| scope::committed(&recording, std::borrow::Cow::Owned(replacement)));
    let tracked = scope::leave();
    assert!(!found, "what the earlier write stored is wiped");
    assert_eq!(
        tracked[VAULT]
            .after
            .as_deref()
            .map(|after| after["default"]["TOKEN"].as_str()),
        Some("2")
    );
}

#[test]
fn a_computer_s_phrases_name_only_what_it_has() {
    let phrases = |device: Device| {
        [
            device.this(),
            device.others(),
            device.unreadable(),
            device.backups(),
        ]
    };
    for phrase in phrases(Device::Computer) {
        for word in ["Mac", "Time Machine", "APFS", "LPM Vault", "Keychain"] {
            assert!(!phrase.contains(word), "{word:?} in {phrase:?}");
        }
    }
    assert_eq!(phrases(Device::Mac)[0], "this Mac");
    assert!(phrases(Device::Mac)[3].contains("Time Machine"));
    assert!(
        NotRecorded::Limit
            .to_string()
            .contains(Device::CURRENT.this())
    );
}

#[test]
fn open_maintained_reads_unpinned_and_pins_lock_during_maintenance_writes() {
    use crate::companion::Checked;
    use crate::history::store::{AdmissionInventory, HistoryStore, RecordError};
    use lpm_env_companion::keyring::{Approval, SystemRandom};
    use zeroize::Zeroizing;

    struct PinObservingStore<'a> {
        inner: FileCompanion<'a>,
        initial_read_released_lock: bool,
        write_released_lock: bool,
        writes_seen: usize,
        reads_seen: usize,
    }

    impl lifecycle::LifecycleStore for PinObservingStore<'_> {
        fn read(&mut self, account: &CompanionAccount) -> Result<Option<Vec<u8>>, String> {
            self.inner.read(account)
        }

        fn commit(&mut self, mutations: Vec<lifecycle::Mutation>) -> Result<(), String> {
            self.writes_seen += 1;
            let gen_before = crate::storage_transaction::vault_lock_release_generation();
            crate::storage_transaction::with_vault_lock_released(|| ())?;
            if crate::storage_transaction::vault_lock_release_generation() != gen_before {
                self.write_released_lock = true;
            }
            self.inner.commit(mutations)
        }
    }

    impl crate::companion::CompanionBackend for PinObservingStore<'_> {
        fn inventory(&mut self, vault_id: &str) -> Result<Vec<CompanionAccount>, String> {
            self.inner.inventory(vault_id)
        }

        fn read_overrides_beside_values(
            &mut self,
            vault_id: &str,
        ) -> Result<Option<Checked>, String> {
            self.inner.read_overrides_beside_values(vault_id)
        }

        fn read_protection_beside_values(
            &mut self,
            vault_id: &str,
        ) -> Result<Option<Checked>, String> {
            self.inner.read_protection_beside_values(vault_id)
        }
    }

    impl HistoryStore for PinObservingStore<'_> {
        fn read_following_values(
            &mut self,
            account: &CompanionAccount,
        ) -> Result<Option<Zeroizing<Vec<u8>>>, RecordError> {
            self.reads_seen += 1;
            if self.reads_seen == 1 {
                let gen_before = crate::storage_transaction::vault_lock_release_generation();
                crate::storage_transaction::with_vault_lock_released(|| ())
                    .map_err(RecordError::Store)?;
                if crate::storage_transaction::vault_lock_release_generation() != gen_before {
                    self.initial_read_released_lock = true;
                }
            }
            self.inner.read_following_values(account)
        }

        fn replace(&mut self, account: &CompanionAccount, bytes: &[u8]) -> Result<(), String> {
            self.writes_seen += 1;
            let gen_before = crate::storage_transaction::vault_lock_release_generation();
            crate::storage_transaction::with_vault_lock_released(|| ())?;
            if crate::storage_transaction::vault_lock_release_generation() != gen_before {
                self.write_released_lock = true;
            }
            self.inner.replace(account, bytes)
        }

        fn delete(&mut self, account: &CompanionAccount) -> Result<(), String> {
            self.inner.delete(account)
        }

        fn admission_inventory(&mut self, vault_id: &str) -> Result<AdmissionInventory, String> {
            self.inner.admission_inventory(vault_id)
        }

        fn claimed_approval(&mut self, _vault_id: &str) -> Result<Approval, String> {
            // Claim Protected over a FileStore key so open_maintained executes
            // a real key-rotation maintenance write.
            Ok(Approval::Protected)
        }

        fn verified_approval(&mut self, _vault_id: &str) -> Result<Option<Approval>, String> {
            Ok(Some(Approval::Protected))
        }
    }

    with_temp_vault_home(|_home| {
        force_file_vault();
        assert!(matches!(set("TOKEN", "v1"), Outcome::Recorded { .. }));

        with_vault_transaction(|directory| {
            // Rewrite the seeded FileStore key to Approval::Automatic so
            // claiming Approval::Protected triggers a real KeyMaintenance::Rotate.
            {
                let mut companion = FileCompanion::open(directory)?;
                let head = companion.read(&head_account(VAULT))?.expect("head");
                let key = companion.read(&key_account(VAULT))?.expect("key");
                let mut opened = Opened::open(VAULT, &head, &key).map_err(|e| e.to_string())?;
                opened.record.set_approval_at_generation(Approval::Automatic);
                companion.replace(&key_account(VAULT), &opened.record.encode())?;
            }
            let mut store = PinObservingStore {
                inner: FileCompanion::open(directory)?,
                initial_read_released_lock: false,
                write_released_lock: false,
                writes_seen: 0,
                reads_seen: 0,
            };
            super::record::open_maintained(&mut store, VAULT, &mut SystemRandom)
                .map_err(|e| e.to_string())?;
            assert!(
                store.initial_read_released_lock,
                "initial open_maintained read must stay unpinned so approval prompts do not hold `.vault-keychain.lock`"
            );
            assert!(
                store.writes_seen > 0,
                "key rotation maintenance must execute at least one write"
            );
            assert!(
                !store.write_released_lock,
                "maintenance writes inside open_maintained must keep `.vault-keychain.lock` pinned"
            );
            Ok(())
        })
        .expect("open_maintained pin check succeeds");
    });
}
