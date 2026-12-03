use super::types::{LpmPublicationStatus, PublicationSnapshot, PublicationWaitResult};
use crate::oidc::OidcToken;
use lpm_common::LpmError;
use lpm_registry::{PublicationHold, RegistryClient};
use std::future::Future;
use std::time::Duration;
use tokio::time::Instant;

pub(super) const DEFAULT_PUBLICATION_WAIT_TIMEOUT: Duration = Duration::from_secs(1_200);
const PUBLICATION_POLL_INTERVAL: Duration = Duration::from_secs(3);

pub(super) async fn wait_for_lpm_publication(
    client: &RegistryClient,
    name: &str,
    version: &str,
    timeout: Duration,
    on_hold: impl FnMut(&PublicationHold),
) -> PublicationWaitResult {
    poll_publication_snapshots(
        |deadline| async move {
            client
                .get_publication_status_until(name, version, deadline)
                .await
                .map(PublicationSnapshot::from)
        },
        Instant::now() + timeout,
        PUBLICATION_POLL_INTERVAL,
        on_hold,
    )
    .await
}

pub(super) async fn wait_for_lpm_publication_with_oidc(
    client: &RegistryClient,
    name: &str,
    version: &str,
    timeout: Duration,
    oidc_token: Option<&OidcToken>,
    on_hold: impl FnMut(&PublicationHold),
) -> PublicationWaitResult {
    let status_token = match oidc_token
        .map(|token| token.publication_status_token_for_wait(timeout))
        .transpose()
    {
        Ok(token) => token.flatten(),
        Err(error) => return PublicationWaitResult::request_failed(&error, None),
    };
    let status_client;
    let wait_client = if let Some(token) = status_token {
        status_client = client
            .clone_with_config()
            .with_token_override(token.to_string());
        &status_client
    } else {
        client
    };

    wait_for_lpm_publication(wait_client, name, version, timeout, on_hold).await
}

/// Polls until the version is active, reaches a state further polls can't
/// change, or `deadline` passes. Each poll gets `deadline` and gives up its
/// request then, never a session refresh around it, so a refresh in flight
/// can end the wait a little later; a poll that gave up at `deadline` ends
/// it as if it ran out. Each hold is
/// reported once as it appears or changes, again if it returns after
/// clearing; one only a new version gets past ends the wait. Every result
/// keeps what the poll it ended on saw; a wait that runs out, or a poll
/// that fails, keeps what the last poll saw.
pub(super) async fn poll_publication_snapshots<F, Fut>(
    mut fetch_snapshot: F,
    deadline: Instant,
    poll_interval: Duration,
    mut on_hold: impl FnMut(&PublicationHold),
) -> PublicationWaitResult
where
    F: FnMut(Instant) -> Fut,
    Fut: Future<Output = Result<PublicationSnapshot, LpmError>>,
{
    let mut last: Option<PublicationSnapshot> = None;
    loop {
        let snapshot = match fetch_snapshot(deadline).await {
            Ok(snapshot) => snapshot,
            Err(LpmError::Network(_)) if Instant::now() >= deadline => break,
            Err(error) => {
                return PublicationWaitResult::request_failed(&error, last);
            }
        };
        match snapshot.status {
            LpmPublicationStatus::Active => {
                return PublicationWaitResult::active().with_last_snapshot(Some(snapshot));
            }
            LpmPublicationStatus::PendingReview | LpmPublicationStatus::Processing => {}
            _ => return PublicationWaitResult::terminal_snapshot(snapshot),
        }
        if let Some(hold) = &snapshot.hold {
            if hold.is_final {
                return PublicationWaitResult::held(snapshot);
            }
            if last.as_ref().and_then(|last| last.hold.as_ref()) != Some(hold) {
                on_hold(hold);
            }
        }
        last = Some(snapshot);

        let next_poll = Instant::now() + poll_interval;
        if next_poll >= deadline {
            break;
        }
        tokio::time::sleep_until(next_poll).await;
    }

    PublicationWaitResult::timed_out(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::publish::types::PublicationFailure;
    use crate::oidc::OidcPublicationStatusToken;

    use lpm_registry::{PublicationHold, SwiftReleaseState};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    const POLL: Duration = Duration::from_secs(3);

    /// What a scripted poll answers at once.
    type Polled = std::future::Ready<Result<PublicationSnapshot, LpmError>>;

    fn snapshot(
        status: LpmPublicationStatus,
        hold: Option<PublicationHold>,
    ) -> PublicationSnapshot {
        PublicationSnapshot {
            status,
            current_latest_version: Some("1.1.0".into()),
            hold,
            swift: None,
        }
    }

    fn hold(reason: &str, message: &str, is_final: bool) -> PublicationHold {
        PublicationHold {
            reason: Some(reason.into()),
            message: Some(message.into()),
            is_final,
        }
    }

    /// Answers each poll from `snapshots` in order, then the last one again,
    /// counting the polls.
    fn scripted(
        snapshots: Vec<PublicationSnapshot>,
    ) -> (impl FnMut(Instant) -> Polled, Arc<Mutex<usize>>) {
        let polls = Arc::new(Mutex::new(0));
        let queue = Arc::new(Mutex::new(VecDeque::from(snapshots)));
        let counter = Arc::clone(&polls);
        let fetch = move |_deadline| {
            *counter.lock().unwrap() += 1;
            let mut queue = queue.lock().unwrap();
            let next = if queue.len() > 1 {
                queue.pop_front().unwrap()
            } else {
                queue.front().cloned().expect("a scripted snapshot")
            };
            std::future::ready(Ok(next))
        };
        (fetch, polls)
    }

    async fn wait_for(
        fetch: impl FnMut(Instant) -> Polled,
        timeout: Duration,
        reported: &mut Vec<PublicationHold>,
    ) -> PublicationWaitResult {
        poll_publication_snapshots(fetch, Instant::now() + timeout, POLL, |hold| {
            reported.push(hold.clone());
        })
        .await
    }

    #[tokio::test(start_paused = true)]
    async fn completes_after_pending_and_processing_states() {
        let (fetch, polls) = scripted(vec![
            snapshot(LpmPublicationStatus::PendingReview, None),
            snapshot(LpmPublicationStatus::Processing, None),
            snapshot(LpmPublicationStatus::Active, None),
        ]);

        let result = wait_for(fetch, Duration::from_secs(60), &mut Vec::new()).await;

        assert_eq!(
            result,
            PublicationWaitResult::active().with_current_latest_version(Some("1.1.0".into()))
        );
        assert_eq!(*polls.lock().unwrap(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn stops_at_once_for_states_further_polls_cant_change() {
        for status in [
            LpmPublicationStatus::ManualReview,
            LpmPublicationStatus::Rejected,
            LpmPublicationStatus::Quarantined,
            LpmPublicationStatus::Other("future".into()),
        ] {
            let (fetch, polls) = scripted(vec![snapshot(status.clone(), None)]);

            let result = wait_for(fetch, Duration::from_secs(60), &mut Vec::new()).await;

            assert!(!result.success, "{status:?} must end the wait");
            assert_eq!(result.status, Some(status));
            assert_eq!(*polls.lock().unwrap(), 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn polls_until_the_deadline_and_reports_the_last_state() {
        let started = Instant::now();
        let (fetch, polls) = scripted(vec![snapshot(LpmPublicationStatus::PendingReview, None)]);

        let result = wait_for(fetch, Duration::from_secs(10), &mut Vec::new()).await;

        assert_eq!(*polls.lock().unwrap(), 4, "polls at 0, 3, 6 and 9 seconds");
        assert_eq!(
            started.elapsed(),
            Duration::from_secs(9),
            "a poll that would land past the deadline isn't waited for"
        );
        assert_eq!(result.status, Some(LpmPublicationStatus::PendingReview));
        assert_eq!(result.current_latest_version.as_deref(), Some("1.1.0"));
        assert_eq!(
            result.error.as_deref(),
            Some(
                "Upload succeeded, but waiting for LPM.dev Registry publication timed out. Do not publish this version again."
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stops_at_a_hold_only_a_new_version_gets_past() {
        let final_hold = hold(
            "publication_intent_changed",
            "It was published for a distribution this package doesn't have. Publish a new version.",
            true,
        );
        let (fetch, polls) = scripted(vec![snapshot(
            LpmPublicationStatus::Processing,
            Some(final_hold.clone()),
        )]);
        let mut reported = Vec::new();

        let result = wait_for(fetch, Duration::from_secs(60), &mut reported).await;

        assert_eq!(*polls.lock().unwrap(), 1);
        assert!(!result.success);
        assert_eq!(result.status, Some(LpmPublicationStatus::Processing));
        assert_eq!(result.hold, Some(final_hold));
        assert_eq!(
            result.error.as_deref(),
            Some(
                "Upload succeeded, but this version won't become available. It was published for a distribution this package doesn't have. Publish a new version. Do not publish this version again."
            )
        );
        assert!(reported.is_empty(), "the result reports a final hold");
    }

    #[tokio::test(start_paused = true)]
    async fn reports_each_hold_once_as_it_changes_and_times_out_with_the_last() {
        let archived = hold("package_archived", "The package is archived.", false);
        let cooldown = hold(
            "release_cooldown",
            "It becomes available when its release cooldown ends.",
            false,
        );
        let (fetch, _) = scripted(vec![
            snapshot(LpmPublicationStatus::Processing, Some(archived.clone())),
            snapshot(LpmPublicationStatus::Processing, Some(archived.clone())),
            snapshot(LpmPublicationStatus::Processing, Some(cooldown.clone())),
        ]);
        let mut reported = Vec::new();

        let result = wait_for(fetch, Duration::from_secs(30), &mut reported).await;

        assert_eq!(reported, vec![archived, cooldown.clone()]);
        assert_eq!(result.hold, Some(cooldown));
        assert_eq!(
            result.error.as_deref(),
            Some(
                "Upload succeeded, but waiting for LPM.dev Registry publication timed out. The version isn't available yet. It becomes available when its release cooldown ends. Do not publish this version again."
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stops_when_a_hold_becomes_one_only_a_new_version_gets_past() {
        let rechecked = hold(
            "dependency_rights_changed",
            "One of its dependencies is private.",
            false,
        );
        let final_hold = hold(
            "dependency_rights_changed",
            "One of its dependencies is private.",
            true,
        );
        let (fetch, polls) = scripted(vec![
            snapshot(LpmPublicationStatus::Processing, Some(rechecked.clone())),
            snapshot(LpmPublicationStatus::Processing, Some(final_hold.clone())),
        ]);
        let mut reported = Vec::new();

        let result = wait_for(fetch, Duration::from_secs(60), &mut reported).await;

        assert_eq!(*polls.lock().unwrap(), 2);
        assert_eq!(reported, vec![rechecked]);
        assert_eq!(result.hold, Some(final_hold));
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|error| error.contains("won't become available"))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn reports_a_hold_again_when_it_returns_after_clearing() {
        let archived = hold("package_archived", "The package is archived.", false);
        let (fetch, _) = scripted(vec![
            snapshot(LpmPublicationStatus::Processing, Some(archived.clone())),
            snapshot(LpmPublicationStatus::Processing, None),
            snapshot(LpmPublicationStatus::Processing, Some(archived.clone())),
            snapshot(LpmPublicationStatus::Active, None),
        ]);
        let mut reported = Vec::new();

        let result = wait_for(fetch, Duration::from_secs(60), &mut reported).await;

        assert!(result.success);
        assert_eq!(reported, vec![archived.clone(), archived]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_poll_keeps_what_the_last_one_saw() {
        let archived = hold("package_archived", "The package is archived.", false);
        let mut answered = false;
        let fetch = |_: Instant| {
            let first = !std::mem::replace(&mut answered, true);
            let archived = archived.clone();
            std::future::ready(if first {
                Ok(snapshot(LpmPublicationStatus::Processing, Some(archived)))
            } else {
                Err(LpmError::Network("connection reset".into()))
            })
        };

        let result = poll_publication_snapshots(
            fetch,
            Instant::now() + Duration::from_secs(60),
            POLL,
            |_| {},
        )
        .await;

        assert!(!result.success);
        assert_eq!(result.status, Some(LpmPublicationStatus::Processing));
        assert_eq!(result.hold, Some(archived));
        assert_eq!(result.current_latest_version.as_deref(), Some("1.1.0"));
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|error| error.contains("could not be checked"))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_poll_that_gives_up_at_the_deadline_keeps_what_the_last_one_saw() {
        let archived = hold("package_archived", "The package is archived.", false);
        let mut answered = false;
        let fetch = |deadline: Instant| {
            let first = !std::mem::replace(&mut answered, true);
            let archived = archived.clone();
            async move {
                if first {
                    Ok(snapshot(LpmPublicationStatus::Processing, Some(archived)))
                } else {
                    tokio::time::sleep_until(deadline).await;
                    Err(LpmError::Network(
                        "the LPM Registry didn't answer in time".into(),
                    ))
                }
            }
        };

        let result = poll_publication_snapshots(
            fetch,
            Instant::now() + Duration::from_secs(10),
            POLL,
            |_| {},
        )
        .await;

        assert_eq!(result.status, Some(LpmPublicationStatus::Processing));
        assert_eq!(result.hold, Some(archived));
        assert_eq!(result.current_latest_version.as_deref(), Some("1.1.0"));
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|error| error.contains("publication timed out")),
            "{:?}",
            result.error
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_message_less_hold_still_explains_itself() {
        let (fetch, _) = scripted(vec![snapshot(
            LpmPublicationStatus::Processing,
            Some(PublicationHold {
                reason: None,
                message: Some("  ".into()),
                is_final: true,
            }),
        )]);

        let result = wait_for(fetch, Duration::from_secs(60), &mut Vec::new()).await;

        assert!(result.error.as_deref().is_some_and(|error| {
            error.contains("won't become available. LPM.dev Registry is holding it.")
        }));
    }

    const SWIFT_PREPARING: &str = "LPM is checking this release's manifests with Swift and signing its source archive. It can be installed once that finishes, usually within a minute.";
    const COMPILER_OUTPUT: &str =
        "Package.swift:3:8: error: no such module 'Foo'\nimport Foo\n       ^";
    const SWIFT_REMEDY: &str = "Check that `swift package dump-package` succeeds for every manifest. Publishing 1.0.0 again replaces this release.";

    fn swift_pending() -> SwiftReleaseState {
        SwiftReleaseState {
            status: "pending".into(),
            code: None,
            message: Some(SWIFT_PREPARING.into()),
            remedy: None,
        }
    }

    fn swift_rejected() -> SwiftReleaseState {
        SwiftReleaseState {
            status: "rejected".into(),
            code: Some("invalid_manifest".into()),
            message: Some(COMPILER_OUTPUT.into()),
            remedy: Some(SWIFT_REMEDY.into()),
        }
    }

    fn swift_snapshot(
        status: LpmPublicationStatus,
        hold: Option<PublicationHold>,
        swift: SwiftReleaseState,
    ) -> PublicationSnapshot {
        PublicationSnapshot {
            swift: Some(swift),
            ..snapshot(status, hold)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stops_at_a_swift_rejection_with_its_reason_and_remedy() {
        let preparing = hold("swift_artifacts", SWIFT_PREPARING, false);
        let (fetch, polls) = scripted(vec![
            swift_snapshot(
                LpmPublicationStatus::Processing,
                Some(preparing.clone()),
                swift_pending(),
            ),
            swift_snapshot(LpmPublicationStatus::Rejected, None, swift_rejected()),
        ]);
        let mut reported = Vec::new();

        let result = wait_for(fetch, Duration::from_secs(60), &mut reported).await;

        assert_eq!(*polls.lock().unwrap(), 2, "the rejection ends the wait");
        assert_eq!(
            reported,
            vec![preparing],
            "the Swift job's hold is reported"
        );
        assert!(!result.success);
        assert_eq!(result.status, Some(LpmPublicationStatus::Rejected));
        assert_eq!(result.hold, None);
        assert_eq!(result.swift, Some(swift_rejected()));
        assert_eq!(result.swift_rejection(), Some(&swift_rejected()));
        assert_eq!(result.current_latest_version.as_deref(), Some("1.1.0"));
        assert_eq!(
            result.error.as_deref(),
            Some(
                "Upload succeeded, but LPM.dev Registry rejected the Swift release.\nPackage.swift:3:8: error: no such module 'Foo'\nimport Foo\n       ^\nCheck that `swift package dump-package` succeeds for every manifest. Publishing 1.0.0 again replaces this release."
            )
        );
        assert!(
            !result
                .error
                .as_deref()
                .is_some_and(|error| error.contains("Do not publish this version again")),
            "a rejected Swift release can be published again"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_review_rejection_keeps_its_wording() {
        let (fetch, polls) = scripted(vec![
            snapshot(LpmPublicationStatus::PendingReview, None),
            snapshot(LpmPublicationStatus::Rejected, None),
        ]);

        let result = wait_for(fetch, Duration::from_secs(60), &mut Vec::new()).await;

        assert_eq!(*polls.lock().unwrap(), 2);
        assert_eq!(result.status, Some(LpmPublicationStatus::Rejected));
        assert_eq!(result.swift, None);
        assert_eq!(result.swift_rejection(), None);
        assert_eq!(
            result.error.as_deref(),
            Some(
                "Upload succeeded, but publication review rejected the version. Do not publish this version again."
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_registry_rejection_the_swift_job_made_reads_as_a_swift_rejection() {
        let cases = [
            (
                LpmPublicationStatus::Rejected,
                swift_pending(),
                "Upload succeeded, but publication review rejected the version. Do not publish this version again.",
            ),
            (
                LpmPublicationStatus::Quarantined,
                swift_rejected(),
                "Upload succeeded, but the uploaded version was quarantined. Do not publish this version again.",
            ),
        ];
        for (status, swift, error) in cases {
            let (fetch, _) = scripted(vec![swift_snapshot(status.clone(), None, swift.clone())]);

            let result = wait_for(fetch, Duration::from_secs(60), &mut Vec::new()).await;

            assert_eq!(result.status, Some(status));
            assert_eq!(result.swift_rejection(), None);
            assert_eq!(result.swift, Some(swift), "--json still gets the state");
            assert_eq!(result.error.as_deref(), Some(error));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_that_runs_out_while_the_swift_job_prepares_leaves_republishing_to_its_outcome()
    {
        let preparing = hold("swift_artifacts", SWIFT_PREPARING, false);
        let (fetch, _) = scripted(vec![swift_snapshot(
            LpmPublicationStatus::Processing,
            Some(preparing.clone()),
            swift_pending(),
        )]);

        let result = wait_for(fetch, Duration::from_secs(10), &mut Vec::new()).await;

        assert_eq!(result.status, Some(LpmPublicationStatus::Processing));
        assert_eq!(result.hold, Some(preparing));
        assert_eq!(result.swift, Some(swift_pending()));
        assert_eq!(result.swift_rejection(), None);
        assert_eq!(
            result.failure,
            Some(PublicationFailure::SwiftReleaseStillPreparing)
        );
        assert_eq!(
            result.error.as_deref(),
            Some(&*format!(
                "Upload succeeded, but waiting for LPM.dev Registry publication timed out. The version isn't available yet. {SWIFT_PREPARING} The package page shows whether the Swift release was published or rejected. Only a rejected Swift release can be published again under this version."
            ))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_poll_while_the_swift_job_prepares_leaves_republishing_to_its_outcome() {
        let mut answered = false;
        let fetch = |_: Instant| {
            let first = !std::mem::replace(&mut answered, true);
            std::future::ready(if first {
                Ok(swift_snapshot(
                    LpmPublicationStatus::Processing,
                    Some(hold("swift_artifacts", SWIFT_PREPARING, false)),
                    swift_pending(),
                ))
            } else {
                Err(LpmError::Network("connection reset".into()))
            })
        };

        let result = poll_publication_snapshots(
            fetch,
            Instant::now() + Duration::from_secs(60),
            POLL,
            |_| {},
        )
        .await;

        assert_eq!(result.swift, Some(swift_pending()));
        assert_eq!(
            result.failure,
            Some(PublicationFailure::SwiftReleaseStillPreparing)
        );
        let error = result.error.as_deref().unwrap();
        assert!(error.contains("could not be checked"), "{error}");
        assert!(
            error.ends_with(
                "LPM.dev Registry was still preparing the Swift release. The package page shows whether the Swift release was published or rejected. Only a rejected Swift release can be published again under this version."
            ),
            "{error}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_that_runs_out_on_anything_but_the_swift_job_keeps_the_version() {
        let cooldown = hold("release_cooldown", "Its release cooldown ends soon.", false);
        let (fetch, _) = scripted(vec![snapshot(
            LpmPublicationStatus::Processing,
            Some(cooldown),
        )]);

        let result = wait_for(fetch, Duration::from_secs(10), &mut Vec::new()).await;

        assert_eq!(result.failure, Some(PublicationFailure::NotConfirmed));
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|error| error.ends_with("Do not publish this version again."))
        );
    }

    #[test]
    fn default_wait_exceeds_the_registry_source_change_cooldown() {
        assert!(DEFAULT_PUBLICATION_WAIT_TIMEOUT > Duration::from_secs(15 * 60));
    }

    #[tokio::test]
    async fn expired_oidc_wait_credential_preserves_successful_upload_state() {
        let oidc_token = OidcToken {
            token: "publish-token".into(),
            expires_at: Some(
                lpm_common::Timestamp::now() + lpm_common::timestamp::Duration::minutes(15),
            ),
            publication_status: Some(OidcPublicationStatusToken {
                token: "status-token".into(),
                expires_at: lpm_common::Timestamp::now()
                    - lpm_common::timestamp::Duration::seconds(1),
            }),
        };
        let client = RegistryClient::new().with_base_url("http://127.0.0.1:1");

        let result = wait_for_lpm_publication_with_oidc(
            &client,
            "@lpm.dev/owner.package",
            "1.0.0",
            Duration::from_secs(60),
            Some(&oidc_token),
            |_| {},
        )
        .await;

        assert!(!result.success);
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|error| error.contains("Do not publish this version again"))
        );
    }
}
