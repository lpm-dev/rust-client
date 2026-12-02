//! Socket.dev's package verdicts, which a user can turn on with
//! `[skills] security-provider = "socket"` to check the npm packages that
//! ship skills before LPM links them. Only [`super::checks`] asks, outside
//! every lock; planning reads the verdicts it recorded.

pub(crate) use crate::socket_dev::{Endpoint, Failure, cache_scope};

use crate::socket_dev::{Answer, Row};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::time::Duration;

/// The longest one round of asking may take, all requests together.
const ROUND_DEADLINE: Duration = Duration::from_secs(60);
/// The alert types that mean Socket.dev considers the version malware.
const MALWARE_ALERTS: [&str; 2] = ["malware", "gptMalware"];

/// What Socket.dev says about one package version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Verdict {
    Clean,
    /// A known or AI-detected malware alert.
    Malware {
        alert: String,
    },
    /// Socket.dev hasn't finished analyzing the version.
    Pending,
    /// Socket.dev has no record of the version, or gave no usable answer.
    Unknown,
}

impl Verdict {
    /// How strongly the verdict holds the version back, so that of two
    /// answers about one version the stricter wins.
    pub(crate) fn strictness(&self) -> u8 {
        match self {
            Self::Clean => 0,
            Self::Unknown => 1,
            Self::Pending => 2,
            Self::Malware { .. } => 3,
        }
    }

    /// The strictest verdict any of `answer`'s rows gives: a row without an
    /// `alerts` array, or with an alert that has no type, and a version no
    /// row answers for, are [`Verdict::Unknown`] unless a malware alert or
    /// a pending scan decides it.
    fn of(answer: &Answer) -> Self {
        answer
            .rows
            .iter()
            .map(Self::of_row)
            .fold(None, |strictest: Option<Self>, verdict| match strictest {
                Some(current) if current.strictness() >= verdict.strictness() => Some(current),
                _ => Some(verdict),
            })
            .unwrap_or(Self::Unknown)
    }

    fn of_row(row: &Row) -> Self {
        let alerts = match row {
            Row::PurlError { retryable: true } => return Self::Pending,
            Row::PurlError { retryable: false } | Row::Artifact { alerts: None } => {
                return Self::Unknown;
            }
            Row::Artifact {
                alerts: Some(alerts),
            } => alerts,
        };
        let kinds = || alerts.iter().map(|alert| alert.kind.as_deref());
        if let Some(malware) = kinds().flatten().find(|kind| MALWARE_ALERTS.contains(kind)) {
            Self::Malware {
                alert: malware.to_string(),
            }
        } else if kinds().any(|kind| kind == Some("pendingScan")) {
            Self::Pending
        } else if kinds().any(|kind| kind.is_none() || kind == Some("notFound")) {
            Self::Unknown
        } else {
            Self::Clean
        }
    }
}

/// What Socket.dev said about one version, and when the answer arrived, in
/// milliseconds since the Unix epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Observed {
    pub(crate) verdict: Verdict,
    pub(crate) at_ms: u64,
}

/// What one round of asking produced: a verdict for every version Socket.dev
/// answered for, and why it stopped answering, if it did. Versions of a
/// batch after a failure go unanswered; earlier batches keep theirs.
#[derive(Debug)]
pub(crate) struct Answers {
    pub(crate) verdicts: HashMap<(String, String), Observed>,
    pub(crate) failure: Option<Failure>,
    /// When the round ended, in milliseconds since the Unix epoch.
    pub(crate) at_ms: u64,
}

impl Answers {
    pub(crate) fn failed(failure: Failure) -> Self {
        Self {
            verdicts: HashMap::new(),
            failure: Some(failure),
            at_ms: super::checks::now_ms(),
        }
    }
}

/// Socket.dev's verdicts for `packages`, npm names and versions, from
/// synchronous code: the requests run on a runtime of their own while the
/// caller waits.
pub(crate) fn lookup(endpoint: &Endpoint, packages: &[(String, String)]) -> Answers {
    block_on(async {
        let deadline = tokio::time::Instant::now() + ROUND_DEADLINE;
        crate::socket_dev::lookup_in_batches(
            &crate::socket_dev::new_client()?,
            endpoint,
            packages,
            crate::socket_dev::MAX_PURLS_PER_REQUEST,
            deadline,
        )
        .await
    })
    .map_or_else(
        |reason| Answers::failed(Failure::transient(reason)),
        |lookup| {
            let at_ms = super::checks::now_ms();
            Answers {
                verdicts: lookup
                    .answers
                    .into_iter()
                    .map(|(package, answer)| {
                        let verdict = Verdict::of(&answer);
                        (package, Observed { verdict, at_ms })
                    })
                    .collect(),
                failure: lookup.failure,
                at_ms,
            }
        },
    )
}

fn block_on<T: Send>(future: impl Future<Output = Result<T, String>> + Send) -> Result<T, String> {
    let run = || {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|error| format!("the Socket.dev check could not start: {error}"))?
                        .block_on(future)
                })
                .join()
                .unwrap_or_else(|_| Err("the Socket.dev check stopped unexpectedly".into()))
        })
    };
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(run)
        }
        _ => run(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn batch(packages: &[(&str, &str)]) -> Vec<(String, String)> {
        packages
            .iter()
            .map(|(name, version)| ((*name).to_string(), (*version).to_string()))
            .collect()
    }

    fn malware(alert: &str) -> Verdict {
        Verdict::Malware {
            alert: alert.into(),
        }
    }

    fn verdicts(body: &str, packages: &[(String, String)]) -> Vec<Verdict> {
        crate::socket_dev::parse_answer(body.as_bytes(), &crate::socket_dev::purls(packages))
            .iter()
            .map(Verdict::of)
            .collect()
    }

    #[test]
    fn malware_alerts_win_and_synthetic_alerts_mark_pending_and_unknown_versions() {
        let packages = batch(&[
            ("clean", "1.0.0"),
            ("bad", "1.0.0"),
            ("new", "1.0.0"),
            ("@acme/private", "1.0.0"),
        ]);
        let body = [
            r#"{"inputPurl":"pkg:npm/clean@1.0.0","alerts":[{"type":"envVars","key":"a"}]}"#,
            r#"{"inputPurl":"pkg:npm/bad@1.0.0","alerts":[{"type":"pendingScan"},{"type":"gptMalware"}]}"#,
            r#"{"inputPurl":"pkg:npm/new@1.0.0","alerts":[{"type":"pendingScan"}]}"#,
            r#"{"inputPurl":"pkg:npm/%40acme/private@1.0.0","alerts":[{"type":"notFound"}]}"#,
        ]
        .join("\n");

        assert_eq!(
            verdicts(&body, &packages),
            [
                Verdict::Clean,
                malware("gptMalware"),
                Verdict::Pending,
                Verdict::Unknown
            ]
        );
    }

    #[test]
    fn a_row_without_an_alerts_array_and_a_version_without_a_row_are_unknown() {
        let packages = batch(&[("bare", "1.0.0"), ("odd", "1.0.0"), ("missing", "1.0.0")]);
        let body = [
            r#"{"type":"npm","name":"bare","version":"1.0.0"}"#,
            r#"{"type":"npm","name":"odd","version":"1.0.0","alerts":{"type":"envVars"}}"#,
        ]
        .join("\n");

        assert_eq!(
            verdicts(&body, &packages),
            [Verdict::Unknown, Verdict::Unknown, Verdict::Unknown]
        );
    }

    #[test]
    fn a_later_row_for_the_same_version_never_softens_an_earlier_verdict() {
        let packages = batch(&[("tool", "1.0.0")]);
        let body = [
            r#"{"type":"npm","name":"tool","version":"1.0.0","alerts":[{"type":"malware"}]}"#,
            r#"{"type":"npm","name":"tool","version":"1.0.0","alerts":[]}"#,
            r#"{"type":"npm","name":"tool","version":"1.0.0","alerts":[{"type":"pendingScan"}]}"#,
        ]
        .join("\n");

        assert_eq!(verdicts(&body, &packages), [malware("malware")]);
    }

    #[test]
    fn a_malformed_alert_or_a_row_naming_another_release_never_reads_as_clean() {
        let packages = batch(&[("odd", "1.0.0"), ("other", "1.0.0"), ("flagged", "1.0.0")]);
        let body = [
            r#"{"type":"npm","name":"odd","version":"1.0.0","alerts":[{"kind":"malware"},{"type":"envVars"}]}"#,
            r#"{"inputPurl":"pkg:npm/other@1.0.0","type":"npm","name":"somebody-else","version":"9.9.9","alerts":[]}"#,
            r#"{"type":"npm","name":"flagged","version":"1.0.0","alerts":[{"type":null},{"type":"malware"}]}"#,
        ]
        .join("\n");

        assert_eq!(
            verdicts(&body, &packages),
            [Verdict::Unknown, Verdict::Unknown, malware("malware")]
        );
    }

    #[test]
    fn null_identity_fields_and_blank_alert_types_never_read_as_clean() {
        let packages = batch(&[("nulls", "1.0.0"), ("blank", "1.0.0"), ("plain", "1.0.0")]);
        let body = [
            r#"{"inputPurl":"pkg:npm/nulls@1.0.0","type":null,"name":null,"version":null,"alerts":[]}"#,
            r#"{"type":"npm","name":"blank","version":"1.0.0","alerts":[{"type":"  "}]}"#,
            r#"{"type":"npm","namespace":null,"name":"plain","version":"1.0.0","alerts":[]}"#,
        ]
        .join("\n");

        assert_eq!(
            verdicts(&body, &packages),
            [Verdict::Unknown, Verdict::Unknown, Verdict::Clean]
        );
    }

    #[test]
    fn alert_types_padded_with_whitespace_still_decide_the_verdict() {
        let packages = batch(&[("flagged", "1.0.0"), ("new", "1.0.0")]);
        let body = [
            r#"{"type":"npm","name":"flagged","version":"1.0.0","alerts":[{"type":"malware "}]}"#,
            r#"{"type":"npm","name":"new","version":"1.0.0","alerts":[{"type":" pendingScan"}]}"#,
        ]
        .join("\n");

        assert_eq!(
            verdicts(&body, &packages),
            [malware("malware"), Verdict::Pending]
        );
    }

    #[test]
    fn a_pending_scan_outranks_a_malformed_alert() {
        let packages = batch(&[("new", "1.0.0")]);
        let body = r#"{"type":"npm","name":"new","version":"1.0.0","alerts":[{"type":null},{"type":"pendingScan"}]}"#;

        assert_eq!(verdicts(body, &packages), [Verdict::Pending]);
    }

    #[test]
    fn purl_errors_are_pending_when_retryable_and_unknown_otherwise() {
        let packages = batch(&[("slow", "1.0.0"), ("gone", "1.0.0")]);
        let body = [
            r#"{"_type":"purlError","value":{"error":"timeout","inputPurl":"pkg:npm/slow@1.0.0","retryable":true}}"#,
            r#"{"_type":"purlError","value":{"error":"not found","inputPurl":"pkg:npm/gone@1.0.0"}}"#,
        ]
        .join("\n");

        assert_eq!(
            verdicts(&body, &packages),
            [Verdict::Pending, Verdict::Unknown]
        );
    }

    #[test]
    fn the_skills_check_reads_malware_whatever_action_the_policy_gives_it() {
        let packages = batch(&[("ignored", "1.0.0")]);
        let body = r#"{"type":"npm","name":"ignored","version":"1.0.0","alerts":[{"type":"malware","action":"ignore"}]}"#;

        assert_eq!(verdicts(body, &packages), [malware("malware")]);
    }
}
