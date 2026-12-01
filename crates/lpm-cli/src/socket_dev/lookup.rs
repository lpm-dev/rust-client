//! What Socket.dev says about npm package versions: one request per batch
//! of at most [`super::MAX_PURLS_PER_REQUEST`] versions, each answered by
//! newline-delimited rows.

use super::{
    Endpoint, Failure, MAX_RESPONSE_BYTES, organization, read_body, remaining, unreachable,
};
use std::collections::HashMap;

/// What a lookup asks Socket.dev to include.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Query {
    /// Every alert, a synthetic `notFound` alert for each version Socket.dev
    /// has no record of (which needs `purlErrors`), and a `pendingScan`
    /// alert for each it hasn't finished: the dependency-skills check reads
    /// alert types, whatever the organization's policy says of them.
    AllAlerts,
    /// Only the alerts the organization's security policy acts on with
    /// `error` or `warn`: the firewall reads nothing else.
    PolicyActions,
}

impl Query {
    fn parameters(self) -> &'static str {
        match self {
            Self::AllAlerts => {
                "alerts=true&compact=true&purlErrors=true&notFoundAlerts=true&poll=false"
            }
            Self::PolicyActions => {
                "alerts=true&compact=true&purlErrors=true&actions=error,warn&poll=false"
            }
        }
    }
}

/// What the organization's security policy does about an alert.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) enum AlertAction {
    Ignore,
    Monitor,
    Warn,
    Error,
}

impl AlertAction {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "error" => Some(Self::Error),
            "warn" => Some(Self::Warn),
            "monitor" => Some(Self::Monitor),
            "ignore" => Some(Self::Ignore),
            _ => None,
        }
    }
}

/// One alert in an answer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Alert {
    /// The alert type, such as `malware`; `None` when the row gave no
    /// usable type.
    pub(crate) kind: Option<String>,
    /// What the organization's policy does about it; `None` when the row
    /// named no action LPM knows.
    pub(crate) action: Option<AlertAction>,
    pub(crate) severity: Option<String>,
}

/// One row Socket.dev answered for a version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Row {
    /// An artifact row: its alerts, or `None` when it carried no alerts
    /// array.
    Artifact { alerts: Option<Vec<Alert>> },
    /// Socket.dev couldn't look the version up; a retryable error means it
    /// may yet.
    PurlError { retryable: bool },
}

/// Every row Socket.dev answered for one version: none when it answered
/// nothing for it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Answer {
    pub(crate) rows: Vec<Row>,
}

/// What one round of asking produced: an answer for every version a
/// request was answered for, and why asking stopped, if it did. Versions of
/// a batch after a failure go unanswered; earlier batches keep theirs.
#[derive(Debug, Default)]
pub(crate) struct Lookup {
    pub(crate) answers: HashMap<(String, String), Answer>,
    pub(crate) failure: Option<Failure>,
    /// How many requests reached Socket.dev, each of which spends quota.
    pub(crate) requests: usize,
}

/// Asks Socket.dev about `packages`, npm names and versions, `batch_size`
/// at a time, until `deadline`.
pub(crate) async fn lookup_in_batches(
    endpoint: &Endpoint,
    packages: &[(String, String)],
    batch_size: usize,
    deadline: tokio::time::Instant,
    query: Query,
) -> Result<Lookup, String> {
    let mut lookup = Lookup {
        answers: HashMap::with_capacity(packages.len()),
        failure: None,
        requests: 0,
    };
    if packages.is_empty() {
        return Ok(lookup);
    }
    let client = super::client()?;
    let organization = match organization::slug(&client, endpoint, deadline).await {
        Ok(organization) => organization,
        Err(failure) => {
            lookup.failure = Some(failure);
            return Ok(lookup);
        }
    };
    let url = format!(
        "{}/orgs/{}/purl?{}",
        endpoint.base,
        urlencoding::encode(&organization),
        query.parameters()
    );
    for batch in packages.chunks(batch_size.max(1)) {
        let purls = purls(batch);
        let answer = match remaining(deadline) {
            Ok(timeout) => {
                lookup.requests += 1;
                match client
                    .post(&url)
                    .bearer_auth(endpoint.token())
                    .timeout(timeout)
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(request_body(&purls))
                    .send()
                    .await
                {
                    Ok(response) => {
                        let status = response.status();
                        let body = read_body(response, MAX_RESPONSE_BYTES).await;
                        if matches!(
                            status,
                            reqwest::StatusCode::UNAUTHORIZED
                                | reqwest::StatusCode::FORBIDDEN
                                | reqwest::StatusCode::NOT_FOUND
                        ) {
                            organization::forget(endpoint);
                        }
                        body
                    }
                    Err(error) => Err(unreachable(error)),
                }
            }
            Err(failure) => Err(failure),
        };
        match answer {
            Ok(body) => {
                for (package, answer) in batch.iter().zip(parse_answer(&body, &purls)) {
                    lookup.answers.insert(package.clone(), answer);
                }
            }
            Err(failure) => {
                lookup.failure = Some(failure);
                break;
            }
        }
    }
    Ok(lookup)
}

/// The PURL of each of `batch`, in its order.
pub(crate) fn purls(batch: &[(String, String)]) -> Vec<String> {
    batch
        .iter()
        .map(|(name, version)| lpm_common::npm_package_purl(name, version))
        .collect()
}

fn request_body(purls: &[String]) -> Vec<u8> {
    let mut body = Vec::with_capacity(purls.iter().map(|purl| purl.len() + 12).sum::<usize>() + 16);
    body.extend_from_slice(b"{\"components\":[");
    for (index, purl) in purls.iter().enumerate() {
        if index > 0 {
            body.push(b',');
        }
        body.extend_from_slice(b"{\"purl\":");
        serde_json::to_writer(&mut body, purl).expect("a string always encodes as JSON");
        body.push(b'}');
    }
    body.extend_from_slice(b"]}");
    body
}

/// The answer for each of `purls`, in its order, from Socket.dev's
/// newline-delimited rows. A row counts for the version its `inputPurl`
/// names or, since compact answers may leave that out, the version its
/// `type`, `namespace`, `name` and `version` name; when it gives both they
/// must agree. A row whose identity is malformed, partial or of another
/// ecosystem answers for nothing.
pub(crate) fn parse_answer(body: &[u8], purls: &[String]) -> Vec<Answer> {
    let positions: HashMap<&str, usize> = purls
        .iter()
        .enumerate()
        .map(|(position, purl)| (purl.as_str(), position))
        .collect();
    let mut answers = vec![Answer::default(); purls.len()];
    for line in body.split(|byte| *byte == b'\n') {
        let Ok(row) = serde_json::from_slice::<serde_json::Value>(line) else {
            continue;
        };
        let answered = match row.get("_type").and_then(serde_json::Value::as_str) {
            Some("purlError") => row.get("value").and_then(|value| {
                let position = positions.get(value.get("inputPurl")?.as_str()?)?;
                let retryable = value
                    .get("retryable")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                Some((*position, Row::PurlError { retryable }))
            }),
            Some(_) => None,
            None => artifact_position(&row, &positions).map(|position| {
                (
                    position,
                    Row::Artifact {
                        alerts: alerts_of(&row),
                    },
                )
            }),
        };
        if let Some((position, row)) = answered {
            answers[position].rows.push(row);
        }
    }
    answers
}

fn alerts_of(row: &serde_json::Value) -> Option<Vec<Alert>> {
    let alerts = row.get("alerts")?.as_array()?;
    Some(
        alerts
            .iter()
            .map(|alert| {
                let text = |key: &str| {
                    alert
                        .get(key)
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|text| !text.is_empty())
                };
                Alert {
                    kind: text("type").map(str::to_string),
                    action: text("action").and_then(AlertAction::parse),
                    severity: text("severity").map(str::to_string),
                }
            })
            .collect(),
    )
}

/// How an artifact row names the release it answers for, by one of its two
/// identities.
enum Identity {
    Absent,
    /// Present, but not a well-formed npm release.
    Invalid,
    Purl(String),
}

/// The position of the version an artifact row answers for: the one its
/// `inputPurl` names and, when the row also names a release by its
/// coordinates, that same one; else the one its coordinates name.
fn artifact_position(row: &serde_json::Value, positions: &HashMap<&str, usize>) -> Option<usize> {
    match (input_identity(row), coordinates_identity(row)) {
        (Identity::Purl(input), Identity::Purl(coordinates)) => {
            let position = positions.get(input.as_str())?;
            (positions.get(coordinates.as_str()) == Some(position)).then_some(*position)
        }
        (Identity::Purl(purl), Identity::Absent) | (Identity::Absent, Identity::Purl(purl)) => {
            positions.get(purl.as_str()).copied()
        }
        _ => None,
    }
}

fn input_identity(row: &serde_json::Value) -> Identity {
    match row.get("inputPurl") {
        None | Some(serde_json::Value::Null) => Identity::Absent,
        Some(serde_json::Value::String(purl)) => Identity::Purl(purl.clone()),
        Some(_) => Identity::Invalid,
    }
}

/// The npm release an artifact row's `type`, `namespace`, `name` and
/// `version` name. A row claims coordinates with any of `type`, `name` or
/// `version`, even null, or a non-null `namespace`, and then every one it
/// needs must be a string.
fn coordinates_identity(row: &serde_json::Value) -> Identity {
    let claimed = ["type", "name", "version"]
        .iter()
        .any(|key| row.get(key).is_some())
        || row.get("namespace").is_some_and(|value| !value.is_null());
    if !claimed {
        return Identity::Absent;
    }
    let field = |key: &str| match row.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(text)) => Ok(Some(text.as_str())),
        Some(_) => Err(()),
    };
    let (Ok(Some("npm")), Ok(namespace), Ok(Some(name)), Ok(Some(version))) = (
        field("type"),
        field("namespace"),
        field("name"),
        field("version"),
    ) else {
        return Identity::Invalid;
    };
    let package = match namespace.filter(|namespace| !namespace.is_empty()) {
        Some(namespace) => {
            let scope = namespace
                .strip_prefix("%40")
                .or_else(|| namespace.strip_prefix('@'))
                .unwrap_or(namespace);
            format!("@{scope}/{name}")
        }
        None => name.to_string(),
    };
    Identity::Purl(lpm_common::npm_package_purl(&package, version))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn batch(packages: &[(&str, &str)]) -> Vec<(String, String)> {
        packages
            .iter()
            .map(|(name, version)| ((*name).to_string(), (*version).to_string()))
            .collect()
    }

    fn deadline() -> tokio::time::Instant {
        tokio::time::Instant::now() + Duration::from_secs(10)
    }

    fn alert(kind: &str, action: Option<AlertAction>) -> Alert {
        Alert {
            kind: Some(kind.to_string()),
            action,
            severity: None,
        }
    }

    #[test]
    fn rows_keep_each_alerts_type_policy_action_and_severity() {
        let packages = batch(&[("event-stream", "3.3.6"), ("odd", "1.0.0")]);
        let body = [
            r#"{"type":"npm","name":"event-stream","version":"3.3.6","alerts":[{"type":"criticalCVE","action":"warn","severity":"critical","key":"k"}]}"#,
            r#"{"type":"npm","name":"odd","version":"1.0.0","alerts":[{"type":" malware ","action":"block"},{"action":"error"}]}"#,
        ]
        .join("\n");

        let answers = parse_answer(body.as_bytes(), &purls(&packages));

        assert_eq!(
            answers[0].rows,
            [Row::Artifact {
                alerts: Some(vec![Alert {
                    kind: Some("criticalCVE".into()),
                    action: Some(AlertAction::Warn),
                    severity: Some("critical".into()),
                }])
            }]
        );
        assert_eq!(
            answers[1].rows,
            [Row::Artifact {
                alerts: Some(vec![
                    alert("malware", None),
                    Alert {
                        kind: None,
                        action: Some(AlertAction::Error),
                        severity: None
                    },
                ])
            }]
        );
    }

    #[test]
    fn every_row_for_a_version_is_kept_in_order_and_unanswered_versions_have_none() {
        let packages = batch(&[("tool", "1.0.0"), ("slow", "1.0.0"), ("missing", "1.0.0")]);
        let body = [
            r#"{"type":"npm","name":"tool","version":"1.0.0","alerts":[{"type":"malware","action":"error"}]}"#,
            r#"{"type":"npm","name":"tool","version":"1.0.0"}"#,
            r#"{"_type":"purlError","value":{"error":"timeout","inputPurl":"pkg:npm/slow@1.0.0","retryable":true}}"#,
            r#"{"_type":"summary","value":{}}"#,
            "not json",
        ]
        .join("\n");

        let answers = parse_answer(body.as_bytes(), &purls(&packages));

        assert_eq!(
            answers[0].rows,
            [
                Row::Artifact {
                    alerts: Some(vec![alert("malware", Some(AlertAction::Error))])
                },
                Row::Artifact { alerts: None },
            ]
        );
        assert_eq!(answers[1].rows, [Row::PurlError { retryable: true }]);
        assert!(answers[2].rows.is_empty());
    }

    #[test]
    fn rows_without_an_input_purl_match_by_namespace_name_and_version() {
        let packages = batch(&[("@acme/tool", "2.0.0"), ("plain", "1.0.0")]);
        let body = [
            r#"{"type":"npm","namespace":"@acme","name":"tool","version":"2.0.0","alerts":[]}"#,
            r#"{"type":"npm","namespace":"%40acme","name":"tool","version":"2.0.0","alerts":[]}"#,
            r#"{"type":"npm","name":"plain","version":"1.0.0","alerts":[]}"#,
            r#"{"type":"pypi","name":"plain","version":"1.0.0","alerts":[]}"#,
        ]
        .join("\n");

        let answers = parse_answer(body.as_bytes(), &purls(&packages));

        assert_eq!(answers[0].rows.len(), 2);
        assert_eq!(answers[1].rows.len(), 1);
    }

    #[test]
    fn a_row_whose_identity_is_invalid_partial_or_contradictory_answers_for_nothing() {
        let packages = batch(&[
            ("pypi", "1.0.0"),
            ("partial", "1.0.0"),
            ("requested", "1.0.0"),
            ("numbered", "1.0.0"),
            ("unscoped", "1.0.0"),
            ("nulls", "1.0.0"),
        ]);
        let body = [
            r#"{"inputPurl":"pkg:npm/pypi@1.0.0","type":"pypi","name":"pypi","version":"1.0.0","alerts":[]}"#,
            r#"{"inputPurl":"pkg:npm/partial@1.0.0","type":"npm","name":"partial","alerts":[]}"#,
            r#"{"inputPurl":"pkg:npm/unrequested@1.0.0","type":"npm","name":"requested","version":"1.0.0","alerts":[]}"#,
            r#"{"inputPurl":7,"type":"npm","name":"numbered","version":"1.0.0","alerts":[]}"#,
            r#"{"type":"npm","namespace":7,"name":"unscoped","version":"1.0.0","alerts":[]}"#,
            r#"{"inputPurl":"pkg:npm/nulls@1.0.0","type":null,"name":null,"version":null,"alerts":[]}"#,
        ]
        .join("\n");

        let answers = parse_answer(body.as_bytes(), &purls(&packages));

        assert!(
            answers.iter().all(|answer| answer.rows.is_empty()),
            "{answers:?}"
        );
    }

    #[test]
    fn the_request_body_names_each_purl_as_a_json_component() {
        let body = request_body(&purls(&batch(&[("@acme/tool", "1.0.0"), ("a\"b", "1")])));
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(
            parsed,
            serde_json::json!({"components": [
                {"purl": lpm_common::npm_package_purl("@acme/tool", "1.0.0")},
                {"purl": lpm_common::npm_package_purl("a\"b", "1")},
            ]})
        );
    }

    #[test]
    fn the_firewall_asks_only_for_alerts_its_policy_acts_on() {
        assert!(
            Query::PolicyActions
                .parameters()
                .contains("actions=error,warn")
        );
        assert!(!Query::AllAlerts.parameters().contains("actions="));
        assert!(
            Query::AllAlerts
                .parameters()
                .contains("notFoundAlerts=true")
        );
    }

    async fn socket_with_batches(statuses: &[u16]) -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let server = wiremock::MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v0/organizations"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "organizations": { "1": { "slug": "acme" } }
            })))
            .mount(&server)
            .await;
        for status in statuses {
            let body = r#"{"type":"npm","name":"bad","version":"1.0.0","alerts":[{"type":"malware","action":"error"}]}"#;
            Mock::given(method("POST"))
                .and(path("/v0/orgs/acme/purl"))
                .respond_with(ResponseTemplate::new(*status).set_body_string(body))
                .up_to_n_times(1)
                .mount(&server)
                .await;
        }
        server
    }

    fn isolated_home() -> (tempfile::TempDir, crate::test_env::ScopedEnv) {
        let home = tempfile::tempdir().unwrap();
        let env = crate::test_env::ScopedEnv::set([("LPM_HOME", home.path().into())]);
        (home, env)
    }

    #[tokio::test]
    async fn a_round_whose_deadline_already_passed_asks_nothing() {
        let (_home, _env) = isolated_home();
        let server = socket_with_batches(&[200, 200]).await;
        let endpoint = Endpoint::for_test(format!("{}/v0", server.uri()), "token");
        let packages = batch(&[("bad", "1.0.0"), ("later", "1.0.0")]);

        let lookup = lookup_in_batches(
            &endpoint,
            &packages,
            1,
            tokio::time::Instant::now(),
            Query::AllAlerts,
        )
        .await
        .unwrap();

        assert!(lookup.answers.is_empty());
        assert_eq!(lookup.requests, 0);
        assert!(lookup.failure.unwrap().reason.contains("in time"));
    }

    #[tokio::test]
    async fn no_versions_ask_nothing_not_even_the_organization() {
        let (_home, _env) = isolated_home();
        let server = wiremock::MockServer::start().await;
        let endpoint = Endpoint::for_test(format!("{}/v0", server.uri()), "token");

        let lookup = lookup_in_batches(&endpoint, &[], 64, deadline(), Query::PolicyActions)
            .await
            .unwrap();

        assert!(lookup.failure.is_none());
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_failed_batch_keeps_the_answers_earlier_batches_gave() {
        let (_home, _env) = isolated_home();
        let server = socket_with_batches(&[200, 503]).await;
        let endpoint = Endpoint::for_test(format!("{}/v0", server.uri()), "token");
        let packages = batch(&[("bad", "1.0.0"), ("later", "1.0.0")]);

        let lookup = lookup_in_batches(&endpoint, &packages, 1, deadline(), Query::PolicyActions)
            .await
            .unwrap();

        assert_eq!(
            lookup.answers[&("bad".to_string(), "1.0.0".to_string())].rows,
            [Row::Artifact {
                alerts: Some(vec![alert("malware", Some(AlertAction::Error))])
            }]
        );
        assert!(
            !lookup
                .answers
                .contains_key(&("later".to_string(), "1.0.0".to_string()))
        );
        assert_eq!(lookup.requests, 2);
        assert!(lookup.failure.unwrap().reason.contains("503"));
    }

    #[tokio::test]
    async fn a_refused_lookup_forgets_the_remembered_organization() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let (_home, _env) = isolated_home();
        let server = wiremock::MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v0/organizations"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "organizations": { "1": { "slug": "acme" } }
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/purl"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let endpoint = Endpoint::for_test(format!("{}/v0", server.uri()), "token");
        let packages = batch(&[("tool", "1.0.0")]);

        for _ in 0..2 {
            let lookup =
                lookup_in_batches(&endpoint, &packages, 64, deadline(), Query::PolicyActions)
                    .await
                    .unwrap();
            assert!(lookup.failure.is_some());
        }
    }

    #[tokio::test]
    async fn a_deadline_reached_mid_round_keeps_the_batches_answered_before_it() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let (_home, _env) = isolated_home();
        let server = socket_with_batches(&[200]).await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/purl"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
            .mount(&server)
            .await;
        let endpoint = Endpoint::for_test(format!("{}/v0", server.uri()), "token");
        let packages = batch(&[("bad", "1.0.0"), ("later", "1.0.0")]);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);

        let lookup = lookup_in_batches(&endpoint, &packages, 1, deadline, Query::AllAlerts)
            .await
            .unwrap();

        assert!(
            lookup
                .answers
                .contains_key(&("bad".to_string(), "1.0.0".to_string()))
        );
        assert!(
            !lookup
                .answers
                .contains_key(&("later".to_string(), "1.0.0".to_string()))
        );
        assert!(lookup.failure.is_some());
        assert!(tokio::time::Instant::now() < deadline + Duration::from_secs(5));
    }
}
