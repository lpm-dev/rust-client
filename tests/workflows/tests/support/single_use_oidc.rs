#![allow(dead_code)]
//! LPM.dev's OIDC exchange as it treats provider tokens: each one once, a
//! read and a publish alike, and a repeat refused with
//! `409 OIDC_ASSERTION_REUSED`.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

/// The read token a read exchange gives.
pub const READ_TOKEN: &str = "exchanged-read-token";

/// The publish token the `nth` publish exchange (from 0) for `package` gives.
pub fn publish_token_for(package: &str, nth: usize) -> String {
    format!("exchanged-publish-token:{package}:{nth}")
}

/// A regex matching the bearer of any publish token for `package`.
pub fn any_publish_bearer_for(package: &str) -> String {
    format!(
        "^Bearer {}:[0-9]+$",
        regex_escape(&format!("exchanged-publish-token:{package}"))
    )
}

fn regex_escape(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            let escape = "\\.+*?()|[]{}^$".contains(c);
            escape.then_some('\\').into_iter().chain(Some(c))
        })
        .collect()
}

#[derive(Clone, Default)]
struct SingleUseExchange {
    exchanged: Arc<Mutex<HashSet<String>>>,
    /// How many publish tokens each package has got so far.
    issued: Arc<Mutex<std::collections::HashMap<String, usize>>>,
    /// How long a publish token lasts, if not past the test.
    publish_lifetime: Option<lpm_common::timestamp::Duration>,
}

impl Respond for SingleUseExchange {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
        let Some(token) = body["token"].as_str() else {
            return ResponseTemplate::new(400)
                .set_body_json(serde_json::json!({ "error": "token is required" }));
        };
        if !self.exchanged.lock().unwrap().insert(token.to_owned()) {
            return ResponseTemplate::new(409).set_body_json(serde_json::json!({
                "code": "OIDC_ASSERTION_REUSED",
                "error": "This OIDC assertion has already been exchanged",
            }));
        }
        let scope = request
            .url
            .query_pairs()
            .find_map(|(key, value)| (key == "scope").then(|| value.into_owned()));
        let (issued, lifetime) = match scope.as_deref() {
            Some("read") => (READ_TOKEN.to_owned(), None),
            Some("publish") => {
                let package = body["package"].as_str().unwrap_or_default().to_owned();
                let mut issued = self.issued.lock().unwrap();
                let nth = issued.entry(package.clone()).or_default();
                let token = publish_token_for(&package, *nth);
                *nth += 1;
                (token, self.publish_lifetime)
            }
            _ => {
                return ResponseTemplate::new(400)
                    .set_body_json(serde_json::json!({ "error": "unknown scope" }));
            }
        };
        let expires_at = lifetime.map_or_else(
            || "2030-01-01T00:00:00Z".to_owned(),
            |lifetime| (lpm_common::Timestamp::now() + lifetime).to_rfc3339(),
        );
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": issued,
            "expiresAt": expires_at,
        }))
    }
}

/// Mounts the exchange on `server`.
pub async fn mount(server: &MockServer) {
    mount_exchange(server, SingleUseExchange::default()).await;
}

/// Mounts the exchange on `server`, with publish tokens that last
/// `seconds`.
pub async fn mount_with_publish_tokens_lasting(server: &MockServer, seconds: i64) {
    let exchange = SingleUseExchange {
        publish_lifetime: Some(lpm_common::timestamp::Duration::seconds(seconds)),
        ..SingleUseExchange::default()
    };
    mount_exchange(server, exchange).await;
}

async fn mount_exchange(server: &MockServer, exchange: SingleUseExchange) {
    Mock::given(method("POST"))
        .and(path("/api/registry/-/token/oidc"))
        .respond_with(exchange)
        .mount(server)
        .await;
}

/// The provider token each exchange `server` received sent, in order, with
/// its scope.
pub async fn exchanges(server: &MockServer) -> Vec<(String, String)> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|request| request.url.path() == "/api/registry/-/token/oidc")
        .map(|request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
            let scope = request
                .url
                .query_pairs()
                .find_map(|(key, value)| (key == "scope").then(|| value.into_owned()))
                .unwrap_or_default();
            (scope, body["token"].as_str().unwrap_or_default().to_owned())
        })
        .collect()
}
