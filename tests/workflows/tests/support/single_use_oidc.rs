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
/// The publish token a publish exchange gives.
pub const PUBLISH_TOKEN: &str = "exchanged-publish-token";

#[derive(Clone, Default)]
struct SingleUseExchange {
    exchanged: Arc<Mutex<HashSet<String>>>,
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
        let issued = match scope.as_deref() {
            Some("read") => READ_TOKEN,
            Some("publish") => PUBLISH_TOKEN,
            _ => {
                return ResponseTemplate::new(400)
                    .set_body_json(serde_json::json!({ "error": "unknown scope" }));
            }
        };
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": issued,
            "expiresAt": "2030-01-01T00:00:00Z",
        }))
    }
}

/// Mounts the exchange on `server`.
pub async fn mount(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/api/registry/-/token/oidc"))
        .respond_with(SingleUseExchange::default())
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
