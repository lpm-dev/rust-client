//! The organization a Socket.dev token belongs to. Its slug names every
//! package lookup, and LPM remembers it for a day per API and token, so an
//! install doesn't spend a request and quota on asking again.

use super::{Endpoint, Failure, MAX_ORGANIZATIONS_BYTES, read_body, remaining, unreachable};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

const REMEMBER_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_REMEMBERED_BYTES: u64 = 4 * 1024;

#[derive(Serialize, Deserialize)]
struct Remembered {
    slug: String,
    at_ms: u64,
}

/// The organization slug for `endpoint`'s token: remembered when LPM asked
/// within the day, asked of Socket.dev otherwise.
pub(super) async fn slug(
    client: &reqwest::Client,
    endpoint: &Endpoint,
    deadline: tokio::time::Instant,
) -> Result<String, Failure> {
    let path = remembered_path(endpoint);
    let now_ms = now_ms();
    if let Some(slug) = path.as_ref().and_then(|path| recall(path, now_ms)) {
        return Ok(slug);
    }
    let slug = fetch(client, endpoint, deadline).await?;
    if let Some(path) = &path {
        remember(path, &slug, now_ms);
    }
    Ok(slug)
}

/// Forgets the slug remembered for `endpoint`'s token, after Socket.dev
/// refused a lookup made with it.
pub(super) fn forget(endpoint: &Endpoint) {
    if let Some(path) = remembered_path(endpoint) {
        let _ = std::fs::remove_file(path);
    }
}

/// Forgets every remembered slug.
pub(super) fn forget_all() {
    if let Some(directory) = directory() {
        let _ = std::fs::remove_dir_all(directory);
    }
}

pub(super) async fn fetch(
    client: &reqwest::Client,
    endpoint: &Endpoint,
    deadline: tokio::time::Instant,
) -> Result<String, Failure> {
    let response = client
        .get(format!("{}/organizations", endpoint.base))
        .bearer_auth(endpoint.token())
        .timeout(remaining(deadline)?)
        .send()
        .await
        .map_err(unreachable)?;
    let body = read_body(response, MAX_ORGANIZATIONS_BYTES).await?;
    let parsed: serde_json::Value = serde_json::from_slice(&body).map_err(|error| {
        Failure::new(format!(
            "Socket.dev returned an unreadable organization list: {error}"
        ))
    })?;
    let mut slugs: Vec<&str> = parsed
        .get("organizations")
        .and_then(serde_json::Value::as_object)
        .map(|organizations| {
            organizations
                .values()
                .filter_map(|organization| organization.get("slug")?.as_str())
                .collect()
        })
        .unwrap_or_default();
    if !slugs.iter().all(|slug| is_organization_slug(slug)) {
        return Err(Failure::new(
            "Socket.dev named an organization whose slug LPM won't put in a URL",
        ));
    }
    slugs.sort_unstable();
    match slugs.as_slice() {
        [slug] => Ok((*slug).to_string()),
        [] => Err(Failure::new(
            "the Socket.dev token belongs to no organization",
        )),
        _ => Err(Failure::new(format!(
            "the Socket.dev token belongs to several organizations ({}); use an organization token",
            slugs.join(", ")
        ))),
    }
}

/// Whether `slug` looks like a Socket.dev organization slug: letters,
/// digits, `-`, `_` and `.`, not starting with a dot.
fn is_organization_slug(slug: &str) -> bool {
    (1..=128).contains(&slug.len())
        && !slug.starts_with('.')
        && slug
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

fn directory() -> Option<PathBuf> {
    let mut path = lpm_common::LpmRoot::from_env().ok()?.cache_root();
    path.push("socket-dev");
    path.push("organizations");
    Some(path)
}

fn remembered_path(endpoint: &Endpoint) -> Option<PathBuf> {
    let mut path = directory()?;
    path.push(format!("{}.json", endpoint.fingerprint("organization-v1")));
    Some(path)
}

fn recall(path: &std::path::Path, now_ms: u64) -> Option<String> {
    let bytes = lpm_common::read_capped_state_file(path, MAX_REMEMBERED_BYTES).ok()??;
    let remembered: Remembered = serde_json::from_slice(&bytes).ok()?;
    let fresh = remembered.at_ms <= now_ms && now_ms - remembered.at_ms < REMEMBER_MS;
    (fresh && is_organization_slug(&remembered.slug)).then_some(remembered.slug)
}

fn remember(path: &std::path::Path, slug: &str, now_ms: u64) {
    let Ok(content) = serde_json::to_vec(&Remembered {
        slug: slug.to_string(),
        at_ms: now_ms,
    }) else {
        return;
    };
    if let Some(parent) = path.parent()
        && std::fs::create_dir_all(parent).is_ok()
    {
        let _ = lpm_common::write_file_atomic(path, content);
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    fn deadline() -> tokio::time::Instant {
        tokio::time::Instant::now() + std::time::Duration::from_secs(10)
    }

    async fn organizations(server: &wiremock::MockServer, slug: &str, expected_calls: u64) {
        Mock::given(method("GET"))
            .and(path("/v0/organizations"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "organizations": { "1": { "slug": slug } }
            })))
            .expect(expected_calls)
            .mount(server)
            .await;
    }

    #[test]
    fn organization_slugs_are_plain_url_segments() {
        assert!(is_organization_slug("acme"));
        assert!(is_organization_slug("acme-inc_2.0"));
        assert!(!is_organization_slug(""));
        assert!(!is_organization_slug(".."));
        assert!(!is_organization_slug("acme/../other"));
        assert!(!is_organization_slug("acme?x=1"));
    }

    #[tokio::test]
    async fn a_remembered_slug_spares_the_next_lookup_a_request_until_forgotten() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([("LPM_HOME", home.path().into())]);
        let server = wiremock::MockServer::start().await;
        organizations(&server, "acme", 2).await;
        let endpoint = Endpoint::for_test(format!("{}/v0", server.uri()), "token");
        let client = super::super::client().unwrap();

        assert_eq!(slug(&client, &endpoint, deadline()).await.unwrap(), "acme");
        assert_eq!(slug(&client, &endpoint, deadline()).await.unwrap(), "acme");
        forget(&endpoint);
        assert_eq!(slug(&client, &endpoint, deadline()).await.unwrap(), "acme");
    }

    #[tokio::test]
    async fn another_token_never_reads_the_slug_remembered_for_the_first() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([("LPM_HOME", home.path().into())]);
        let server = wiremock::MockServer::start().await;
        organizations(&server, "acme", 2).await;
        let client = super::super::client().unwrap();
        let first = Endpoint::for_test(format!("{}/v0", server.uri()), "first");
        let second = Endpoint::for_test(format!("{}/v0", server.uri()), "second");

        slug(&client, &first, deadline()).await.unwrap();
        slug(&client, &second, deadline()).await.unwrap();

        let remembered = std::fs::read_dir(directory().unwrap()).unwrap().count();
        assert_eq!(remembered, 2);
        let written: Vec<String> = std::fs::read_dir(directory().unwrap())
            .unwrap()
            .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
            .collect();
        assert!(
            written
                .iter()
                .all(|content| !content.contains("first") && !content.contains("second")),
            "a remembered slug must never write the token down: {written:?}"
        );
    }

    #[test]
    fn a_slug_remembered_over_a_day_ago_or_in_the_future_is_asked_again() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join("slug.json");
        let now = 10 * REMEMBER_MS;
        for (at_ms, recalled) in [
            (now, true),
            (now - REMEMBER_MS + 1, true),
            (now - REMEMBER_MS, false),
            (now + 1, false),
        ] {
            remember(&file, "acme", at_ms);
            assert_eq!(recall(&file, now).is_some(), recalled, "at {at_ms}");
        }
    }

    #[tokio::test]
    async fn a_redirect_is_never_followed_with_the_token() {
        let server = wiremock::MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v0/organizations"))
            .respond_with(
                ResponseTemplate::new(307).insert_header("location", "/elsewhere/organizations"),
            )
            .mount(&server)
            .await;
        let endpoint = Endpoint::for_test(format!("{}/v0", server.uri()), "token");

        let failure = fetch(&super::super::client().unwrap(), &endpoint, deadline())
            .await
            .unwrap_err();

        assert!(failure.reason.contains("307"), "{failure:?}");
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
    }
}
