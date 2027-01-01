use super::RegistryClient;
use super::transport::{BODY_READ_ATTEMPTS, body_retry_delay};
use lpm_common::LpmError;

/// A metadata answer whose body can be requested again.
///
/// Its headers arrived, so the transport's retries are spent on it; a body
/// that breaks off after that is still the network's failure, and the
/// metadata readers request it again (see [`MetadataBodyRetry`]) instead of
/// failing the install. Answers built from a plain [`reqwest::Response`]
/// carry no replay and fail on the first broken body.
pub(super) struct MetadataResponse<'c> {
    response: reqwest::Response,
    replay: Option<MetadataReplay<'c>>,
}

impl<'c> MetadataResponse<'c> {
    pub(super) fn new(response: reqwest::Response, replay: Option<MetadataReplay<'c>>) -> Self {
        Self { response, replay }
    }

    pub(super) fn into_parts(self) -> (reqwest::Response, MetadataBodyRetry<'c>) {
        let replay = self.replay.map(|replay| {
            let document = DocumentHeaders::of(self.response.headers());
            (replay, document)
        });
        (
            self.response,
            MetadataBodyRetry {
                replay,
                failures: 0,
            },
        )
    }

    pub(super) fn into_response(self) -> reqwest::Response {
        self.response
    }
}

impl From<reqwest::Response> for MetadataResponse<'_> {
    fn from(response: reqwest::Response) -> Self {
        Self::new(response, None)
    }
}

impl std::ops::Deref for MetadataResponse<'_> {
    type Target = reqwest::Response;

    fn deref(&self) -> &reqwest::Response {
        &self.response
    }
}

/// How a metadata request is sent again after its body broke off.
///
/// The copy asks for the whole, current document: no cache validator, since
/// the first answer already showed the cached copy is stale and a `304` can't
/// stand in for a body, and no range, since only whole-document readers
/// replay. It goes out on the default transport, never HTTP/3, whose broken
/// bodies are what the replay recovers from when it is opted into.
pub(super) struct MetadataReplay<'c> {
    client: &'c RegistryClient,
    request: reqwest::Request,
    route: MetadataRoute<'c>,
}

/// The transport a metadata request went out on, so its replay takes the
/// same one.
pub(super) enum MetadataRoute<'c> {
    Package {
        auth: Option<&'c crate::npmrc::RegistryAuth>,
    },
    PolicyLane {
        lane: usize,
        auth: Option<&'c crate::npmrc::RegistryAuth>,
    },
}

impl<'c> MetadataReplay<'c> {
    /// A replay of `request`, or `None` when its body can't be sent twice.
    pub(super) fn of(
        client: &'c RegistryClient,
        request: &reqwest::Request,
        route: MetadataRoute<'c>,
    ) -> Option<Self> {
        Some(Self {
            client,
            request: request.try_clone()?,
            route,
        })
    }

    /// The request a replay sends.
    fn request(&self) -> Result<reqwest::Request, LpmError> {
        let mut request = self.request.try_clone().ok_or_else(|| {
            LpmError::Network("request body cannot be retried (not cloneable)".into())
        })?;
        if request.version() == reqwest::Version::HTTP_3 {
            *request.version_mut() = reqwest::Version::default();
        }
        let headers = request.headers_mut();
        for name in [
            reqwest::header::IF_NONE_MATCH,
            reqwest::header::IF_MODIFIED_SINCE,
            reqwest::header::RANGE,
            reqwest::header::IF_RANGE,
        ] {
            headers.remove(name);
        }
        Ok(request)
    }

    /// Sends the request again. Only a success answers: a refusal comes back
    /// as the registry's error, anything else as a network error.
    async fn send(&self) -> Result<reqwest::Response, LpmError> {
        let request = self.request()?;
        let response = match self.route {
            MetadataRoute::Package { auth } => {
                self.client
                    .send_built_package_metadata_request(request, auth)
                    .await?
            }
            MetadataRoute::PolicyLane { lane, auth } => {
                self.client
                    .send_built_policy_metadata_request_on_lane(request, lane, auth)
                    .await?
            }
        };
        if !response.status().is_success() {
            return Err(LpmError::Network(format!(
                "the registry answered {} when the metadata was requested again",
                response.status()
            )));
        }
        Ok(response)
    }
}

/// What a reader's caller takes from the first answer and stores its body
/// under: the validator and the caching rules the answer's headers make,
/// `Age` included. A replay that answers with others is another document,
/// or the same one under other rules, and its body can't be stored as the
/// first answer's.
struct DocumentHeaders {
    etag: Option<reqwest::header::HeaderValue>,
    directive: super::cache::MetadataCacheDirective,
}

impl DocumentHeaders {
    fn of(headers: &reqwest::header::HeaderMap) -> Self {
        Self {
            etag: headers.get(reqwest::header::ETAG).cloned(),
            directive: RegistryClient::metadata_cache_directive(headers),
        }
    }

    fn match_answer(&self, headers: &reqwest::header::HeaderMap) -> bool {
        headers.get(reqwest::header::ETAG) == self.etag.as_ref()
            && RegistryClient::metadata_cache_directive(headers) == self.directive
    }
}

/// The reads left for one metadata answer whose body can break off.
pub(super) struct MetadataBodyRetry<'c> {
    replay: Option<(MetadataReplay<'c>, DocumentHeaders)>,
    failures: u32,
}

impl MetadataBodyRetry<'_> {
    /// Called after a body broke off with `error`: waits out the backoff and
    /// returns the first answer's document requested again. A replay that
    /// answers another document is a read spent. `Ok(None)` when the answer
    /// can't be replayed or its [`BODY_READ_ATTEMPTS`] reads are spent, so the
    /// caller fails with `error`; `Err` with the replay's own failure.
    pub(super) async fn after_broken_body(
        &mut self,
        error: &(dyn std::fmt::Display + Sync),
    ) -> Result<Option<reqwest::Response>, LpmError> {
        let Some((replay, document)) = self.replay.as_ref() else {
            return Ok(None);
        };
        loop {
            self.failures += 1;
            if self.failures >= BODY_READ_ATTEMPTS {
                return Ok(None);
            }
            let delay = body_retry_delay(self.failures);
            tracing::debug!(
                failures = self.failures,
                delay_ms = delay.as_millis() as u64,
                "requesting metadata again after its body broke off: {error}"
            );
            tokio::time::sleep(delay).await;
            let response = replay.send().await?;
            if document.match_answer(response.headers()) {
                return Ok(Some(response));
            }
            tracing::debug!(
                "the metadata requested again answered another document than the one whose body broke off"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replay_asks_for_the_whole_current_document_on_the_default_transport() {
        let client = RegistryClient::new();
        let mut request = reqwest::Client::new()
            .get("https://registry.example/pkg")
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::IF_NONE_MATCH, "\"v1\"")
            .header(
                reqwest::header::IF_MODIFIED_SINCE,
                "Sat, 01 Jan 2000 00:00:00 GMT",
            )
            .header(reqwest::header::RANGE, "bytes=-65536")
            .header(reqwest::header::IF_RANGE, "\"v1\"")
            .build()
            .unwrap();
        *request.version_mut() = reqwest::Version::HTTP_3;

        let replayed = MetadataReplay::of(
            &client,
            &request,
            MetadataRoute::PolicyLane {
                lane: 0,
                auth: None,
            },
        )
        .unwrap()
        .request()
        .unwrap();

        let headers = replayed.headers();
        assert_eq!(headers.len(), 1, "{headers:?}");
        assert_eq!(headers[reqwest::header::ACCEPT], "application/json");
        assert_eq!(replayed.url().as_str(), "https://registry.example/pkg");
        assert_ne!(replayed.version(), reqwest::Version::HTTP_3);
    }

    #[test]
    fn an_answer_is_the_same_document_only_with_the_same_validator_and_cache_directive() {
        let headers = |etag: Option<&str>, cache_control: &[&str], age: &str| {
            let mut headers = reqwest::header::HeaderMap::new();
            if let Some(etag) = etag {
                headers.insert(reqwest::header::ETAG, etag.parse().unwrap());
            }
            for value in cache_control {
                headers.append(reqwest::header::CACHE_CONTROL, value.parse().unwrap());
            }
            headers.insert(reqwest::header::AGE, age.parse().unwrap());
            headers
        };
        let first = DocumentHeaders::of(&headers(Some("\"v2\""), &["max-age=300"], "120"));

        assert!(first.match_answer(&headers(Some("\"v2\""), &["max-age=300"], "30")));
        assert!(first.match_answer(&headers(Some("\"v2\""), &["max-age = 300"], "30")));
        assert!(!first.match_answer(&headers(Some("\"v1\""), &["max-age=300"], "120")));
        assert!(!first.match_answer(&headers(None, &["max-age=300"], "120")));
        assert!(!first.match_answer(&headers(Some("\"v2\""), &["no-store"], "120")));
        assert!(!first.match_answer(&headers(
            Some("\"v2\""),
            &["max-age=300", "no-store"],
            "120"
        )));
        assert!(
            !first.match_answer(&headers(Some("\"v2\""), &["max-age=300"], "600")),
            "a copy older than its lifetime may not be reused when stale"
        );
        assert!(
            DocumentHeaders::of(&headers(None, &[], "0")).match_answer(&headers(None, &[], "0"))
        );
    }
}
