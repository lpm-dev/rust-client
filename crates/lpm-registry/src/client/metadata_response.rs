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
        (
            self.response,
            MetadataBodyRetry {
                replay: self.replay,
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
/// replay.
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
    PolicyLane(usize),
}

impl<'c> MetadataReplay<'c> {
    /// A replay of `request`, or `None` when its body can't be sent twice.
    pub(super) fn of(
        client: &'c RegistryClient,
        request: &reqwest::Request,
        route: MetadataRoute<'c>,
    ) -> Option<Self> {
        let mut request = request.try_clone()?;
        let headers = request.headers_mut();
        headers.remove(reqwest::header::IF_NONE_MATCH);
        headers.remove(reqwest::header::IF_MODIFIED_SINCE);
        headers.remove(reqwest::header::RANGE);
        headers.remove(reqwest::header::IF_RANGE);
        Some(Self {
            client,
            request,
            route,
        })
    }

    /// Sends the request again. Only a success answers: anything else means
    /// the registry no longer serves what the first answer started to.
    pub(super) async fn send(&self) -> Result<reqwest::Response, LpmError> {
        let request = self.request.try_clone().ok_or_else(|| {
            LpmError::Network("request body cannot be retried (not cloneable)".into())
        })?;
        let response = match self.route {
            MetadataRoute::Package { auth } => {
                self.client
                    .send_built_package_metadata_request(request, auth)
                    .await?
            }
            MetadataRoute::PolicyLane(lane) => {
                self.client
                    .send_built_policy_metadata_request_on_lane(request, lane)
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

/// The reads left for one metadata answer whose body can break off.
pub(super) struct MetadataBodyRetry<'c> {
    replay: Option<MetadataReplay<'c>>,
    failures: u32,
}

impl MetadataBodyRetry<'_> {
    /// Called after a body broke off with `error`: waits out the backoff and
    /// returns the answer requested again. `None` when the answer can't be
    /// replayed, its [`BODY_READ_ATTEMPTS`] reads are spent, or the new
    /// request failed; the caller then fails with `error`.
    pub(super) async fn after_broken_body(
        &mut self,
        error: &(dyn std::fmt::Display + Sync),
    ) -> Option<reqwest::Response> {
        let replay = self.replay.as_ref()?;
        self.failures += 1;
        if self.failures >= BODY_READ_ATTEMPTS {
            return None;
        }
        let delay = body_retry_delay(self.failures);
        tracing::debug!(
            failures = self.failures,
            delay_ms = delay.as_millis() as u64,
            "requesting metadata again after its body broke off: {error}"
        );
        tokio::time::sleep(delay).await;
        match replay.send().await {
            Ok(response) => Some(response),
            Err(replay_error) => {
                tracing::debug!("requesting metadata again failed: {replay_error}");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replay_asks_for_the_whole_current_document_with_the_same_other_headers() {
        let client = RegistryClient::new();
        let request = reqwest::Client::new()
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

        let replay = MetadataReplay::of(&client, &request, MetadataRoute::PolicyLane(0)).unwrap();

        let headers = replay.request.headers();
        assert_eq!(headers.len(), 1, "{headers:?}");
        assert_eq!(headers[reqwest::header::ACCEPT], "application/json");
        assert_eq!(
            replay.request.url().as_str(),
            "https://registry.example/pkg"
        );
    }
}
