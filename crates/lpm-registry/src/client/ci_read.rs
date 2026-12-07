//! A CI job's OIDC identity, exchanged for a short-lived LPM read token the
//! first time a package read is refused while the job has no credential of
//! its own. Installs of public packages never ask for one.

use futures::future::BoxFuture;
use lpm_common::LpmError;
use secrecy::{ExposeSecret, SecretString};
use std::sync::Arc;

/// Exchanges the job's OIDC token for an LPM read token. It reports its own
/// failure, which leaves the refused read's error as it was.
pub type CiReadExchange =
    Arc<dyn Fn() -> BoxFuture<'static, Result<String, LpmError>> + Send + Sync>;

/// One exchange for every clone of a client, and what it came to.
pub(super) struct CiReadCredential {
    /// The registry the exchange asks, and the only one its token is sent to.
    registry_url: String,
    exchange: CiReadExchange,
    outcome: tokio::sync::OnceCell<Option<SecretString>>,
}

impl CiReadCredential {
    pub(super) fn new(registry_url: String, exchange: CiReadExchange) -> Self {
        Self {
            registry_url,
            exchange,
            outcome: tokio::sync::OnceCell::new(),
        }
    }

    /// Whether this credential belongs to the registry at `base_url`.
    pub(super) fn serves(&self, base_url: &str) -> bool {
        self.registry_url == base_url
    }

    /// The token, once an exchange got one.
    pub(super) fn token(&self) -> Option<String> {
        self.outcome
            .get()
            .and_then(Option::as_ref)
            .map(|token| token.expose_secret().to_owned())
    }

    /// Exchanges the job's token, the first time any clone asks; later
    /// callers wait for that exchange and share what it came to. Whether a
    /// token is now at hand. A failed exchange isn't tried again: the read
    /// that needed it reports its own refusal, and the exchange reports why
    /// it failed.
    pub(super) async fn obtain(&self) -> bool {
        self.outcome
            .get_or_init(|| async { (self.exchange)().await.ok().map(SecretString::from) })
            .await
            .is_some()
    }
}
