//! A CI job's OIDC identity, exchanged for a short-lived LPM read token when a
//! package read is refused while the job has no credential of its own, or
//! when a caller needs one up front. Installs of public packages never ask
//! for one.

use futures::future::BoxFuture;
use lpm_common::LpmError;
use secrecy::{ExposeSecret, SecretString};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

/// A read token an exchange got, and when the registry stops taking it.
#[derive(Debug, Clone)]
pub struct CiReadToken {
    pub token: String,
    pub expires_at: Option<SystemTime>,
}

/// What an exchange is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CiReadPurpose {
    /// A package read was refused while the job had no credential. Only an
    /// OIDC source a read may spend serves it: one minted for reads, or one
    /// that mints a fresh assertion each time. The job's own fixed assertion,
    /// such as a GitLab `id_tokens` one, is spent by its first exchange, and
    /// a later `lpm publish` needs it.
    RefusedRead,
    /// A caller needs a token before anything is refused, as the npm
    /// firewall's checks do.
    Upfront,
}

/// Whether a package read the registry refused may start an exchange, or why
/// it may not, which the refusal then reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CiRefusedReads {
    Exchange,
    Decline {
        /// Why a read refused for want of a credential doesn't exchange.
        refused: String,
        /// Why the read token an up-front exchange got isn't renewed once
        /// the registry stops taking it.
        renewal: String,
    },
}

/// Exchanges the job's OIDC token for an LPM read token from the registry of
/// the client it's handed, over that client's TLS settings.
pub type CiReadExchange = Arc<
    dyn Fn(
            super::RegistryClient,
            CiReadPurpose,
        ) -> BoxFuture<'static, Result<CiReadToken, LpmError>>
        + Send
        + Sync,
>;

/// The most exchanges one process makes: the first, and renewals of a token
/// that expired or that the registry stopped taking. LPM.dev takes 10
/// exchanges a minute for one repository or Vercel project environment, and
/// 60 an hour for one Vercel deployment, which a CI matrix shares.
const MAX_EXCHANGES: u32 = 3;

/// How long before its expiry a token is no longer sent, so a request can't
/// arrive just after it lapsed.
const EXPIRY_MARGIN: Duration = Duration::from_secs(60);

/// One credential for every clone of a client.
pub(super) struct CiReadCredential {
    /// The registry the exchange asks, and the only one its token is sent to.
    registry_url: String,
    exchange: CiReadExchange,
    refused_reads: CiRefusedReads,
    /// Why the first refused read the command couldn't get past didn't
    /// exchange.
    unresolved_decline: Mutex<Option<String>>,
    held: RwLock<Held>,
    /// Serializes exchanges, so callers that need one together share it.
    exchanging: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct Held {
    token: Option<(SecretString, Option<SystemTime>)>,
    /// Every token an exchange got, the current one included.
    issued: Vec<SecretString>,
    exchanges: u32,
    failure: Option<String>,
}

impl CiReadCredential {
    pub(super) fn new(
        registry_url: String,
        exchange: CiReadExchange,
        refused_reads: CiRefusedReads,
    ) -> Self {
        Self {
            registry_url,
            exchange,
            refused_reads,
            unresolved_decline: Mutex::new(None),
            held: RwLock::new(Held::default()),
            exchanging: tokio::sync::Mutex::new(()),
        }
    }

    /// Whether this credential belongs to the registry at `base_url`.
    pub(super) fn serves(&self, base_url: &str) -> bool {
        self.registry_url == base_url
    }

    /// Why a refused package read that needs an exchange may not start one,
    /// if it may not: a `renewal` of a token an earlier exchange got, or a
    /// first one.
    pub(super) fn declined(&self, renewal: bool) -> Option<&str> {
        match &self.refused_reads {
            CiRefusedReads::Exchange => None,
            CiRefusedReads::Decline { renewal: why, .. } if renewal => Some(why),
            CiRefusedReads::Decline { refused: why, .. } => Some(why),
        }
    }

    /// Remembers why a refused read the command couldn't get past didn't
    /// exchange, for [`Self::unresolved_failure`].
    pub(super) fn record_unresolved_decline(&self, why: &str) {
        self.unresolved_decline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert_with(|| why.to_owned());
    }

    /// The token to send, unless it expires within the margin.
    pub(super) fn token(&self) -> Option<String> {
        let held = self.held.read().unwrap_or_else(PoisonError::into_inner);
        let (token, expires_at) = held.token.as_ref()?;
        if expires_at.is_some_and(|expires_at| SystemTime::now() + EXPIRY_MARGIN >= expires_at) {
            return None;
        }
        Some(token.expose_secret().to_owned())
    }

    /// Whether `bearer` is a token this credential got, now or before a
    /// renewal, sendable or not.
    pub(super) fn issued(&self, bearer: &str) -> bool {
        let held = self.held.read().unwrap_or_else(PoisonError::into_inner);
        held.issued
            .iter()
            .any(|token| token.expose_secret() == bearer)
    }

    /// Makes the token at hand one about to expire.
    #[cfg(test)]
    pub(super) fn lapse(&self) {
        let mut held = self.held.write().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, expires_at)) = held.token.as_mut() {
            *expires_at = Some(SystemTime::now());
        }
    }

    /// Whether an exchange has got a token, now or before.
    pub(super) fn has_issued(&self) -> bool {
        !self
            .held
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .issued
            .is_empty()
    }

    /// Why the last exchange failed, if it did.
    pub(super) fn failure(&self) -> Option<String> {
        self.held
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .failure
            .clone()
    }

    /// [`Self::failure`], or else why the first refused read the command
    /// couldn't get past didn't exchange.
    pub(super) fn unresolved_failure(&self) -> Option<String> {
        self.failure().or_else(|| {
            self.unresolved_decline
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        })
    }

    /// Whether a token other than `rejected` is at hand once any exchange
    /// under way, such as the npm firewall check's, has settled.
    pub(super) async fn settled_token_other_than(&self, rejected: Option<&str>) -> bool {
        let _settled = self.exchanging.lock().await;
        self.token()
            .is_some_and(|token| Some(token.as_str()) != rejected)
    }

    /// Gets a token through `client` for `purpose`, unless one is at hand
    /// that isn't `rejected`: the first time any clone asks, or to renew one
    /// that expired or that the registry stopped taking, up to the process's
    /// limit. Callers that ask together share one exchange. Whether a token
    /// is now at hand. A failed exchange isn't tried again.
    pub(super) async fn obtain(
        &self,
        client: &super::RegistryClient,
        rejected: Option<&str>,
        purpose: CiReadPurpose,
    ) -> bool {
        let _exchanging = self.exchanging.lock().await;
        if let Some(token) = self.token()
            && Some(token.as_str()) != rejected
        {
            return true;
        }
        {
            let mut held = self.held.write().unwrap_or_else(PoisonError::into_inner);
            if held.failure.is_some() || held.exchanges >= MAX_EXCHANGES {
                return false;
            }
            held.exchanges += 1;
        }
        let exchanged = (self.exchange)(client.clone_with_config(), purpose)
            .await
            .and_then(|exchanged| {
                if exchanged.token.is_empty() {
                    return Err(LpmError::Registry(
                        "the read exchange returned an empty token".into(),
                    ));
                }
                // A token that lapses this soon expires with the job's own
                // OIDC token, which another exchange can't outlast.
                if exchanged
                    .expires_at
                    .is_some_and(|expires_at| SystemTime::now() + EXPIRY_MARGIN >= expires_at)
                {
                    return Err(LpmError::Oidc(
                        "the read token expires within a minute, with this job's OIDC token".into(),
                    ));
                }
                Ok(exchanged)
            });
        let mut held = self.held.write().unwrap_or_else(PoisonError::into_inner);
        match exchanged {
            Ok(exchanged) => {
                held.issued
                    .push(SecretString::from(exchanged.token.clone()));
                held.token = Some((SecretString::from(exchanged.token), exchanged.expires_at));
                true
            }
            Err(error) => {
                held.failure = Some(error.to_string());
                false
            }
        }
    }
}
