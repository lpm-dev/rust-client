use crate::RegistryFetchFailure;

/// Errors during dependency resolution.
#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    #[error("registry error: {0}")]
    Registry(String),

    /// A metadata fetch for `package` that failed for a reason with its own
    /// code: the network, the credential, a rate limit, LPM Firewall, or the
    /// registry's answer. It stays typed so the resolver reports it under
    /// that code rather than as a failure to resolve a range.
    #[error("{failure}")]
    Fetch {
        package: String,
        failure: RegistryFetchFailure,
    },

    /// Carries auth/entitlement failures across the `LpmError` →
    /// `ProviderError` boundary so the optional-dep skip path can
    /// distinguish "auth needed" (user-visible warn) from
    /// "platform-incompatible" or "registry transient" (silent debug).
    #[error("auth required: {0}")]
    AuthRequired(String),

    #[error("invalid version range: {0}")]
    InvalidRange(String),
}

impl ProviderError {
    /// Whether the fetch was refused for its credential or an entitlement,
    /// which the optional-dependency skip warns about instead of skipping
    /// silently.
    pub(super) fn is_auth_failure(&self) -> bool {
        match self {
            Self::AuthRequired(_) => true,
            Self::Fetch { failure, .. } => {
                matches!(
                    failure,
                    RegistryFetchFailure::AuthRequired
                        | RegistryFetchFailure::CiReadExchangeFailed(_)
                        | RegistryFetchFailure::SessionExpired
                ) || matches!(
                    failure,
                    RegistryFetchFailure::Http(answer) if matches!(answer.status, 401 | 403)
                )
            }
            Self::Registry(_) | Self::InvalidRange(_) => false,
        }
    }
}

/// A failed metadata fetch for `package`: a failure with its own code stays
/// typed, and anything else becomes `untyped(error)`.
pub(super) fn fetch_error(
    package: &str,
    error: lpm_common::LpmError,
    untyped: impl FnOnce(lpm_common::LpmError) -> ProviderError,
) -> ProviderError {
    match RegistryFetchFailure::from_lpm_error(&error) {
        Some(failure) => ProviderError::Fetch {
            package: package.to_owned(),
            failure,
        },
        None => untyped(error),
    }
}

/// [`fetch_error`] for an LPM.dev fetch, where an auth or entitlement
/// failure without a typed form stays recognisable to the optional-dependency
/// skip, preserving the message.
pub(super) fn classify_registry_error(package: &str, e: lpm_common::LpmError) -> ProviderError {
    fetch_error(package, e, |e| {
        if e.is_forbidden() || e.http_status() == Some(401) {
            ProviderError::AuthRequired(e.to_string())
        } else {
            ProviderError::Registry(e.to_string())
        }
    })
}
