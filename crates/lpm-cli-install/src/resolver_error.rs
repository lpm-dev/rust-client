use lpm_common::{LpmError, ResolutionErrorContext, ResolutionFailureKind};
use lpm_resolver::ResolveError;

pub fn resolver_error_to_lpm(error: ResolveError) -> LpmError {
    match error {
        ResolveError::Resolution(context) => LpmError::Resolution(context),
        ResolveError::Registry {
            package,
            edge,
            failure,
        } => failure.into_lpm_error(&package, edge.as_deref()),
        ResolveError::PeerConflict {
            canonical,
            requirements,
        } => LpmError::Resolution(Box::new(peer_conflict_context(canonical, requirements))),
        ResolveError::NoSolution(derivation) => {
            LpmError::Resolution(Box::new(no_solution_context(derivation)))
        }
        ResolveError::VersionChoice { package, detail } => {
            LpmError::Resolution(Box::new(version_choice_context(package, detail)))
        }
        error @ ResolveError::InvalidPeerRange { .. } => {
            LpmError::InvalidVersionRange(error.to_string())
        }
        error @ ResolveError::PackageNotFound { .. } => LpmError::NotFound(error.to_string()),
        ResolveError::Internal(message) => LpmError::Internal(message),
        error @ ResolveError::Cancelled(_) => LpmError::Internal(error.to_string()),
        ResolveError::PackageExtensionConflict { detail, .. } => LpmError::PackageJson(detail),
        error @ ResolveError::DependencyFetch { .. } => {
            LpmError::Registry(format!("resolution failed: {error}"))
        }
    }
}

fn no_solution_context(derivation: String) -> ResolutionErrorContext {
    ResolutionErrorContext {
        package: "dependency graph".to_string(),
        requested: "*".to_string(),
        dependency: "dependency graph".to_string(),
        required_by: None,
        kind: ResolutionFailureKind::NoSolution,
        reason: "no compatible set of package versions exists".to_string(),
        available_versions: None,
        newest_version: None,
        derivation: Some(derivation),
    }
}

/// A failure to choose a version, where the resolver doesn't say which
/// range it was choosing for, so the context claims none.
fn version_choice_context(package: String, detail: String) -> ResolutionErrorContext {
    ResolutionErrorContext {
        package: package.clone(),
        requested: String::new(),
        dependency: package,
        required_by: None,
        kind: ResolutionFailureKind::FetchFailed,
        reason: detail,
        available_versions: None,
        newest_version: None,
        derivation: None,
    }
}

fn peer_conflict_context(
    canonical: String,
    mut requirements: Vec<(String, String, bool)>,
) -> ResolutionErrorContext {
    requirements.sort_by(|a, b| (a.0.as_str(), a.1.as_str()).cmp(&(b.0.as_str(), b.1.as_str())));
    let mut ranges: Vec<&str> = requirements
        .iter()
        .map(|(_, range, _)| range.as_str())
        .collect();
    ranges.sort_unstable();
    ranges.dedup();
    let requested = if ranges.is_empty() {
        "*".to_string()
    } else {
        ranges.join(", ")
    };
    let required_by = if requirements.len() == 1 {
        Some(requirements[0].0.clone())
    } else {
        None
    };
    let derivation = if requirements.is_empty() {
        None
    } else {
        Some(
            requirements
                .iter()
                .map(|(consumer, range, optional)| {
                    if *optional {
                        format!("{consumer} wants {range} (optional peer)")
                    } else {
                        format!("{consumer} wants {range}")
                    }
                })
                .collect::<Vec<_>>()
                .join("\n"),
        )
    };

    ResolutionErrorContext {
        package: canonical.clone(),
        requested,
        dependency: canonical,
        required_by,
        kind: ResolutionFailureKind::PeerConflict,
        reason: "no published peer version satisfies the required range".to_string(),
        available_versions: None,
        newest_version: None,
        derivation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_resolver_failure_keeps_a_code_that_names_its_cause() {
        let cases = [
            (
                ResolveError::InvalidPeerRange {
                    package: "widget".into(),
                    version: "1.0.0".into(),
                    peer: "react".into(),
                    range: "^^1".into(),
                    detail: "unexpected character".into(),
                },
                "invalid_version_range",
            ),
            (
                ResolveError::PackageNotFound {
                    package: "missing-pkg".into(),
                    detail: "no such package".into(),
                },
                "not_found",
            ),
            (
                ResolveError::NoSolution("a depends on b ^2".into()),
                "resolution_failed",
            ),
            (
                ResolveError::VersionChoice {
                    package: "widget".into(),
                    detail: "metadata unavailable".into(),
                },
                "resolution_failed",
            ),
            (
                ResolveError::Internal("resolver task panicked".into()),
                "internal",
            ),
            (
                ResolveError::Cancelled("metadata semaphore closed".into()),
                "internal",
            ),
            (
                ResolveError::DependencyFetch {
                    package: "widget".into(),
                    version: "1.0.0".into(),
                    detail: "packument has no versions".into(),
                },
                "registry",
            ),
            (
                ResolveError::Registry {
                    package: "widget".into(),
                    edge: None,
                    failure: lpm_resolver::RegistryFetchFailure::Network("connection reset".into()),
                },
                "network",
            ),
            (
                ResolveError::Registry {
                    package: "widget".into(),
                    edge: None,
                    failure: lpm_resolver::RegistryFetchFailure::AuthRequired,
                },
                "auth_required",
            ),
            (
                ResolveError::Registry {
                    package: "@lpm.dev/acme.secret".into(),
                    edge: None,
                    failure: lpm_resolver::RegistryFetchFailure::CiReadExchangeFailed(
                        "OIDC_READ_POLICY_DISABLED: the read policy is turned off".into(),
                    ),
                },
                "auth_required",
            ),
        ];

        for (error, code) in cases {
            let message = error.to_string();
            let typed_fetch_failure = matches!(error, ResolveError::Registry { .. });
            let converted = resolver_error_to_lpm(error);
            assert_eq!(converted.error_code(), code, "{converted}");
            if typed_fetch_failure {
                continue;
            }
            if let LpmError::Resolution(context) = &converted {
                assert!(
                    message.contains(&context.reason)
                        || context
                            .derivation
                            .as_deref()
                            .is_some_and(|d| message.contains(d)),
                    "{converted} lost {message}"
                );
            } else {
                assert!(converted.to_string().contains(&message), "{converted}");
            }
        }
    }

    #[test]
    fn a_version_choice_failure_claims_no_requested_range() {
        let LpmError::Resolution(context) = resolver_error_to_lpm(ResolveError::VersionChoice {
            package: "widget".into(),
            detail: "metadata unavailable".into(),
        }) else {
            panic!("a version choice failure is a resolution failure");
        };

        assert_eq!(context.requested, "");
        assert_eq!(context.package_request(), "widget");
    }

    #[test]
    fn an_internal_resolver_error_is_not_prefixed_twice() {
        let converted =
            resolver_error_to_lpm(ResolveError::Internal("resolver task panicked".into()));

        assert_eq!(
            converted.to_string(),
            "internal error: resolver task panicked"
        );
    }
}
