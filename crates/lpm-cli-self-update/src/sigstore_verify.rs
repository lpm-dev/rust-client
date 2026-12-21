#[cfg(not(test))]
pub(crate) use lpm_sigstore::sigstore_verify::*;

#[cfg(test)]
pub(crate) use lpm_sigstore::sigstore_verify::{
    CertificateBuildClaims, IdentityExpectations, TrustRefresh, VerifiedProvenance, VerifyError,
    VerifyOptions, extract_subject_digest_from_statement,
    verify_sigstore_bundle_with_built_in_trust_root,
};

#[cfg(test)]
pub(crate) fn verify_sigstore_bundle(
    body: &[u8],
    expectations: &IdentityExpectations,
    options: VerifyOptions,
) -> Result<VerifiedProvenance, lpm_sigstore::sigstore_verify::VerifyError> {
    lpm_sigstore::sigstore_verify::disable_global_trust_store_io_for_tests();
    lpm_sigstore::sigstore_verify::verify_sigstore_bundle(body, expectations, options)
}

#[cfg(test)]
pub(crate) async fn verify_sigstore_bundle_refreshing(
    body: &[u8],
    expectations: &IdentityExpectations,
    options: VerifyOptions,
    refresh: TrustRefresh,
) -> Result<VerifiedProvenance, lpm_sigstore::sigstore_verify::VerifyError> {
    lpm_sigstore::sigstore_verify::disable_global_trust_store_io_for_tests();
    lpm_sigstore::sigstore_verify::verify_sigstore_bundle_refreshing(
        body,
        expectations,
        options,
        refresh,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn self_update_unit_tests_isolate_global_sigstore_trust_store_from_cache_and_network() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let lpm_home = tempfile::tempdir().unwrap();
        let _env = lpm_cli_test_support::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(lpm_home.path().as_os_str().to_owned())),
            ("LPM_SIGSTORE_TUF_URL_OVERRIDE", Some(server.uri().into())),
        ]);
        let fixture = include_bytes!(
            "../../lpm-sigstore/tests/fixtures/sigstore_bundles/20-real-npm-axios-1.14.0.json"
        );

        let result = verify_sigstore_bundle_refreshing(
            fixture,
            &IdentityExpectations::none(),
            VerifyOptions::npm_attestation(),
            TrustRefresh::BeforeVerifying,
        )
        .await;
        assert!(
            result.is_ok(),
            "built-in root verification must succeed without hitting mock TUF: {result:?}"
        );
        assert!(
            !lpm_home
                .path()
                .join("cache/metadata/sigstore-trust.json")
                .exists(),
            "unit tests must not read or write the trust store cache file"
        );
    }
}
