use lpm_registry::{ManagedInstallRoot, RegistryClient};
use serde_json::json;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

#[tokio::test]
async fn install_access_batches_unique_versions_and_requires_complete_decisions() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/registry/install-check"))
        .respond_with(|request: &wiremock::Request| {
            assert_eq!(
                request.headers.get("authorization").unwrap(),
                "Bearer lpm_test"
            );
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            let packages: Vec<_> = body["packages"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| json!({"name":item["name"], "version":item["version"], "allowed":true}))
                .collect();
            assert!(packages.len() <= 200);
            ResponseTemplate::new(200).set_body_json(json!({"packages":packages}))
        })
        .expect(2)
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_token("lpm_test");
    let mut packages: Vec<_> = (0..201)
        .map(|n| ManagedInstallRoot::new(format!("@lpm.dev/test.package-{n}"), "1.0.0"))
        .collect();
    packages.extend(packages.clone());
    assert!(
        client
            .check_install_access(&packages)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(client.check_install_access(&[]).await.unwrap().is_empty());
}

#[tokio::test]
async fn install_access_fails_closed_on_missing_duplicate_mismatched_and_malformed_decisions() {
    let package = ManagedInstallRoot::new("@lpm.dev/test.package", "1.0.0");
    let allowed = json!({"name":package.name,"version":package.version,"allowed":true});
    for response in [
        json!({"packages":[]}),
        json!({"packages":[allowed.clone(),allowed.clone()]}),
        json!({"packages":[{"name":package.name,"version":"2.0.0","allowed":true}]}),
        json!({"packages":[{"name":package.name,"version":package.version}]}),
        json!({"packages":[{"name":package.name,"version":package.version,"allowed":"true"}]}),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/registry/install-check"))
            .respond_with(ResponseTemplate::new(200).set_body_json(response))
            .mount(&server)
            .await;
        let client = RegistryClient::new()
            .with_base_url(server.uri())
            .with_token("lpm_test");
        assert!(
            client
                .check_install_access(std::slice::from_ref(&package))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn install_access_texts_leave_out_the_bearer_and_url_secrets() {
    let deprecated = ManagedInstallRoot::new("@lpm.dev/test.old", "1.0.0");
    let denied = ManagedInstallRoot::new("@lpm.dev/test.denied", "1.0.0");
    let echo = "use https://deploy:pw-s3cret@mirror.test/npm?sig=sig-s3cret, not lpm_inst\u{200b}all_bearer";
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/registry/install-check"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"packages":[
            {"name":deprecated.name,"version":deprecated.version,"allowed":true,"deprecated":echo},
        ]})))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/registry/install-check"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"packages":[
            {"name":denied.name,"version":denied.version,"allowed":false,"reason":echo},
        ]})))
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_token("lpm_install_bearer");

    let warnings = client
        .check_install_access(std::slice::from_ref(&deprecated))
        .await
        .unwrap();
    assert_eq!(
        warnings,
        ["@lpm.dev/test.old@1.0.0 is deprecated: use https://mirror.test/npm not <redacted>"]
    );

    let error = client
        .check_install_access(std::slice::from_ref(&denied))
        .await
        .unwrap_err();
    let shown = format!("{error} {error:?}");
    for secret in [
        "deploy",
        "pw-s3cret",
        "sig-s3cret",
        "lpm_inst",
        "all_bearer",
    ] {
        assert!(!shown.contains(secret), "{secret}: {shown}");
    }
    assert!(
        shown.contains("use https://mirror.test/npm not <redacted>"),
        "{shown}"
    );
}

#[tokio::test]
async fn install_access_does_not_treat_an_unavailable_endpoint_as_permission() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/registry/install-check"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({"error":"Not found"})))
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_token("lpm_test");
    assert!(
        client
            .check_install_access(&[ManagedInstallRoot::new("@lpm.dev/test.package", "1.0.0")])
            .await
            .is_err()
    );
}

#[tokio::test]
async fn anonymous_install_probe_never_sends_credentials_and_checks_every_identity() {
    let root = ManagedInstallRoot::new("@lpm.dev/author.free", "1.0.0");
    for (status, body, expected) in [
        (
            200,
            json!({"packages":[{"name":root.name,"version":root.version,"allowed":true}]}),
            Some(true),
        ),
        (
            200,
            json!({"packages":[{"name":root.name,"version":root.version,"allowed":false}]}),
            Some(false),
        ),
        (401, json!({}), Some(false)),
        (200, json!({"packages":[]}), None),
        (
            200,
            json!({"packages":[{"name":root.name,"version":"2.0.0","allowed":true}]}),
            None,
        ),
        (503, json!({}), None),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/registry/install-check"))
            .respond_with(move |request: &wiremock::Request| {
                assert!(!request.headers.contains_key("authorization"));
                ResponseTemplate::new(status).set_body_json(&body)
            })
            .expect(1)
            .mount(&server)
            .await;
        let client = RegistryClient::new()
            .with_base_url(server.uri())
            .with_token("irrelevant-token");
        let result = client
            .can_install_anonymously(std::slice::from_ref(&root))
            .await;
        match expected {
            Some(expected) => assert_eq!(result.unwrap(), expected),
            None => assert!(result.is_err()),
        }
    }
}
