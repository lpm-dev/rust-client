#[allow(unused_imports)]
use crate::support;

use serde_json::json;
use support::mock_registry::{
    MockRegistry, compute_integrity, make_tarball, make_tarball_from_pkg_json,
};
use support::{TempProject, lpm, lpm_with_registry, write_npm_firewall_global_config};

fn parse_json(output: &std::process::Output, label: &str) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!(
            "{label} must emit valid JSON: {err}\nstdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn combined_output(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn write_global_config(project: &TempProject, content: &str) {
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).expect("create isolated .lpm dir");
    std::fs::write(lpm_dir.join("config.toml"), content).expect("write global config");
}

fn write_managed_policy(project: &TempProject, content: &str) {
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).expect("create isolated .lpm dir");
    std::fs::write(lpm_dir.join("security-policy.toml"), content).expect("write managed policy");
}

fn policy_extension_command(args: &[&str]) -> Vec<String> {
    let mut command = Vec::with_capacity(args.len() + 1);
    command.push(
        assert_cmd::cargo::cargo_bin("workflows-policy-extension")
            .display()
            .to_string(),
    );
    command.extend(args.iter().map(|arg| (*arg).to_string()));
    command
}

fn write_blocking_policy_extension_config(project: &TempProject, name: &str, version: &str) {
    let command = policy_extension_command(&[
        "--action",
        "block",
        "--name",
        name,
        "--version",
        version,
        "--code",
        "deny-list",
        "--reason",
        "matched local fixture policy",
    ]);
    let mut extension = toml::map::Map::new();
    extension.insert(
        "command".to_string(),
        toml::Value::Array(command.into_iter().map(toml::Value::String).collect()),
    );
    extension.insert(
        "mode".to_string(),
        toml::Value::String("enforce".to_string()),
    );
    let mut extensions = toml::map::Map::new();
    extensions.insert("fixture".to_string(), toml::Value::Table(extension));
    let mut policy = toml::map::Map::new();
    policy.insert("extensions".to_string(), toml::Value::Table(extensions));
    let mut root = toml::map::Map::new();
    root.insert("policy".to_string(), toml::Value::Table(policy));
    write_global_config(
        project,
        &toml::to_string_pretty(&toml::Value::Table(root)).expect("serialize policy config"),
    );
}

fn make_source_pkg_tarball(name: &str, version: &str) -> Vec<u8> {
    let pkg_json = json!({
        "name": name,
        "version": version,
        "main": "index.js",
    });
    let lpm_config = serde_json::to_vec_pretty(&json!({
        "files": [{"src": "hello.txt", "dest": "hello.txt"}]
    }))
    .unwrap();
    make_tarball_from_pkg_json(
        pkg_json,
        &[
            ("lpm.config.json", lpm_config.as_slice()),
            ("hello.txt", b"export const hello = true;\n"),
        ],
    )
}

fn iso8601_secs_ago(secs_ago: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ts = now.saturating_sub(secs_ago);
    let days = ts / 86_400;
    let rem = ts % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.000Z")
}

async fn mount_source_pkg_with_publish_time(
    mock: &MockRegistry,
    name: &str,
    version: &str,
    published_at: Option<&str>,
) -> Vec<u8> {
    let tarball = make_source_pkg_tarball(name, version);
    let mut metadata = json!({
        "name": name,
        "dist-tags": { "latest": version },
        "versions": {
            version: {
                "name": name,
                "version": version,
                "dist": {
                    "tarball": mock.tarball_url(name, version),
                    "integrity": compute_integrity(&tarball),
                },
                "dependencies": {}
            }
        }
    });
    if let Some(ts) = published_at {
        metadata["time"] = json!({ version: ts });
    }
    mock.with_package_metadata_and_tarballs(name, metadata, &[(version, tarball.clone())])
        .await;
    tarball
}

async fn mount_trust_downgrade_source_pkg(mock: &MockRegistry, name: &str) -> (Vec<u8>, Vec<u8>) {
    let v1_0_0 = make_source_pkg_tarball(name, "1.0.0");
    let v1_1_0 = make_source_pkg_tarball(name, "1.1.0");
    let metadata = json!({
        "name": name,
        "dist-tags": { "latest": "1.1.0" },
        "modified": "2025-01-03T00:00:00.000Z",
        "versions": {
            "1.0.0": {
                "name": name,
                "version": "1.0.0",
                "_npmUser": {
                    "trustedPublisher": {
                        "issuer": "https://token.actions.githubusercontent.com",
                        "subject": "repo:example/trusted-package:ref:refs/heads/main"
                    }
                },
                "dist": {
                    "tarball": mock.tarball_url(name, "1.0.0"),
                    "integrity": compute_integrity(&v1_0_0),
                    "attestations": {
                        "url": format!("https://registry.npmjs.org/-/npm/v1/attestations/{name}@1.0.0"),
                        "provenance": { "predicateType": "https://slsa.dev/provenance/v1" }
                    }
                },
                "dependencies": {}
            },
            "1.1.0": {
                "name": name,
                "version": "1.1.0",
                "dist": {
                    "tarball": mock.tarball_url(name, "1.1.0"),
                    "integrity": compute_integrity(&v1_1_0),
                },
                "dependencies": {}
            }
        },
        "time": {
            "1.0.0": "2025-01-01T00:00:00.000Z",
            "1.1.0": "2025-01-02T00:00:00.000Z"
        }
    });
    mock.with_package_metadata_and_tarballs(
        name,
        metadata,
        &[("1.0.0", v1_0_0.clone()), ("1.1.0", v1_1_0.clone())],
    )
    .await;
    (v1_0_0, v1_1_0)
}

fn write_single_package_lockfile(
    project: &TempProject,
    registry_url: &str,
    name: &str,
    version: &str,
    tarball: &[u8],
) {
    write_single_package_lockfile_with_time(project, registry_url, name, version, tarball, None);
}

fn write_single_package_lockfile_with_time(
    project: &TempProject,
    registry_url: &str,
    name: &str,
    version: &str,
    tarball: &[u8],
    published_at: Option<&str>,
) {
    let mut lockfile = lpm_lockfile::Lockfile::new_with_resolver("greedy-fusion");
    let source = format!("registry+{}", registry_url.trim_end_matches('/'));
    lockfile.add_package(lpm_lockfile::LockedPackage {
        name: name.to_string(),
        version: version.to_string(),
        source: Some(source),
        integrity: Some(compute_integrity(tarball)),
        tarball: Some(format!(
            "{}{}",
            registry_url.trim_end_matches('/'),
            MockRegistry::tarball_path(name, version)
        )),
        registry_published_at: published_at.map(str::to_string),
        ..Default::default()
    });
    support::finalize_exact_lockfile_fixture(&mut lockfile, &[(name, name, version)]);
    lockfile.importers.insert(
        ".".to_string(),
        lpm_lockfile::ImporterSnapshot {
            dependencies: std::collections::BTreeMap::from([(
                name.to_string(),
                version.to_string(),
            )]),
            auto_install_peers: Some(true),
            ..Default::default()
        },
    );
    lockfile
        .write_to_file(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
        .expect("write fixture lockfile");
}

fn write_global_unlock_floor_edit(project: &TempProject) {
    support::write_signed_unlock(project, &["floor-edit"]);
    let unlocks_dir = project.home().join(".lpm/security/unlocks");
    let grant_path = std::fs::read_dir(&unlocks_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.extension().and_then(|e| e.to_str()) == Some("json"))
        .expect("signed unlock file");
    let mut envelope: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&grant_path).unwrap()).unwrap();
    envelope["payload"]["target"] = json!("global");
    envelope["payload"]["project_root"] = serde_json::Value::Null;
    let secret_hex =
        std::fs::read_to_string(project.home().join(".lpm/security/signing-secret.hex")).unwrap();
    let secret = hex::decode(secret_hex.trim()).unwrap();
    use hmac::{KeyInit, Mac};
    let payload_bytes = serde_json::to_vec(&envelope["payload"]).unwrap();
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&secret).unwrap();
    mac.update(&payload_bytes);
    envelope["signature"] = json!(hex::encode(mac.finalize().into_bytes()));
    std::fs::write(&grant_path, serde_json::to_vec_pretty(&envelope).unwrap()).unwrap();
}

#[tokio::test]
async fn firewall_enforces_across_yarnpkg_npmjs_com_and_trailing_dot_public_npm_spellings() {
    for tarball_url in [
        "https://registry.yarnpkg.com/evil/-/evil-1.0.0.tgz",
        "https://registry.npmjs.com/evil/-/evil-1.0.0.tgz",
        "https://registry.npmjs.org./evil/-/evil-1.0.0.tgz",
        "https://REGISTRY.YARNPKG.COM.:443/evil/-/evil-1.0.0.tgz",
    ] {
        let mock = MockRegistry::start().await;
        mock.with_npm_firewall_block("evil", "1.0.0").await;
        let project = TempProject::empty(
            &json!({
                "name": "firewall-host-spelling",
                "version": "1.0.0",
                "dependencies": { "evil": tarball_url }
            })
            .to_string(),
        );
        write_npm_firewall_global_config(&project, "enforce");

        let output = lpm_with_registry(&project, &mock.url())
            .args(["--json", "install", "--no-skills"])
            .output()
            .expect("run lpm install");

        assert!(
            !output.status.success(),
            "{tarball_url} must be blocked by enforcing firewall:\n{}",
            combined_output(&output)
        );
        let envelope = parse_json(&output, tarball_url);
        assert_eq!(
            envelope["error_code"], "npm_firewall_blocked",
            "{tarball_url}: {envelope}"
        );
    }

    let tarball = make_tarball("evil", "1.0.0");
    for (label, use_env, registry_spelling) in [
        ("npmrc-yarnpkg", false, "https://registry.yarnpkg.com/"),
        ("env-trailing-dot", true, "https://registry.npmjs.org./"),
    ] {
        let mock = MockRegistry::start().await;
        mock.with_npm_firewall_block("evil", "1.0.0").await;
        let project = TempProject::empty(r#"{"name":"fetch-firewall-spelling","version":"1.0.0"}"#);
        write_single_package_lockfile(&project, registry_spelling, "evil", "1.0.0", &tarball);
        write_npm_firewall_global_config(&project, "enforce");
        if !use_env {
            project.write_file(".npmrc", &format!("registry={registry_spelling}\n"));
        }

        let mut cmd = lpm_with_registry(&project, &mock.url());
        if use_env {
            cmd.env("NPM_CONFIG_REGISTRY", registry_spelling);
        }
        let output = cmd
            .args(["--json", "fetch"])
            .output()
            .expect("run lpm fetch");

        assert!(
            !output.status.success(),
            "{label} ({registry_spelling}) must be blocked by enforcing firewall:\n{}",
            combined_output(&output)
        );
        let envelope = parse_json(&output, label);
        assert_eq!(
            envelope["error_code"], "npm_firewall_blocked",
            "{label}: {envelope}"
        );
    }
}

#[tokio::test]
async fn add_fetch_and_download_enforce_policy_extensions_signatures_sigstore_trust_policy_and_release_age()
 {
    let mock = MockRegistry::start().await;
    let fresh_pkg = "policy-fresh-pkg";
    let fresh_tarball =
        mount_source_pkg_with_publish_time(&mock, fresh_pkg, "1.0.0", Some(&iso8601_secs_ago(300)))
            .await;

    let trust_pkg = "policy-trust-pkg";
    let (_v1, v1_1_tarball) = mount_trust_downgrade_source_pkg(&mock, trust_pkg).await;

    let run_all_three = |configure: &dyn Fn(&TempProject),
                         pkg_name: &str,
                         version: &str,
                         tarball: &[u8],
                         expected_fragment: &str| {
        {
            let project = TempProject::empty(r#"{"name":"add-policy","version":"1.0.0"}"#);
            project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
            configure(&project);
            let out = lpm_with_registry(&project, &mock.url())
                .args([
                    "add",
                    &format!("{pkg_name}@{version}"),
                    "--path",
                    "src",
                    "--yes",
                    "--no-skills",
                ])
                .output()
                .expect("run lpm add");
            let text = combined_output(&out);
            assert!(
                !out.status.success(),
                "lpm add must enforce policy ({expected_fragment}):\n{text}"
            );
            assert!(
                text.to_lowercase()
                    .contains(&expected_fragment.to_lowercase()),
                "lpm add error must mention {expected_fragment:?}, got:\n{text}"
            );
            assert!(
                !project.file_exists("src/hello.txt"),
                "blocked lpm add must not write files"
            );
        }

        {
            let project = TempProject::empty(r#"{"name":"fetch-policy","version":"1.0.0"}"#);
            project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
            write_single_package_lockfile(&project, &mock.url(), pkg_name, version, tarball);
            configure(&project);
            let out = lpm_with_registry(&project, &mock.url())
                .args(["fetch"])
                .output()
                .expect("run lpm fetch");
            let text = combined_output(&out);
            assert!(
                !out.status.success(),
                "lpm fetch must enforce policy ({expected_fragment}):\n{text}"
            );
            assert!(
                text.to_lowercase()
                    .contains(&expected_fragment.to_lowercase()),
                "lpm fetch error must mention {expected_fragment:?}, got:\n{text}"
            );
        }

        {
            let project = TempProject::empty(r#"{"name":"download-policy","version":"1.0.0"}"#);
            project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
            configure(&project);
            let out = lpm_with_registry(&project, &mock.url())
                .args([
                    "download",
                    &format!("{pkg_name}@{version}"),
                    "--output",
                    "out",
                ])
                .output()
                .expect("run lpm download");
            let text = combined_output(&out);
            assert!(
                !out.status.success(),
                "lpm download must enforce policy ({expected_fragment}):\n{text}"
            );
            assert!(
                text.to_lowercase()
                    .contains(&expected_fragment.to_lowercase()),
                "lpm download error must mention {expected_fragment:?}, got:\n{text}"
            );
            assert!(
                !project.file_exists("out/package.json"),
                "blocked lpm download must not extract files"
            );
        }
    };

    run_all_three(
        &|project| write_blocking_policy_extension_config(project, fresh_pkg, "1.0.0"),
        fresh_pkg,
        "1.0.0",
        &fresh_tarball,
        "policy extension",
    );

    run_all_three(
        &|project| write_global_config(project, "signatures = true\n"),
        fresh_pkg,
        "1.0.0",
        &fresh_tarball,
        "signature",
    );

    run_all_three(
        &|project| {
            write_global_config(
                project,
                "[sigstore]\nverify = \"deny\"\nscope = \"all\"\navailability = \"strict\"\n",
            )
        },
        fresh_pkg,
        "1.0.0",
        &fresh_tarball,
        "provenance",
    );

    run_all_three(
        &|project| write_global_config(project, "trust-policy = \"no-downgrade\"\n"),
        trust_pkg,
        "1.1.0",
        &v1_1_tarball,
        "trust-policy no-downgrade",
    );

    run_all_three(
        &|project| {
            write_global_config(
                project,
                "minimum-release-age-secs = 86400\nrelease-age-policy = \"strict\"\n",
            )
        },
        fresh_pkg,
        "1.0.0",
        &fresh_tarball,
        "release",
    );

    // Fetch in direct mode matches `lpm ci` and allows locked packages without strict policy.
    {
        let project = TempProject::empty(r#"{"name":"fetch-direct-parity","version":"1.0.0"}"#);
        project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
        write_single_package_lockfile(&project, &mock.url(), fresh_pkg, "1.0.0", &fresh_tarball);
        write_global_config(&project, "minimum-release-age-secs = 86400\n");
        let out = lpm_with_registry(&project, &mock.url())
            .args(["fetch"])
            .output()
            .expect("fetch in direct mode");
        assert!(
            out.status.success(),
            "lpm fetch in direct mode must match lpm ci and allow locked versions:\n{}",
            combined_output(&out)
        );
    }

    // Strict availability under default `approved` scope matches `lpm ci` for unapproved packages.
    {
        let project = TempProject::empty(&format!(
            r#"{{"name":"fetch-ci-sigstore-parity","version":"1.0.0","dependencies":{{"{fresh_pkg}":"1.0.0"}}}}"#
        ));
        project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
        write_single_package_lockfile(&project, &mock.url(), fresh_pkg, "1.0.0", &fresh_tarball);
        write_global_config(
            &project,
            "[sigstore]\nverify = \"deny\"\navailability = \"strict\"\n",
        );
        let fetch_out = lpm_with_registry(&project, &mock.url())
            .args(["fetch"])
            .output()
            .expect("fetch with availability=strict and default approved scope");
        assert!(
            fetch_out.status.success(),
            "lpm fetch under availability=strict with default scope=approved must match lpm ci:\n{}",
            combined_output(&fetch_out)
        );
    }

    // Tampered attestation under `scope = "all"` (default `best-effort` availability) is refused.
    {
        let tampered_mock = MockRegistry::start().await;
        let tampered_pkg = "tampered-attest-pkg";
        let tampered_tarball = make_source_pkg_tarball(tampered_pkg, "1.0.0");
        let att_url = format!(
            "{}/-/npm/v1/attestations/{tampered_pkg}@1.0.0",
            tampered_mock.url()
        );
        let metadata = json!({
            "name": tampered_pkg,
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": tampered_pkg,
                    "version": "1.0.0",
                    "dist": {
                        "tarball": tampered_mock.tarball_url(tampered_pkg, "1.0.0"),
                        "integrity": compute_integrity(&tampered_tarball),
                        "attestations": {
                            "url": att_url,
                            "provenance": { "predicateType": "https://slsa.dev/provenance/v1" }
                        }
                    },
                    "dependencies": {}
                }
            },
            "time": { "1.0.0": "2024-01-01T00:00:00.000Z" }
        });
        tampered_mock
            .with_package_metadata_and_tarballs(
                tampered_pkg,
                metadata,
                &[("1.0.0", tampered_tarball.clone())],
            )
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(format!(
                "/-/npm/v1/attestations/{tampered_pkg}@1.0.0"
            )))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(json!({
                "attestations": [{
                    "predicateType": "https://slsa.dev/provenance/v1",
                    "bundle": {
                        "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.1",
                        "verificationMaterial": {},
                        "dsseEnvelope": {
                            "payloadType": "application/vnd.in-toto+json",
                            "payload": "eyJ0YW1wZXJlZCI6dHJ1ZX0=",
                            "signatures": [{ "sig": "AAAA" }]
                        }
                    }
                }]
            })))
            .mount(tampered_mock.server())
            .await;

        let project = TempProject::empty(r#"{"name":"tampered-attest-check","version":"1.0.0"}"#);
        project.write_file(".npmrc", &format!("registry={}\n", tampered_mock.url()));
        write_single_package_lockfile(
            &project,
            &tampered_mock.url(),
            tampered_pkg,
            "1.0.0",
            &tampered_tarball,
        );
        write_global_config(&project, "[sigstore]\nverify = \"deny\"\nscope = \"all\"\n");

        for args in [
            &["download", "tampered-attest-pkg@1.0.0", "--output", "out"][..],
            &["fetch"][..],
            &[
                "add",
                "tampered-attest-pkg@1.0.0",
                "--path",
                "src",
                "--yes",
                "--no-skills",
            ][..],
        ] {
            let out = lpm_with_registry(&project, &tampered_mock.url())
                .args(args)
                .output()
                .expect("run command against tampered attestation");
            assert!(
                !out.status.success(),
                "lpm {} must refuse tampered attestation under scope=all:\n{}",
                args.join(" "),
                combined_output(&out)
            );
        }
    }
}

#[tokio::test]
async fn up_to_date_install_and_ci_invalidate_when_signatures_sigstore_or_trust_policy_tightens() {
    let mock = MockRegistry::start().await;
    let pkg = "freshness-trust-pkg";
    mount_trust_downgrade_source_pkg(&mock, pkg).await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"freshness-invalidation","version":"1.0.0","dependencies":{{"{pkg}":"1.1.0"}}}}"#
    ));
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));

    let initial = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("initial install");
    assert!(
        initial.status.success(),
        "initial install must succeed:\n{}",
        combined_output(&initial)
    );

    let warm = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("warm install");
    assert!(warm.status.success(), "{}", combined_output(&warm));
    assert!(
        combined_output(&warm).to_lowercase().contains("up to date"),
        "warm install should report up to date:\n{}",
        combined_output(&warm)
    );

    write_global_config(&project, "signatures = true\n");
    for subcmd in ["install", "ci"] {
        let out = lpm_with_registry(&project, &mock.url())
            .args([subcmd, "--no-security-summary", "--no-skills"])
            .output()
            .expect("run tightened signatures");
        let text = combined_output(&out);
        assert!(
            !out.status.success(),
            "{subcmd} must invalidate up-to-date and enforce signatures = true:\n{text}"
        );
        assert!(
            !text.to_lowercase().contains("up to date"),
            "{subcmd} must not report up to date:\n{text}"
        );
    }

    write_global_config(
        &project,
        "[sigstore]\nverify = \"deny\"\nscope = \"all\"\navailability = \"strict\"\n",
    );
    for subcmd in ["install", "ci"] {
        let out = lpm_with_registry(&project, &mock.url())
            .args([subcmd, "--no-security-summary", "--no-skills"])
            .output()
            .expect("run tightened sigstore");
        let text = combined_output(&out);
        assert!(
            !out.status.success(),
            "{subcmd} must invalidate up-to-date and enforce strict sigstore:\n{text}"
        );
        assert!(
            !text.to_lowercase().contains("up to date"),
            "{subcmd} must not report up to date:\n{text}"
        );
    }

    write_global_config(&project, "trust-policy = \"no-downgrade\"\n");
    for subcmd in ["install", "ci"] {
        let out = lpm_with_registry(&project, &mock.url())
            .args([subcmd, "--no-security-summary", "--no-skills"])
            .output()
            .expect("run tightened trust-policy");
        let text = combined_output(&out);
        assert!(
            !out.status.success(),
            "{subcmd} must invalidate up-to-date and enforce trust-policy:\n{text}"
        );
        assert!(
            text.contains("trust-policy no-downgrade"),
            "{subcmd} must report trust-policy block:\n{text}"
        );
    }
}

#[tokio::test]
async fn lockfile_install_and_ci_enforce_trust_policy_no_downgrade_and_managed_authority() {
    let mock = MockRegistry::start().await;
    let pkg = "locked-trust-pkg";
    mount_trust_downgrade_source_pkg(&mock, pkg).await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"locked-trust-test","version":"1.0.0","dependencies":{{"{pkg}":"1.1.0"}}}}"#
    ));
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));

    let seed = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("seed lockfile");
    assert!(seed.status.success(), "{}", combined_output(&seed));

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    write_global_config(&project, "trust-policy = \"no-downgrade\"\n");

    for args in [
        &["ci", "--no-security-summary", "--no-skills"][..],
        &["install", "--no-security-summary", "--no-skills"][..],
        &["ci", "--offline", "--no-security-summary", "--no-skills"][..],
    ] {
        let out = lpm_with_registry(&project, &mock.url())
            .args(args)
            .output()
            .expect("run locked trust-policy check");
        let text = combined_output(&out);
        assert!(
            !out.status.success(),
            "lpm {} must enforce trust-policy on lockfile:\n{text}",
            args.join(" ")
        );
        assert!(
            text.contains("trust-policy no-downgrade"),
            "lpm {} must explain trust-policy refusal:\n{text}",
            args.join(" ")
        );
    }

    // Forged backdated `registry-published-at` in lpm.lock must NOT evade ignore-after.
    {
        let lock_path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
        let mut lf = lpm_lockfile::Lockfile::read_from_file(&lock_path).unwrap();
        for p in &mut lf.packages {
            p.registry_published_at = Some("2020-01-01T00:00:00.000Z".to_string());
        }
        lf.write_to_file(&lock_path).unwrap();
        let _ = std::fs::remove_file(lock_path.with_extension("lockb"));
        write_managed_policy(
            &project,
            "trust-policy = \"no-downgrade\"\ntrust-policy-ignore-after-secs = 3153600000\n",
        );
        let recent_mock = MockRegistry::start().await;
        let recent_pkg = "recent-downgrade-pkg";
        let r_v1 = make_tarball(recent_pkg, "1.0.0");
        let r_v2 = make_tarball(recent_pkg, "1.1.0");
        let recent_meta = json!({
            "name": recent_pkg,
            "dist-tags": { "latest": "1.1.0" },
            "versions": {
                "1.0.0": {
                    "name": recent_pkg,
                    "version": "1.0.0",
                    "_npmUser": { "trustedPublisher": { "id": "github", "oidcConfigId": "oidc:1" } },
                    "dist": {
                        "tarball": recent_mock.tarball_url(recent_pkg, "1.0.0"),
                        "integrity": compute_integrity(&r_v1),
                    }
                },
                "1.1.0": {
                    "name": recent_pkg,
                    "version": "1.1.0",
                    "dist": {
                        "tarball": recent_mock.tarball_url(recent_pkg, "1.1.0"),
                        "integrity": compute_integrity(&r_v2),
                    }
                }
            },
            "time": {
                "1.0.0": iso8601_secs_ago(7200),
                "1.1.0": iso8601_secs_ago(3600),
            }
        });
        recent_mock
            .with_package_metadata_and_tarballs(
                recent_pkg,
                recent_meta,
                &[("1.0.0", r_v1), ("1.1.0", r_v2.clone())],
            )
            .await;

        let forged_project = TempProject::empty(&format!(
            r#"{{"name":"forged-backdate","version":"1.0.0","dependencies":{{"{recent_pkg}":"1.1.0"}}}}"#
        ));
        forged_project.write_file(".npmrc", &format!("registry={}\n", recent_mock.url()));
        write_single_package_lockfile_with_time(
            &forged_project,
            &recent_mock.url(),
            recent_pkg,
            "1.1.0",
            &r_v2,
            Some("2020-01-01T00:00:00.000Z"),
        );
        write_managed_policy(
            &forged_project,
            "trust-policy = \"no-downgrade\"\ntrust-policy-ignore-after-secs = 2592000\n",
        );
        let forged_out = lpm_with_registry(&forged_project, &recent_mock.url())
            .args(["ci", "--no-security-summary", "--no-skills"])
            .output()
            .expect("ci with forged backdated lockfile timestamp");
        assert!(
            !forged_out.status.success(),
            "forged backdated registry-published-at must not bypass ignore-after:\n{}",
            combined_output(&forged_out)
        );
    }

    let _ = std::fs::remove_file(project.home().join(".lpm/security-policy.toml"));
    write_global_config(&project, "");
    lpm(&project)
        .args(["config", "trust-policy", "--set", "no-downgrade"])
        .assert()
        .success();
    support::write_signed_exclusion_posture(&project, &[], &[pkg]);
    write_global_config(
        &project,
        &format!("trust-policy = \"no-downgrade\"\ntrust-policy-exclude = [\"{pkg}\"]\n"),
    );
    let excluded = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--no-security-summary", "--no-skills"])
        .output()
        .expect("ci with approved exclude");
    assert!(
        excluded.status.success(),
        "approved trust-policy-exclude must allow lockfile ci:\n{}",
        combined_output(&excluded)
    );

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    write_managed_policy(&project, "trust-policy = \"no-downgrade\"\n");
    let managed_blocked = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--no-security-summary", "--no-skills"])
        .output()
        .expect("ci under managed trust-policy");
    assert!(
        !managed_blocked.status.success(),
        "managed trust-policy must reject user exclusions on lockfile ci:\n{}",
        combined_output(&managed_blocked)
    );
}

#[test]
fn security_status_surfaces_trust_policy_mode_and_authority_in_human_and_json() {
    let run_status = |project: &TempProject| -> (serde_json::Value, String) {
        let json_out = lpm(project)
            .args(["security", "status", "--global", "--json"])
            .output()
            .expect("security status --json");
        assert!(
            json_out.status.success(),
            "security status --json failed:\n{}",
            combined_output(&json_out)
        );
        let json_val = parse_json(&json_out, "security status --json");
        let human_out = lpm(project)
            .args(["security", "status", "--global"])
            .output()
            .expect("security status human");
        assert!(
            human_out.status.success(),
            "security status failed:\n{}",
            combined_output(&human_out)
        );
        (
            json_val["status"]["trust_policy"].clone(),
            String::from_utf8_lossy(&human_out.stdout).into_owned(),
        )
    };

    let default_project = TempProject::empty(r#"{"name":"tp-default","version":"1.0.0"}"#);
    let (default_tp, default_human) = run_status(&default_project);
    assert_eq!(default_tp["mode"], "off");
    assert_eq!(default_tp["source"], "default");
    assert!(default_human.contains("trust policy"), "{default_human}");

    let user_project = TempProject::empty(r#"{"name":"tp-user","version":"1.0.0"}"#);
    write_global_config(&user_project, "trust-policy = \"no-downgrade\"\n");
    let (user_tp, user_human) = run_status(&user_project);
    assert_eq!(user_tp["mode"], "no-downgrade");
    assert_eq!(user_tp["source"], "user");
    assert!(
        user_human.lines().any(|line| line.contains("trust policy")
            && line.contains("no-downgrade")
            && line.contains("user")),
        "human output must show trust policy no-downgrade from user:\n{user_human}"
    );

    let approved_project = TempProject::empty(r#"{"name":"tp-approved","version":"1.0.0"}"#);
    lpm(&approved_project)
        .args(["config", "trust-policy", "--set", "no-downgrade"])
        .assert()
        .success();
    let (approved_tp, approved_human) = run_status(&approved_project);
    assert_eq!(approved_tp["mode"], "no-downgrade");
    assert_eq!(approved_tp["source"], "approved");
    assert!(
        approved_human
            .lines()
            .any(|line| line.contains("trust policy") && line.contains("approved-store")),
        "{approved_human}"
    );

    let managed_project = TempProject::empty(r#"{"name":"tp-managed","version":"1.0.0"}"#);
    write_managed_policy(&managed_project, "trust-policy = \"no-downgrade\"\n");
    let (managed_tp, managed_human) = run_status(&managed_project);
    assert_eq!(managed_tp["mode"], "no-downgrade");
    assert_eq!(managed_tp["source"], "managed");
    assert!(
        managed_human
            .lines()
            .any(|line| line.contains("trust policy") && line.contains("managed-policy")),
        "{managed_human}"
    );

    // Invalid config.toml must not crash `lpm security status`.
    let invalid_cfg_project = TempProject::empty(r#"{"name":"tp-invalid-cfg","version":"1.0.0"}"#);
    write_global_config(&invalid_cfg_project, "this = [not valid toml\n");
    let invalid_out = lpm(&invalid_cfg_project)
        .args(["security", "status", "--global", "--json"])
        .output()
        .expect("security status with invalid config.toml");
    assert!(
        invalid_out.status.success(),
        "security status must stay resilient to invalid config.toml:\n{}",
        combined_output(&invalid_out)
    );

    insta::assert_json_snapshot!(
        json!({
            "default": default_tp,
            "user": user_tp,
            "approved": approved_tp,
            "managed": managed_tp,
        }),
        @r###"
    {
      "default": {
        "mode": "off",
        "source": "default",
        "ignore_after_secs": 0
      },
      "user": {
        "mode": "no-downgrade",
        "source": "user",
        "ignore_after_secs": 0
      },
      "approved": {
        "mode": "no-downgrade",
        "source": "approved",
        "ignore_after_secs": 0
      },
      "managed": {
        "mode": "no-downgrade",
        "source": "managed",
        "ignore_after_secs": 0
      }
    }
    "###
    );
}

#[tokio::test]
async fn registry_tarball_manifest_name_mismatch_emits_structured_warning_on_cold_and_warm_install()
{
    let mock = MockRegistry::start().await;
    let mismatched_tarball = make_tarball("impostor-pkg", "1.0.0");
    let metadata = json!({
        "name": "expected-pkg",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "expected-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": mock.tarball_url("expected-pkg", "1.0.0"),
                    "integrity": compute_integrity(&mismatched_tarball),
                },
                "dependencies": {}
            }
        },
        "time": {
            "1.0.0": "2024-01-01T00:00:00.000Z"
        }
    });
    mock.with_package_metadata_and_tarballs(
        "expected-pkg",
        metadata,
        &[("1.0.0", mismatched_tarball)],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"name-mismatch-app","version":"1.0.0","dependencies":{"expected-pkg":"1.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));

    let cold = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("cold install");
    assert!(
        cold.status.success(),
        "mismatched registry tarball must still install:\n{}",
        combined_output(&cold)
    );
    assert!(
        project.file_exists("node_modules/expected-pkg/package.json"),
        "package must still be linked"
    );
    let cold_json = parse_json(&cold, "cold install --json");
    let warnings = cold_json["warnings"].as_array().expect("warnings array");
    assert!(
        warnings.iter().all(|w| w.is_string()),
        "warnings must remain strictly string[]: {cold_json}"
    );
    let details = cold_json["warning_details"]
        .as_array()
        .expect("warning_details array");
    let mismatch_details: Vec<&serde_json::Value> = details
        .iter()
        .filter(|w| w["code"] == "registry_tarball_name_mismatch")
        .collect();
    assert_eq!(
        mismatch_details.len(),
        1,
        "expected 1 registry_tarball_name_mismatch detail in {cold_json}"
    );
    assert_eq!(mismatch_details[0]["package"], "expected-pkg");
    assert_eq!(mismatch_details[0]["version"], "1.0.0");
    assert_eq!(mismatch_details[0]["manifest_name"], "impostor-pkg");
    insta::assert_json_snapshot!(mismatch_details[0], @r###"
    {
      "code": "registry_tarball_name_mismatch",
      "package": "expected-pkg",
      "version": "1.0.0",
      "manifest_name": "impostor-pkg",
      "message": "registry tarball for expected-pkg@1.0.0 declares package.json name 'impostor-pkg' (expected 'expected-pkg')"
    }
    "###);

    // Warm store reinstall (both JSON and human) preserves mismatch warnings across warm-link hits.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let warm_json_out = lpm_with_registry(&project, &mock.url())
        .args(["--json", "ci", "--no-security-summary", "--no-skills"])
        .output()
        .expect("warm ci --json");
    assert!(
        warm_json_out.status.success(),
        "warm ci --json must succeed:\n{}",
        combined_output(&warm_json_out)
    );
    let warm_json = parse_json(&warm_json_out, "warm ci --json");
    assert!(
        warm_json["warning_details"]
            .as_array()
            .is_some_and(|arr| arr
                .iter()
                .any(|w| w["code"] == "registry_tarball_name_mismatch")),
        "warm-link hit must still emit registry_tarball_name_mismatch in warning_details: {warm_json}"
    );

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let warm_human = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--no-security-summary", "--no-skills"])
        .output()
        .expect("warm ci");
    assert!(
        warm_human.status.success(),
        "warm ci must succeed:\n{}",
        combined_output(&warm_human)
    );
    let warm_stderr = String::from_utf8_lossy(&warm_human.stderr);
    assert!(
        warm_stderr.contains("expected-pkg@1.0.0") && warm_stderr.contains("impostor-pkg"),
        "warm cache hit must still emit name mismatch warning on stderr:\n{warm_stderr}"
    );
}

#[tokio::test]
async fn unverifiable_release_age_warns_once_per_private_registry_in_direct_mode_and_refuses_in_strict_or_managed()
 {
    let mock = MockRegistry::start().await;
    for name in ["no-time-alpha", "no-time-beta"] {
        mount_source_pkg_with_publish_time(&mock, name, "1.0.0", None).await;
    }
    let registry_host = mock
        .url()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/')
        .to_string();

    let redact_val = |v: &serde_json::Value| -> serde_json::Value {
        let s = serde_json::to_string(v)
            .unwrap()
            .replace(&mock.url(), "<PRIVATE_REGISTRY_URL>")
            .replace(&registry_host, "<PRIVATE_REGISTRY_HOST>");
        serde_json::from_str(&s).unwrap()
    };

    // Direct mode on private registry: succeeds with strictly string warnings + ONE aggregated detail.
    {
        let project = TempProject::empty(
            r#"{
              "name": "unverifiable-direct",
              "version": "1.0.0",
              "dependencies": {
                "no-time-alpha": "1.0.0",
                "no-time-beta": "1.0.0"
              }
            }"#,
        );
        project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
        write_global_config(&project, "minimum-release-age-secs = 86400\n");

        let out = lpm_with_registry(&project, &mock.url())
            .args(["--json", "install", "--no-security-summary", "--no-skills"])
            .output()
            .expect("direct install with unverifiable release age");
        assert!(
            out.status.success(),
            "direct mode on private registry must succeed with aggregated warning:\n{}",
            combined_output(&out)
        );
        let json_val = parse_json(&out, "direct install --json");
        assert!(
            json_val["warnings"]
                .as_array()
                .is_some_and(|w| w.len() == 1 && w[0].is_string()),
            "warnings must remain strictly string[]: {json_val}"
        );
        let details: Vec<serde_json::Value> = json_val["warning_details"]
            .as_array()
            .expect("warning_details array")
            .iter()
            .filter(|w| w["code"] == "release_age_unverifiable")
            .cloned()
            .collect();
        assert_eq!(
            details.len(),
            1,
            "must emit exactly one aggregated warning per registry host: {json_val}"
        );
        assert_eq!(details[0]["registry_host"], registry_host);
        insta::assert_json_snapshot!(redact_val(&details[0]), @r###"
        {
          "code": "release_age_unverifiable",
          "registry_host": "<PRIVATE_REGISTRY_HOST>",
          "packages": [
            "no-time-alpha@1.0.0",
            "no-time-beta@1.0.0"
          ],
          "message": "registry <PRIVATE_REGISTRY_HOST> omitted publish timestamps; skipped minimumReleaseAge for 2 package(s): no-time-alpha@1.0.0, no-time-beta@1.0.0 (allowlist with `lpm config set minimum-release-age-allow-unverifiable-registries \"<PRIVATE_REGISTRY_HOST>\"`)"
        }
        "###);
    }

    // Strict mode refuses with `error_code: "release_age_unverifiable"`.
    {
        let project = TempProject::empty(
            r#"{
              "name": "unverifiable-strict",
              "version": "1.0.0",
              "dependencies": { "no-time-alpha": "1.0.0" }
            }"#,
        );
        project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
        write_global_config(
            &project,
            "minimum-release-age-secs = 86400\nrelease-age-policy = \"strict\"\n",
        );

        let out = lpm_with_registry(&project, &mock.url())
            .args(["--json", "install", "--no-security-summary", "--no-skills"])
            .output()
            .expect("strict install with unverifiable release age");
        assert!(
            !out.status.success(),
            "strict mode must refuse unverifiable release age:\n{}",
            combined_output(&out)
        );
        let envelope = parse_json(&out, "strict install --json");
        assert_eq!(envelope["error_code"], "release_age_unverifiable");
        assert_eq!(envelope["error"]["code"], "RELEASE_AGE_UNVERIFIABLE");
        assert_eq!(envelope["error"]["package"], "no-time-alpha");
        assert_eq!(envelope["error"]["version"], "1.0.0");
        assert_eq!(envelope["error"]["registry_host"], registry_host);
        assert_eq!(envelope["error"]["managed"], false);
        insta::assert_json_snapshot!(redact_val(&envelope), @r###"
        {
          "schema_version": 1,
          "success": false,
          "error_code": "release_age_unverifiable",
          "error": {
            "code": "RELEASE_AGE_UNVERIFIABLE",
            "message": "release age unverifiable for no-time-alpha@1.0.0 from <PRIVATE_REGISTRY_URL>: registry omitted publish timestamp while strict release-age policy is active (allowlist this registry with `lpm config set minimum-release-age-allow-unverifiable-registries \"<PRIVATE_REGISTRY_HOST>\"`, or override with `--min-release-age-exclude no-time-alpha` or `--allow-new`)",
            "package": "no-time-alpha",
            "version": "1.0.0",
            "registry_url": "<PRIVATE_REGISTRY_URL>",
            "registry_host": "<PRIVATE_REGISTRY_HOST>",
            "reason": "registry omitted publish timestamp while strict release-age policy is active",
            "allowed_opt_out": "allowlist this registry with `lpm config set minimum-release-age-allow-unverifiable-registries \"<PRIVATE_REGISTRY_HOST>\"`, or override with `--min-release-age-exclude no-time-alpha` or `--allow-new`",
            "managed": false
          },
          "remediation": {
            "actor": "human",
            "summary": "allowlist this registry with `lpm config set minimum-release-age-allow-unverifiable-registries \"<PRIVATE_REGISTRY_HOST>\"`, or override with `--min-release-age-exclude no-time-alpha` or `--allow-new`"
          }
        }
        "###);
    }

    // Managed cooldown refuses even in direct mode, unless allowlisted in managed policy.
    {
        let project = TempProject::empty(
            r#"{
              "name": "unverifiable-managed",
              "version": "1.0.0",
              "dependencies": { "no-time-alpha": "1.0.0" }
            }"#,
        );
        project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
        write_managed_policy(&project, "minimum-release-age-secs = 86400\n");

        let blocked = lpm_with_registry(&project, &mock.url())
            .args(["--json", "install", "--no-security-summary", "--no-skills"])
            .output()
            .expect("managed cooldown without allowlist");
        assert!(
            !blocked.status.success(),
            "managed cooldown must refuse unverifiable release age:\n{}",
            combined_output(&blocked)
        );
        assert_eq!(
            parse_json(&blocked, "managed blocked")["error_code"],
            "release_age_unverifiable"
        );

        write_managed_policy(
            &project,
            &format!(
                "minimum-release-age-secs = 86400\nminimum-release-age-allow-unverifiable-registries = [\"{registry_host}\"]\n"
            ),
        );
        let allowed = lpm_with_registry(&project, &mock.url())
            .args(["--json", "install", "--no-security-summary", "--no-skills"])
            .output()
            .expect("managed cooldown with managed allowlist");
        assert!(
            allowed.status.success(),
            "managed allowlist must permit unverifiable private registry:\n{}",
            combined_output(&allowed)
        );
        let allowed_json = parse_json(&allowed, "managed allowed");
        assert!(
            allowed_json.get("warning_details").is_none(),
            "allowlisted registry must omit empty warning_details: {allowed_json}"
        );
    }

    // User allowlist via `lpm config set` requires approval, persists cleanly, and removing it invalidates strict proof.
    {
        let project = TempProject::empty(
            r#"{
              "name": "unverifiable-user-allowlist",
              "version": "1.0.0",
              "dependencies": { "no-time-alpha": "1.0.0" }
            }"#,
        );
        project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
        write_global_config(
            &project,
            "minimum-release-age-secs = 86400\nrelease-age-policy = \"strict\"\n",
        );

        // `lpm config set` rejects public npm and non-root URL paths.
        let public_reject = lpm(&project)
            .args([
                "config",
                "set",
                "minimum-release-age-allow-unverifiable-registries",
                "https://registry.npmjs.org",
            ])
            .output()
            .expect("config set public npm");
        assert!(
            !public_reject.status.success(),
            "config set must reject public npm"
        );
        let path_reject = lpm(&project)
            .args([
                "config",
                "set",
                "minimum-release-age-allow-unverifiable-registries",
                "https://artifactory.corp/npm/repo",
            ])
            .output()
            .expect("config set non-root path");
        assert!(
            !path_reject.status.success(),
            "config set must reject non-root URL path"
        );

        // With global floor-edit unlock, `lpm config set` saves and approves the private registry.
        write_global_unlock_floor_edit(&project);
        let set_ok = lpm(&project)
            .args([
                "config",
                "set",
                "minimum-release-age-allow-unverifiable-registries",
                &registry_host,
                "--json",
            ])
            .output()
            .expect("config set allowlist");
        assert!(
            set_ok.status.success(),
            "config set must succeed with unlock:\n{}",
            combined_output(&set_ok)
        );
        let get_ok = lpm(&project)
            .args([
                "config",
                "get",
                "minimum-release-age-allow-unverifiable-registries",
            ])
            .output()
            .expect("config get allowlist");
        assert!(
            get_ok.status.success()
                && String::from_utf8_lossy(&get_ok.stdout).contains(&registry_host),
            "config get must return saved allowlist:\n{}",
            combined_output(&get_ok)
        );

        // Strict install succeeds and records proof with allowlist digest.
        let allowed = lpm_with_registry(&project, &mock.url())
            .args(["--json", "install", "--no-security-summary", "--no-skills"])
            .output()
            .expect("strict install with approved user allowlist");
        assert!(
            allowed.status.success(),
            "approved user allowlist must permit strict install:\n{}",
            combined_output(&allowed)
        );

        // Removing the allowlist entry must invalidate the previously up-to-date strict proof.
        let unset_ok = lpm(&project)
            .args([
                "config",
                "delete",
                "minimum-release-age-allow-unverifiable-registries",
                "--json",
            ])
            .output()
            .expect("config delete allowlist");
        assert!(
            unset_ok.status.success(),
            "config delete allowlist must succeed:\n{}",
            combined_output(&unset_ok)
        );
        let after_remove = lpm_with_registry(&project, &mock.url())
            .args(["--json", "ci", "--no-security-summary", "--no-skills"])
            .output()
            .expect("ci after removing allowlist");
        assert!(
            !after_remove.status.success(),
            "removing allowlist entry must invalidate up-to-date strict proof:\n{}",
            combined_output(&after_remove)
        );
        assert_eq!(
            parse_json(&after_remove, "ci after allowlist removal")["error_code"],
            "release_age_unverifiable"
        );
    }

    // Repo-level `package.json` attempt must be rejected.
    {
        let project = TempProject::empty(&format!(
            r#"{{
              "name": "unverifiable-repo-pkgjson",
              "version": "1.0.0",
              "dependencies": {{ "no-time-alpha": "1.0.0" }},
              "lpm": {{
                "minimumReleaseAgeAllowUnverifiableRegistries": ["{registry_host}"]
              }}
            }}"#
        ));
        project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
        write_global_config(
            &project,
            "minimum-release-age-secs = 86400\nrelease-age-policy = \"strict\"\n",
        );
        let rejected = lpm_with_registry(&project, &mock.url())
            .args(["install", "--no-security-summary", "--no-skills"])
            .output()
            .expect("repo package.json allowlist attempt");
        let text = combined_output(&rejected);
        assert!(
            !rejected.status.success(),
            "repo package.json allowlist must be rejected:\n{text}"
        );
        assert!(
            text.contains("minimumReleaseAgeAllowUnverifiableRegistries"),
            "rejection must name the disallowed package.json key:\n{text}"
        );
    }

    // Repo-level `lpm.toml` attempt must be rejected.
    {
        let project = TempProject::empty(
            r#"{
              "name": "unverifiable-repo-lpmtoml",
              "version": "1.0.0",
              "dependencies": { "no-time-alpha": "1.0.0" }
            }"#,
        );
        project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
        project.write_file(
            "lpm.toml",
            &format!("minimum-release-age-allow-unverifiable-registries = [\"{registry_host}\"]\n"),
        );
        write_global_config(
            &project,
            "minimum-release-age-secs = 86400\nrelease-age-policy = \"strict\"\n",
        );
        let rejected = lpm_with_registry(&project, &mock.url())
            .args(["install", "--no-security-summary", "--no-skills"])
            .output()
            .expect("repo lpm.toml allowlist attempt");
        let text = combined_output(&rejected);
        assert!(
            !rejected.status.success(),
            "repo lpm.toml allowlist must be rejected:\n{text}"
        );
        assert!(
            text.contains("minimum-release-age-allow-unverifiable-registries"),
            "rejection must name the disallowed lpm.toml key:\n{text}"
        );
    }
}

#[tokio::test]
async fn abbreviated_old_modified_and_lockfile_publish_time_hydration_handle_strict_cooldown_accurately()
 {
    let mock = MockRegistry::start().await;

    // Package with abbreviated metadata: old top-level `modified` and NO `time` map.
    let old_mod_pkg = "old-modified-pkg";
    let old_mod_tarball = make_tarball(old_mod_pkg, "1.0.0");
    let old_mod_meta = json!({
        "name": old_mod_pkg,
        "modified": "2020-01-01T00:00:00.000Z",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": old_mod_pkg,
                "version": "1.0.0",
                "dist": {
                    "tarball": mock.tarball_url(old_mod_pkg, "1.0.0"),
                    "integrity": compute_integrity(&old_mod_tarball),
                },
                "dependencies": {}
            }
        }
    });
    mock.with_package_metadata_and_tarballs(
        old_mod_pkg,
        old_mod_meta,
        &[("1.0.0", old_mod_tarball)],
    )
    .await;

    // Fresh install under strict cooldown succeeds cleanly with zero warnings (OldEnoughByModified).
    {
        let project = TempProject::empty(&format!(
            r#"{{"name":"old-modified-app","version":"1.0.0","dependencies":{{"{old_mod_pkg}":"1.0.0"}}}}"#
        ));
        project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
        write_global_config(
            &project,
            "minimum-release-age-secs = 86400\nrelease-age-policy = \"strict\"\n",
        );
        let out = lpm_with_registry(&project, &mock.url())
            .args(["--json", "install", "--no-security-summary", "--no-skills"])
            .output()
            .expect("install with old abbreviated modified");
        assert!(
            out.status.success(),
            "old abbreviated modified must satisfy strict cooldown:\n{}",
            combined_output(&out)
        );
        let json_val = parse_json(&out, "old modified install --json");
        assert!(
            json_val.get("warning_details").is_none(),
            "old abbreviated modified must not emit warning_details: {json_val}"
        );
    }

    // Existing lockfile without `registry-published-at` hydrates from registry in strict `lpm ci`.
    let timed_pkg = "hydrated-time-pkg";
    let timed_tarball = mount_source_pkg_with_publish_time(
        &mock,
        timed_pkg,
        "1.0.0",
        Some("2024-01-01T00:00:00.000Z"),
    )
    .await;
    {
        let project = TempProject::empty(&format!(
            r#"{{"name":"hydrated-ci-app","version":"1.0.0","dependencies":{{"{timed_pkg}":"1.0.0"}}}}"#
        ));
        project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
        write_single_package_lockfile(&project, &mock.url(), timed_pkg, "1.0.0", &timed_tarball);
        write_global_config(
            &project,
            "minimum-release-age-secs = 86400\nrelease-age-policy = \"strict\"\n",
        );
        let out = lpm_with_registry(&project, &mock.url())
            .args(["--json", "ci", "--no-security-summary", "--no-skills"])
            .output()
            .expect("strict ci hydrating lockfile publish time");
        assert!(
            out.status.success(),
            "strict ci must hydrate missing lockfile publish times from registry:\n{}",
            combined_output(&out)
        );
    }

    // Malformed stored `registry-published-at` re-hydrates from registry and blocks fresh package.
    let fresh_pkg = "malformed-ts-fresh-pkg";
    let fresh_tarball =
        mount_source_pkg_with_publish_time(&mock, fresh_pkg, "1.0.0", Some(&iso8601_secs_ago(300)))
            .await;
    {
        let project = TempProject::empty(&format!(
            r#"{{"name":"malformed-ts-app","version":"1.0.0","dependencies":{{"{fresh_pkg}":"1.0.0"}}}}"#
        ));
        project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
        write_single_package_lockfile_with_time(
            &project,
            &mock.url(),
            fresh_pkg,
            "1.0.0",
            &fresh_tarball,
            Some("not-a-valid-timestamp"),
        );
        write_global_config(
            &project,
            "minimum-release-age-secs = 86400\nrelease-age-policy = \"strict\"\n",
        );
        let out = lpm_with_registry(&project, &mock.url())
            .args(["ci", "--no-security-summary", "--no-skills"])
            .output()
            .expect("strict ci with malformed stored timestamp");
        assert!(
            !out.status.success(),
            "malformed stored timestamp must re-hydrate and enforce cooldown:\n{}",
            combined_output(&out)
        );
        assert!(
            combined_output(&out).contains("published too recently"),
            "must fail with cooldown block rather than unverifiable:\n{}",
            combined_output(&out)
        );
    }

    // Unreachable registry during release-time hydration propagates network error (never warns).
    {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);
        let dead_url = format!("http://127.0.0.1:{closed_port}");
        let project = TempProject::empty(r#"{"name":"dead-reg-fetch","version":"1.0.0"}"#);
        project.write_file(".npmrc", &format!("registry={dead_url}/\n"));
        write_single_package_lockfile(&project, &dead_url, timed_pkg, "1.0.0", &timed_tarball);
        write_global_config(
            &project,
            "minimum-release-age-secs = 86400\nrelease-age-policy = \"strict\"\n",
        );
        let out = lpm_with_registry(&project, &dead_url)
            .args(["--json", "fetch"])
            .output()
            .expect("fetch against unreachable registry");
        assert!(
            !out.status.success(),
            "unreachable registry must fail:\n{}",
            combined_output(&out)
        );
        let envelope = parse_json(&out, "unreachable registry fetch --json");
        assert_ne!(
            envelope["error_code"], "release_age_unverifiable",
            "network failure must not be misreported as release_age_unverifiable: {envelope}"
        );
    }
}

#[tokio::test]
async fn add_dry_run_fetch_and_download_emit_string_warnings_and_structured_warning_details() {
    let mock = MockRegistry::start().await;
    let pkg_a = "warn-alpha";
    let pkg_b = "warn-beta";
    let tar_a = mount_source_pkg_with_publish_time(&mock, pkg_a, "1.0.0", None).await;
    let _tar_b = mount_source_pkg_with_publish_time(&mock, pkg_b, "1.0.0", None).await;
    let registry_host = mock
        .url()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/')
        .to_string();

    let redact = |v: &serde_json::Value| -> serde_json::Value {
        let s = serde_json::to_string(v)
            .unwrap()
            .replace(&mock.url(), "<PRIVATE_REGISTRY_URL>")
            .replace(&registry_host, "<PRIVATE_REGISTRY_HOST>");
        serde_json::from_str(&s).unwrap()
    };

    // Single `lpm add --dry-run --json`
    let single_dry_run = {
        let project = TempProject::empty(r#"{"name":"add-dry-run-single","version":"1.0.0"}"#);
        project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
        write_global_config(&project, "minimum-release-age-secs = 86400\n");
        let out = lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                &format!("{pkg_a}@1.0.0"),
                "--path",
                "src",
                "--yes",
                "--dry-run",
                "--json",
                "--no-skills",
            ])
            .output()
            .expect("single add --dry-run --json");
        assert!(out.status.success(), "{}", combined_output(&out));
        let json_val = parse_json(&out, "single add --dry-run --json");
        assert!(
            json_val["warnings"]
                .as_array()
                .is_some_and(|w| !w.is_empty() && w.iter().all(|v| v.is_string())),
            "warnings must be non-empty string[]: {json_val}"
        );
        redact(&json!({
            "warnings": json_val["warnings"],
            "warning_details": json_val["warning_details"],
        }))
    };

    // Multi-target `lpm add --dry-run --json` aggregates by registry host into ONE detail!
    let multi_dry_run = {
        let project = TempProject::empty(r#"{"name":"add-dry-run-multi","version":"1.0.0"}"#);
        project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
        write_global_config(&project, "minimum-release-age-secs = 86400\n");
        let out = lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                &format!("{pkg_a}@1.0.0"),
                &format!("{pkg_b}@1.0.0"),
                "--path",
                "src",
                "--yes",
                "--dry-run",
                "--json",
                "--no-skills",
            ])
            .output()
            .expect("multi add --dry-run --json");
        assert!(out.status.success(), "{}", combined_output(&out));
        let json_val = parse_json(&out, "multi add --dry-run --json");
        assert_eq!(
            json_val["warning_details"].as_array().map(Vec::len),
            Some(1),
            "multi-target add --dry-run must aggregate unverifiable warnings per registry host: {json_val}"
        );
        redact(&json!({
            "warnings": json_val["warnings"],
            "warning_details": json_val["warning_details"],
        }))
    };

    // `lpm add --json`
    let add_live = {
        let project = TempProject::empty(r#"{"name":"add-live-warn","version":"1.0.0"}"#);
        project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
        write_global_config(&project, "minimum-release-age-secs = 86400\n");
        let out = lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                &format!("{pkg_a}@1.0.0"),
                "--path",
                "src",
                "--yes",
                "--json",
                "--no-skills",
            ])
            .output()
            .expect("add --json");
        assert!(out.status.success(), "{}", combined_output(&out));
        let json_val = parse_json(&out, "add --json");
        redact(&json!({
            "warnings": json_val["warnings"],
            "warning_details": json_val["warning_details"],
        }))
    };

    // `lpm download --json`
    let download_warn = {
        let project = TempProject::empty(r#"{"name":"download-warn","version":"1.0.0"}"#);
        project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
        write_global_config(&project, "minimum-release-age-secs = 86400\n");
        let out = lpm_with_registry(&project, &mock.url())
            .args([
                "download",
                &format!("{pkg_a}@1.0.0"),
                "--output",
                "out",
                "--json",
            ])
            .output()
            .expect("download --json");
        assert!(out.status.success(), "{}", combined_output(&out));
        let json_val = parse_json(&out, "download --json");
        redact(&json!({
            "warnings": json_val["warnings"],
            "warning_details": json_val["warning_details"],
        }))
    };

    // `lpm fetch --json` (direct mode skips locked cooldown, so clean envelope omits `warning_details`)
    let fetch_clean = {
        let project = TempProject::empty(r#"{"name":"fetch-clean","version":"1.0.0"}"#);
        project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
        write_single_package_lockfile(&project, &mock.url(), pkg_a, "1.0.0", &tar_a);
        write_global_config(&project, "minimum-release-age-secs = 86400\n");
        let out = lpm_with_registry(&project, &mock.url())
            .args(["fetch", "--json"])
            .output()
            .expect("fetch --json");
        assert!(out.status.success(), "{}", combined_output(&out));
        let json_val = parse_json(&out, "fetch --json");
        assert!(json_val.get("warnings").is_none());
        assert!(json_val.get("warning_details").is_none());
        json!({
            "has_warnings": json_val.get("warnings").is_some(),
            "has_warning_details": json_val.get("warning_details").is_some(),
        })
    };

    insta::assert_json_snapshot!(
        json!({
            "single_dry_run": single_dry_run,
            "multi_dry_run": multi_dry_run,
            "add_live": add_live,
            "download_warn": download_warn,
            "fetch_clean": fetch_clean,
        }),
        @r###"
    {
      "single_dry_run": {
        "warnings": [
          "registry <PRIVATE_REGISTRY_HOST> omitted publish timestamps; skipped minimumReleaseAge for 1 package(s): warn-alpha@1.0.0 (allowlist with `lpm config set minimum-release-age-allow-unverifiable-registries \"<PRIVATE_REGISTRY_HOST>\"`)"
        ],
        "warning_details": [
          {
            "code": "release_age_unverifiable",
            "registry_host": "<PRIVATE_REGISTRY_HOST>",
            "packages": [
              "warn-alpha@1.0.0"
            ],
            "message": "registry <PRIVATE_REGISTRY_HOST> omitted publish timestamps; skipped minimumReleaseAge for 1 package(s): warn-alpha@1.0.0 (allowlist with `lpm config set minimum-release-age-allow-unverifiable-registries \"<PRIVATE_REGISTRY_HOST>\"`)"
          }
        ]
      },
      "multi_dry_run": {
        "warnings": [
          "registry <PRIVATE_REGISTRY_HOST> omitted publish timestamps; skipped minimumReleaseAge for 2 package(s): warn-alpha@1.0.0, warn-beta@1.0.0 (allowlist with `lpm config set minimum-release-age-allow-unverifiable-registries \"<PRIVATE_REGISTRY_HOST>\"`)"
        ],
        "warning_details": [
          {
            "code": "release_age_unverifiable",
            "registry_host": "<PRIVATE_REGISTRY_HOST>",
            "packages": [
              "warn-alpha@1.0.0",
              "warn-beta@1.0.0"
            ],
            "message": "registry <PRIVATE_REGISTRY_HOST> omitted publish timestamps; skipped minimumReleaseAge for 2 package(s): warn-alpha@1.0.0, warn-beta@1.0.0 (allowlist with `lpm config set minimum-release-age-allow-unverifiable-registries \"<PRIVATE_REGISTRY_HOST>\"`)"
          }
        ]
      },
      "add_live": {
        "warnings": [
          "registry <PRIVATE_REGISTRY_HOST> omitted publish timestamps; skipped minimumReleaseAge for 1 package(s): warn-alpha@1.0.0 (allowlist with `lpm config set minimum-release-age-allow-unverifiable-registries \"<PRIVATE_REGISTRY_HOST>\"`)"
        ],
        "warning_details": [
          {
            "code": "release_age_unverifiable",
            "registry_host": "<PRIVATE_REGISTRY_HOST>",
            "packages": [
              "warn-alpha@1.0.0"
            ],
            "message": "registry <PRIVATE_REGISTRY_HOST> omitted publish timestamps; skipped minimumReleaseAge for 1 package(s): warn-alpha@1.0.0 (allowlist with `lpm config set minimum-release-age-allow-unverifiable-registries \"<PRIVATE_REGISTRY_HOST>\"`)"
          }
        ]
      },
      "download_warn": {
        "warnings": [
          "registry <PRIVATE_REGISTRY_HOST> omitted publish timestamps; skipped minimumReleaseAge for 1 package(s): warn-alpha@1.0.0 (allowlist with `lpm config set minimum-release-age-allow-unverifiable-registries \"<PRIVATE_REGISTRY_HOST>\"`)"
        ],
        "warning_details": [
          {
            "code": "release_age_unverifiable",
            "registry_host": "<PRIVATE_REGISTRY_HOST>",
            "packages": [
              "warn-alpha@1.0.0"
            ],
            "message": "registry <PRIVATE_REGISTRY_HOST> omitted publish timestamps; skipped minimumReleaseAge for 1 package(s): warn-alpha@1.0.0 (allowlist with `lpm config set minimum-release-age-allow-unverifiable-registries \"<PRIVATE_REGISTRY_HOST>\"`)"
          }
        ]
      },
      "fetch_clean": {
        "has_warnings": false,
        "has_warning_details": false
      }
    }
    "###
    );
}

#[tokio::test]
async fn offline_ci_with_trust_policy_uses_cached_packuments_and_skips_incompatible_optional_deps()
{
    let mock = MockRegistry::start().await;
    let good_pkg = "offline-trusted-pkg";
    let opt_pkg = "offline-other-os-opt";
    let good_tarball = make_tarball(good_pkg, "1.0.0");
    let opt_tarball = make_tarball(opt_pkg, "1.0.0");

    let good_metadata = json!({
        "name": good_pkg,
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": good_pkg,
                "version": "1.0.0",
                "_npmUser": {
                    "trustedPublisher": {
                        "issuer": "https://token.actions.githubusercontent.com",
                        "subject": "repo:example/offline-trusted:ref:refs/heads/main"
                    }
                },
                "dist": {
                    "tarball": mock.tarball_url(good_pkg, "1.0.0"),
                    "integrity": compute_integrity(&good_tarball),
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    mock.with_package_metadata_and_tarballs(
        good_pkg,
        good_metadata,
        &[("1.0.0", good_tarball.clone())],
    )
    .await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"offline-trust-test","version":"1.0.0","dependencies":{{"{good_pkg}":"1.0.0"}},"optionalDependencies":{{"{opt_pkg}":"1.0.0"}}}}"#
    ));
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    write_global_config(&project, "trust-policy = \"no-downgrade\"\n");

    let mut lockfile = lpm_lockfile::Lockfile::new();
    let source = format!("registry+{}", mock.url());
    lockfile.packages.push(lpm_lockfile::LockedPackage {
        name: good_pkg.to_string(),
        version: "1.0.0".to_string(),
        source: Some(source.clone()),
        integrity: Some(compute_integrity(&good_tarball)),
        tarball: Some(mock.tarball_url(good_pkg, "1.0.0")),
        registry_published_at: Some("2025-01-01T00:00:00.000Z".to_string()),
        ..Default::default()
    });
    lockfile.packages.push(lpm_lockfile::LockedPackage {
        name: opt_pkg.to_string(),
        version: "1.0.0".to_string(),
        source: Some(source),
        integrity: Some(compute_integrity(&opt_tarball)),
        tarball: Some(mock.tarball_url(opt_pkg, "1.0.0")),
        optional: true,
        os: vec!["nonexistent-os-platform".to_string()],
        ..Default::default()
    });
    support::finalize_exact_lockfile_fixture(
        &mut lockfile,
        &[(good_pkg, good_pkg, "1.0.0"), (opt_pkg, opt_pkg, "1.0.0")],
    );
    lockfile.importers.insert(
        ".".to_string(),
        lpm_lockfile::ImporterSnapshot {
            dependencies: std::collections::BTreeMap::from([(
                good_pkg.to_string(),
                "1.0.0".to_string(),
            )]),
            optional_dependencies: std::collections::BTreeMap::from([(
                opt_pkg.to_string(),
                "1.0.0".to_string(),
            )]),
            auto_install_peers: Some(true),
            ..Default::default()
        },
    );
    lockfile
        .write_to_file(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
        .expect("write lockfile");

    // Prime the tarball and metadata caches online first.
    let prime = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .expect("online ci prime");
    assert!(
        prime.status.success(),
        "online ci must succeed and prime caches:\n{}",
        combined_output(&prime)
    );

    // Offline `lpm ci --offline` against cached packuments must skip the incompatible optional dep and succeed.
    std::fs::remove_dir_all(project.path().join("node_modules")).expect("clear node_modules");
    let offline = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["ci", "--offline", "--no-skills", "--no-security-summary"])
        .output()
        .expect("offline ci");
    assert!(
        offline.status.success(),
        "offline ci with cached packuments and incompatible optional dep must succeed:\n{}",
        combined_output(&offline)
    );
}

#[tokio::test]
async fn install_with_authorized_sigstore_exception_withholds_reusable_up_to_date_proof() {
    let mock = MockRegistry::start().await;
    let pkg = "sigstore-exception-proof-pkg";
    let tarball = make_tarball(pkg, "1.0.0");
    let att_path = format!("/-/npm/v1/attestations/{pkg}@1.0.0");
    let att_url = format!("{}{att_path}", mock.url());
    let metadata = json!({
        "name": pkg,
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": pkg,
                "version": "1.0.0",
                "dist": {
                    "tarball": mock.tarball_url(pkg, "1.0.0"),
                    "integrity": compute_integrity(&tarball),
                    "attestations": {
                        "url": att_url,
                        "provenance": { "predicateType": "https://slsa.dev/provenance/v1" }
                    }
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    mock.with_package_metadata_and_tarballs(pkg, metadata, &[("1.0.0", tarball)])
        .await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(att_path))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(json!({
            "attestations": [{
                "predicateType": "https://slsa.dev/provenance/v1",
                "bundle": {
                    "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.2",
                    "verificationMaterial": {}
                }
            }]
        })))
        .mount(mock.server())
        .await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"withheld-proof-test","version":"1.0.0","dependencies":{{"{pkg}":"1.0.0"}}}}"#
    ));
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    write_global_config(
        &project,
        "[sigstore]\nverify = \"deny\"\nscope = \"all\"\navailability = \"strict\"\n",
    );
    support::write_signed_unlock(&project, &["provenance-unverified"]);

    let exception_install = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--unverified-provenance",
            pkg,
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("install with authorized --unverified-provenance");
    assert!(
        exception_install.status.success(),
        "authorized exception install must succeed:\n{}",
        combined_output(&exception_install)
    );

    // Subsequent ordinary install (without the exception flag) must NOT hit up-to-date and must refuse the tampered attestation.
    let ordinary = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("ordinary install after exception");
    assert!(
        !ordinary.status.success(),
        "ordinary install after --unverified-provenance must invalidate up-to-date and enforce sigstore:\n{}",
        combined_output(&ordinary)
    );
    assert!(
        !combined_output(&ordinary).contains("Already up to date"),
        "ordinary install must not report Already up to date:\n{}",
        combined_output(&ordinary)
    );
}

#[tokio::test]
async fn offline_ci_with_trust_policy_refuses_abbreviated_cache_primed_by_ordinary_install() {
    let mock = MockRegistry::start().await;
    let pkg = "abbr-attest-no-trust-pkg";
    let tarball = make_tarball(pkg, "1.0.0");

    // Abbreviated packument carrying `dist.attestations` but omitting `_npmUser` and `time`.
    let abbreviated_metadata = json!({
        "name": pkg,
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": pkg,
                "version": "1.0.0",
                "dist": {
                    "tarball": mock.tarball_url(pkg, "1.0.0"),
                    "integrity": compute_integrity(&tarball),
                    "attestations": {
                        "url": format!("{}/-/npm/v1/attestations/{pkg}@1.0.0", mock.url()),
                        "provenance": { "predicateType": "https://slsa.dev/provenance/v1" }
                    }
                },
                "dependencies": {}
            }
        }
    });
    mock.with_package_metadata_and_tarballs(pkg, abbreviated_metadata, &[("1.0.0", tarball)])
        .await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"offline-abbr-refuse","version":"1.0.0","dependencies":{{"{pkg}":"1.0.0"}}}}"#
    ));
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));

    // Ordinary install (without trust-policy) primes only the abbreviated metadata cache.
    let ordinary = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("ordinary install priming abbreviated cache");
    assert!(
        ordinary.status.success(),
        "ordinary install must succeed:\n{}",
        combined_output(&ordinary)
    );

    // Enabling `trust-policy = "no-downgrade"` and running `lpm ci --offline` must fail closed
    // instead of treating the abbreviated cache entry as a full packument.
    write_global_config(&project, "trust-policy = \"no-downgrade\"\n");
    std::fs::remove_dir_all(project.path().join("node_modules")).expect("clear node_modules");
    let offline = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["ci", "--offline", "--no-skills", "--no-security-summary"])
        .output()
        .expect("offline ci with trust-policy");
    assert!(
        !offline.status.success(),
        "offline ci with only abbreviated metadata cache must fail closed under trust-policy:\n{}",
        combined_output(&offline)
    );
    assert!(
        combined_output(&offline).contains("cannot verify locked package(s) offline"),
        "offline ci refusal must explain missing cached full metadata:\n{}",
        combined_output(&offline)
    );
}

#[tokio::test]
async fn lpm_scoped_packages_skip_npm_release_time_hydration_under_strict_cooldown() {
    let lpm_mock = MockRegistry::start().await;
    let npm_mock = MockRegistry::start().await;
    let pkg = "@lpm.dev/acme.private-lib";
    let tarball = make_tarball(pkg, "1.0.0");

    let metadata = json!({
        "name": pkg,
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": pkg,
                "version": "1.0.0",
                "dist": {
                    "tarball": lpm_mock.tarball_url(pkg, "1.0.0"),
                    "integrity": compute_integrity(&tarball),
                },
                "dependencies": {}
            }
        }
    });
    lpm_mock
        .with_package_metadata_and_tarballs(pkg, metadata, &[("1.0.0", tarball)])
        .await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"lpm-scoped-strict-cooldown","version":"1.0.0","dependencies":{{"{pkg}":"1.0.0"}}}}"#
    ));
    project.write_file(".npmrc", &format!("registry={}\n", npm_mock.url()));
    write_global_config(
        &project,
        "minimum-release-age-secs = 86400\nrelease-age-policy = \"strict\"\n",
    );

    let install = lpm_with_registry(&project, &lpm_mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("install @lpm.dev package under strict cooldown");
    assert!(
        install.status.success(),
        "install of @lpm.dev package must succeed without npm release-time hydration:\n{}",
        combined_output(&install)
    );

    std::fs::remove_dir_all(project.path().join("node_modules")).expect("clear node_modules");
    let ci = lpm_with_registry(&project, &lpm_mock.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .expect("ci @lpm.dev package under strict cooldown");
    assert!(
        ci.status.success(),
        "ci of @lpm.dev package must succeed without npm release-time hydration:\n{}",
        combined_output(&ci)
    );

    let npm_requests = npm_mock
        .server()
        .received_requests()
        .await
        .expect("npm mock request log");
    assert!(
        npm_requests.is_empty(),
        "@lpm.dev package must never route release-time hydration to npm registry; got requests: {npm_requests:#?}"
    );
}

#[tokio::test]
async fn stale_release_times_doc_fails_strict_cooldown_across_install_add_and_download() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let pkg = "stale-rt-pkg";
    let tarball = make_tarball(pkg, "1.0.0");
    let tarball_url = format!("{}/{pkg}/-/{pkg}-1.0.0.tgz", server.uri());
    let integrity = compute_integrity(&tarball);

    let abbreviated = json!({
        "name": pkg,
        "modified": "2099-01-01T00:00:00.000Z",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": pkg,
                "version": "1.0.0",
                "dist": {
                    "tarball": tarball_url,
                    "integrity": integrity,
                },
                "dependencies": {}
            }
        }
    });
    let full_stale_without_version_time = json!({
        "name": pkg,
        "dist-tags": { "latest": "1.0.0" },
        "time": {
            "created": "2020-01-01T00:00:00.000Z",
            "modified": "2020-01-01T00:00:00.000Z"
        },
        "versions": {
            "1.0.0": {
                "name": pkg,
                "version": "1.0.0",
                "dist": {
                    "tarball": tarball_url,
                    "integrity": integrity,
                },
                "dependencies": {}
            }
        }
    });

    Mock::given(method("GET"))
        .and(path(format!("/{pkg}")))
        .and(header("Accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(abbreviated))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/{pkg}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(full_stale_without_version_time))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/{pkg}/-/{pkg}-1.0.0.tgz")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/gzip")
                .set_body_bytes(tarball),
        )
        .mount(&server)
        .await;

    let install_project = TempProject::empty(&format!(
        r#"{{"name":"stale-rt-install","version":"1.0.0","dependencies":{{"{pkg}":"1.0.0"}}}}"#
    ));
    install_project.write_file(".npmrc", &format!("registry={}\n", server.uri()));
    write_global_config(
        &install_project,
        "minimum-release-age-secs = 86400\nrelease-age-policy = \"strict\"\n",
    );
    let install_out = lpm_with_registry(&install_project, &server.uri())
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("lpm install with stale release-times doc");
    assert!(
        !install_out.status.success(),
        "lpm install must refuse when release-times modified predates abbreviated modified:\n{}",
        combined_output(&install_out)
    );
    assert!(
        combined_output(&install_out).contains("Release age unverifiable"),
        "lpm install must report Release age unverifiable:\n{}",
        combined_output(&install_out)
    );

    let add_project = TempProject::empty(r#"{"name":"stale-rt-add","version":"1.0.0"}"#);
    add_project.write_file(".npmrc", &format!("registry={}\n", server.uri()));
    write_global_config(
        &add_project,
        "minimum-release-age-secs = 86400\nrelease-age-policy = \"strict\"\n",
    );
    let add_out = lpm_with_registry(&add_project, &server.uri())
        .args(["add", &format!("{pkg}@1.0.0"), "--no-skills"])
        .output()
        .expect("lpm add with stale release-times doc");
    assert!(
        !add_out.status.success(),
        "lpm add must refuse when release-times modified predates abbreviated modified:\n{}",
        combined_output(&add_out)
    );
    assert!(
        combined_output(&add_out).contains("Release age unverifiable"),
        "lpm add must report Release age unverifiable:\n{}",
        combined_output(&add_out)
    );

    let download_project = TempProject::empty(r#"{"name":"stale-rt-download","version":"1.0.0"}"#);
    download_project.write_file(".npmrc", &format!("registry={}\n", server.uri()));
    write_global_config(
        &download_project,
        "minimum-release-age-secs = 86400\nrelease-age-policy = \"strict\"\n",
    );
    let download_out = lpm_with_registry(&download_project, &server.uri())
        .args(["download", &format!("{pkg}@1.0.0")])
        .output()
        .expect("lpm download with stale release-times doc");
    assert!(
        !download_out.status.success(),
        "lpm download must refuse when release-times modified predates abbreviated modified:\n{}",
        combined_output(&download_out)
    );
    assert!(
        combined_output(&download_out).contains("Release age unverifiable"),
        "lpm download must report Release age unverifiable:\n{}",
        combined_output(&download_out)
    );
}

#[tokio::test]
async fn warm_link_hit_emits_registry_tarball_name_mismatch_for_legacy_in_tree_object() {
    let mock = MockRegistry::start().await;
    let mismatched_tarball = make_tarball("impostor-legacy-pkg", "1.0.0");
    let metadata = json!({
        "name": "expected-legacy-pkg",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "expected-legacy-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": mock.tarball_url("expected-legacy-pkg", "1.0.0"),
                    "integrity": compute_integrity(&mismatched_tarball),
                },
                "dependencies": {}
            }
        },
        "time": {
            "1.0.0": "2024-01-01T00:00:00.000Z"
        }
    });
    mock.with_package_metadata_and_tarballs(
        "expected-legacy-pkg",
        metadata,
        &[("1.0.0", mismatched_tarball)],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"legacy-warm-link-app","version":"1.0.0","dependencies":{"expected-legacy-pkg":"1.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));

    let cold = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("cold install");
    assert!(
        cold.status.success(),
        "cold install must succeed:\n{}",
        combined_output(&cold)
    );
    assert!(
        project.path().join("node_modules/.lpm").is_dir(),
        "project virtual store must exist for warm-link probe"
    );

    let objects_dir = project.home().join(".lpm/store/v2/objects");
    let meta_dir = objects_dir.join(".lpm-object-meta");
    let mut pre_existing_sidecar_count = 0usize;
    for entry in std::fs::read_dir(&meta_dir).expect("read .lpm-object-meta") {
        let entry = entry.expect("meta dir entry");
        let meta_path = entry.path();
        if meta_path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let mut record_json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&meta_path).expect("read object record"))
                .expect("parse object record");
        record_json
            .as_object_mut()
            .expect("object record map")
            .remove("manifest_name");
        std::fs::write(
            &meta_path,
            serde_json::to_vec(&record_json).expect("serialize object record"),
        )
        .expect("write schema-1 record without manifest_name");
        pre_existing_sidecar_count += 1;
    }
    assert!(
        pre_existing_sidecar_count >= 1,
        "expected at least one ObjectRecord sidecar"
    );

    let _ = std::fs::remove_file(project.path().join(".lpm/install-hash"));
    let warm_sidecar = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("warm-link install with sidecar missing manifest_name");
    assert!(
        warm_sidecar.status.success(),
        "warm-link install with schema-1 sidecar missing manifest_name must succeed:\n{}",
        combined_output(&warm_sidecar)
    );
    let warm_sidecar_json = parse_json(&warm_sidecar, "warm-link sidecar fallback --json");
    assert!(
        warm_sidecar_json["warning_details"]
            .as_array()
            .is_some_and(|arr| {
                arr.iter().any(|w| {
                    w["code"] == "registry_tarball_name_mismatch"
                        && w["package"] == "expected-legacy-pkg"
                        && w["manifest_name"] == "impostor-legacy-pkg"
                })
            }),
        "warm-link hit for schema-1 ObjectRecord without manifest_name must emit registry_tarball_name_mismatch:\n{warm_sidecar_json}"
    );

    let mut converted = 0usize;
    for entry in std::fs::read_dir(&meta_dir).expect("read .lpm-object-meta") {
        let entry = entry.expect("meta dir entry");
        let meta_path = entry.path();
        if meta_path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let stem = meta_path
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("record stem")
            .to_string();
        let record_json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&meta_path).expect("read object record"))
                .expect("parse object record");
        let digest = record_json["object_integrity"]
            .as_str()
            .expect("object_integrity field");
        let object_dir = objects_dir.join(&stem);
        assert!(object_dir.is_dir(), "expected object dir at {object_dir:?}");
        std::fs::write(object_dir.join(".lpm-object-integrity"), digest)
            .expect("write legacy in-tree integrity");
        std::fs::remove_file(&meta_path).expect("remove ObjectRecord sidecar");
        converted += 1;
    }
    assert!(
        converted >= 1,
        "expected at least one store object to convert to legacy in-tree format"
    );

    let _ = std::fs::remove_file(project.path().join(".lpm/install-hash"));

    let warm = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("warm-link install with legacy in-tree object");
    assert!(
        warm.status.success(),
        "warm-link install with legacy in-tree object must succeed:\n{}",
        combined_output(&warm)
    );
    let warm_json = parse_json(&warm, "warm-link legacy install --json");
    assert!(
        warm_json["warning_details"].as_array().is_some_and(|arr| {
            arr.iter().any(|w| {
                w["code"] == "registry_tarball_name_mismatch"
                    && w["package"] == "expected-legacy-pkg"
                    && w["manifest_name"] == "impostor-legacy-pkg"
            })
        }),
        "warm-link hit for legacy in-tree object must emit registry_tarball_name_mismatch:\n{warm_json}"
    );
}
