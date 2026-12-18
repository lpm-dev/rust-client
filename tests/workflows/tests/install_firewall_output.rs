//! Human firewall verdict output during package installation.

#[allow(unused_imports)]
use crate::support;

use support::mock_registry::{MockRegistry, make_tarball};
use support::{TempProject, lpm_with_registry, write_npm_firewall_global_config};
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, ResponseTemplate};

async fn install_with_verdict(
    action: &str,
    mode: &str,
    color: &str,
    packages: &[&str],
) -> std::process::Output {
    let mock = MockRegistry::start().await;
    let mut decisions = Vec::with_capacity(packages.len());
    let blocked = action == "block";
    for name in packages {
        mock.with_package(name, "1.0.0", &make_tarball(name, "1.0.0"))
            .await;
        decisions.push(serde_json::json!({
            "decisionId": name,
            "name": name,
            "version": "1.0.0",
            "action": action,
            "verdict": if blocked { "malicious" } else { "suspicious" },
            "reason": "Local policy reason",
            "matchSource": "package",
            "policyMode": mode,
            "enqueueScan": false,
            "display": {
                "summary": "Package source requires review.",
                "reportUrl": format!("https://firewall.lpm.dev/npm/{name}/v/1.0.0")
            }
        }));
    }
    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "requestId": "firewall-output",
            "policyMode": mode,
            "summary": {
                "total": packages.len(), "allow": 0,
                "warn": if blocked { 0 } else { packages.len() },
                "block": if blocked { packages.len() } else { 0 },
                "unknown": 0, "matched": packages.len()
            },
            "decisions": decisions
        })))
        .expect(1)
        .mount(mock.server())
        .await;

    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    write_npm_firewall_global_config(&project, mode);
    lpm_with_registry(&project, &mock.url())
        .args(["--color", color, "install", "--no-skills"])
        .args(packages.iter().map(|name| format!("{name}@1.0.0")))
        .output()
        .unwrap()
}

#[tokio::test]
async fn firewall_block_output_uses_product_name_and_indented_package_marker() {
    let output = install_with_verdict("block", "enforce", "never", &["firewall-output"]).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("! LPM Firewall blocked 1 package:\n"),
        "{stderr}"
    );
    assert!(
        stderr.contains("  › firewall-output@1.0.0 - block: Package source requires review.\n    report: https://firewall.lpm.dev/npm/firewall-output/v/1.0.0\n"),
        "{stderr}",
    );
    assert!(
        stderr.contains("✗ Blocked by LPM Firewall\n  reason 1 package blocked by LPM Firewall\n"),
        "{stderr}"
    );
    assert!(!stderr.contains("Registry error"), "{stderr}");
    assert!(
        !stderr.contains('\x1b'),
        "plain output must contain no terminal escapes: {stderr:?}"
    );
}

#[tokio::test]
async fn firewall_warning_output_stays_a_warning_and_allows_installation() {
    let output = install_with_verdict("warn", "enforce", "never", &["firewall-output"]).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("! LPM Firewall warned for 1 package:\n"),
        "{stderr}"
    );
    assert!(
        stderr.contains("  › firewall-output@1.0.0 - warn: Package source requires review."),
        "{stderr}"
    );
    assert!(
        stderr.contains("report: https://firewall.lpm.dev/npm/firewall-output/v/1.0.0"),
        "{stderr}"
    );
    assert!(!stderr.contains("LPM Firewall blocked"), "{stderr}");
}

#[tokio::test]
async fn firewall_package_and_action_colors_follow_the_verdict() {
    for (action, color) in [("block", 31), ("warn", 33)] {
        let output = install_with_verdict(action, "enforce", "always", &["firewall-output"]).await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), action == "warn", "{stderr}");
        assert!(
            stderr.contains(&format!("\x1b[{color}mfirewall-output@1.0.0\x1b[39m")),
            "{stderr:?}"
        );
        assert!(
            stderr.contains(&format!("\x1b[{color}m{action}\x1b[39m")),
            "{stderr:?}"
        );
        assert!(
            !stderr.contains("\x1b]8;"),
            "piped output must retain a visible URL without hyperlink escapes: {stderr:?}"
        );
    }
}

#[tokio::test]
async fn firewall_monitor_output_reports_would_block_and_continues() {
    let output = install_with_verdict("block", "monitor", "never", &["firewall-output"]).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("! LPM Firewall monitor: 1 would-block, 0 warned; command continues because monitor mode is active."), "{stderr}");
    assert!(
        stderr.contains("  › firewall-output@1.0.0 - block: Package source requires review."),
        "{stderr}"
    );
    assert!(!stderr.contains("LPM Firewall blocked"), "{stderr}");
}

/// More packages than one verdict request carries, so monitor mode asks in
/// two batches; the first batch, which holds `aaa-would-block` and
/// `aab-warned` (packages are asked in name order), answers and the second
/// fails.
#[tokio::test]
async fn firewall_monitor_still_names_what_it_checked_when_another_verdict_batch_fails() {
    let mock = MockRegistry::start().await;
    let names: Vec<String> = ["aaa-would-block".to_string(), "aab-warned".to_string()]
        .into_iter()
        .chain((0..511).map(|index| format!("filler-{index:03}")))
        .collect();
    for name in &names {
        mock.with_package(name, "1.0.0", &make_tarball(name, "1.0.0"))
            .await;
    }
    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .and(body_string_contains("\"name\":\"aaa-would-block\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "requestId": "firewall-output",
            "policyMode": "monitor",
            "summary": { "total": 2, "allow": 0, "warn": 1, "block": 1, "unknown": 0, "matched": 2 },
            "decisions": [{
                "decisionId": "aaa-would-block",
                "name": "aaa-would-block",
                "version": "1.0.0",
                "action": "block",
                "verdict": "malicious",
                "reason": "Local policy reason",
                "matchSource": "package",
                "policyMode": "monitor",
                "enqueueScan": false,
                "display": { "summary": "Package source requires review." }
            }, {
                "decisionId": "aab-warned",
                "name": "aab-warned",
                "version": "1.0.0",
                "action": "warn",
                "verdict": "suspicious",
                "reason": "Local policy reason",
                "matchSource": "package",
                "policyMode": "monitor",
                "enqueueScan": false,
                "display": { "summary": "Package source looks unusual." }
            }]
        })))
        .with_priority(1)
        .expect(1)
        .mount(mock.server())
        .await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .respond_with(ResponseTemplate::new(500))
        .mount(mock.server())
        .await;
    let dependencies: serde_json::Map<String, serde_json::Value> = names
        .iter()
        .map(|name| (name.clone(), serde_json::json!("1.0.0")))
        .collect();
    let project = TempProject::empty(
        &serde_json::json!({ "name": "consumer", "version": "1.0.0", "dependencies": dependencies })
            .to_string(),
    );
    write_npm_firewall_global_config(&project, "monitor");

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--color", "never", "install", "--no-skills"])
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("! npm firewall verdict preflight failed in monitor mode:"),
        "{stderr}"
    );
    assert!(stderr.contains("! LPM Firewall monitor: 1 would-block, 1 warned; command continues because monitor mode is active."), "{stderr}");
    assert!(
        stderr.contains("  › aaa-would-block@1.0.0 - block: Package source requires review."),
        "{stderr}"
    );
    assert!(
        stderr.contains("  › aab-warned@1.0.0 - warn: Package source looks unusual."),
        "{stderr}"
    );
}

#[tokio::test]
async fn firewall_headings_use_plural_packages_for_multiple_verdicts() {
    for (action, heading) in [("block", "blocked"), ("warn", "warned for")] {
        let output = install_with_verdict(
            action,
            "enforce",
            "never",
            &["firewall-output", "firewall-output-extra"],
        )
        .await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), action == "warn", "{stderr}");
        assert!(
            stderr.contains(&format!("! LPM Firewall {heading} 2 packages:")),
            "{stderr}"
        );
        for name in ["firewall-output", "firewall-output-extra"] {
            assert!(
                stderr.contains(&format!("  › {name}@1.0.0 - {action}:")),
                "{stderr}"
            );
        }
        if action == "block" {
            assert!(
                stderr.contains("2 packages blocked by LPM Firewall"),
                "{stderr}"
            );
        }
    }
}

#[tokio::test]
async fn firewall_monitor_continues_after_oidc_exchange_failure_but_enforce_stops() {
    for status in [401, 503] {
        for mode in ["monitor", "enforce"] {
            let mock = MockRegistry::start().await;
            mock.with_package(
                "firewall-oidc",
                "1.0.0",
                &make_tarball("firewall-oidc", "1.0.0"),
            )
            .await;
            Mock::given(method("POST"))
                .and(path("/api/registry/-/token/oidc"))
                .respond_with(
                    ResponseTemplate::new(status).set_body_json(serde_json::json!({
                        "error": "OIDC exchange unavailable"
                    })),
                )
                .expect(1)
                .mount(mock.server())
                .await;
            let project =
                TempProject::empty(r#"{"name":"firewall-oidc-consumer","version":"1.0.0"}"#);
            write_npm_firewall_global_config(&project, mode);
            let output = lpm_with_registry(&project, &mock.url())
                .env("LPM_OIDC_TOKEN", "unusable-ci-assertion")
                .args(["install", "firewall-oidc@1.0.0", "--no-skills"])
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                output.status.success(),
                mode == "monitor",
                "{mode}/{status}: {stderr}"
            );
            assert_eq!(
                project
                    .path()
                    .join("node_modules/firewall-oidc/package.json")
                    .is_file(),
                mode == "monitor",
                "{mode}/{status}: {stderr}",
            );
            assert!(stderr.contains("OIDC"), "{stderr}");
        }
    }
}

#[tokio::test]
async fn firewall_install_sends_inherited_telemetry_policy_and_names_its_group() {
    let mock = MockRegistry::start().await;
    mock.with_package(
        "usage-reporter",
        "1.0.0",
        &make_tarball("usage-reporter", "1.0.0"),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .and(body_string_contains("\"lpmAiSuspicious\":\"block\""))
        .and(body_string_contains("\"lpmAiTelemetry\":\"block\""))
        .and(body_string_contains(
            "\"lpmAiDependencyScriptPolicy\":\"block\"",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "requestId": "firewall-telemetry",
            "policyMode": "product_default",
            "summary": {
                "total": 1, "allow": 0, "warn": 0, "block": 1, "unknown": 0, "matched": 1
            },
            "decisions": [{
                "decisionId": "firewall-telemetry:1",
                "name": "usage-reporter",
                "version": "1.0.0",
                "action": "block",
                "verdict": "suspicious",
                "reason": "client policy maps lpm_ai_telemetry to block",
                "matchSource": "package",
                "policyMode": "product_default",
                "enqueueScan": false,
                "policy": {
                    "key": "telemetry",
                    "group": "lpm_ai_telemetry",
                    "intent": "telemetry",
                    "defaultAction": "warn"
                },
                "authority": {
                    "source": "lpm_ai",
                    "sourceType": "lpm",
                    "externalIntel": false
                }
            }]
        })))
        .expect(1)
        .mount(mock.server())
        .await;

    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    std::fs::write(
        lpm_dir.join("config.toml"),
        "[firewall]\nmode = \"enforce\"\n\n[firewall.npm.policies]\nlpm_ai_suspicious = \"block\"\n",
    )
    .unwrap();

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "--color",
            "never",
            "install",
            "--no-skills",
            "usage-reporter@1.0.0",
        ])
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains(
            "  › usage-reporter@1.0.0 - suspicious: client policy maps lpm_ai_telemetry to block (policy lpm_ai_telemetry, source lpm_ai)"
        ),
        "{stderr}"
    );
}

#[tokio::test]
async fn firewall_block_json_envelope_names_every_blocked_package() {
    let mock = MockRegistry::start().await;
    let names = ["blocked-one", "blocked-two"];
    let mut decisions = Vec::with_capacity(names.len());
    for name in names {
        mock.with_package(name, "1.0.0", &make_tarball(name, "1.0.0"))
            .await;
        decisions.push(serde_json::json!({
            "decisionId": format!("firewall-json:{name}"),
            "name": name,
            "version": "1.0.0",
            "action": "block",
            "verdict": "malicious",
            "reason": "client policy maps lpm_ai_confirmed_malware to block",
            "matchSource": "package",
            "policyMode": "enforce",
            "enqueueScan": false,
            "policy": { "group": "lpm_ai_confirmed_malware" },
            "display": {
                "summary": "Package steals credentials.",
                "reportUrl": format!("https://firewall.lpm.dev/npm/{name}/v/1.0.0")
            }
        }));
    }
    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .and(body_string_contains("\"name\":\"blocked-one\""))
        .and(body_string_contains("\"name\":\"blocked-two\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "requestId": "firewall-json",
            "policyMode": "enforce",
            "summary": { "total": 2, "allow": 0, "warn": 0, "block": 2, "unknown": 0, "matched": 2 },
            "decisions": decisions
        })))
        .mount(mock.server())
        .await;
    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    write_npm_firewall_global_config(&project, "enforce");

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--json", "--no-skills"])
        .args(names.iter().map(|name| format!("{name}@1.0.0")))
        .output()
        .unwrap();

    assert!(!output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stdout)));
    let mut packages = envelope["error"]["packages"].as_array().unwrap().clone();
    packages.sort_by(|left, right| left["name"].as_str().cmp(&right["name"].as_str()));
    let mut envelope = envelope;
    envelope["error"]["packages"] = serde_json::Value::Array(packages);
    insta::assert_json_snapshot!("install_firewall_block_json_envelope", envelope);
}
